#!/usr/bin/env bash
# install_oe_version.sh — stand up any OpenEMR version on demand, provisioned and testable.
#
#   Usage:  AMENDER_PASSWORD=pass scripts/install_oe_version.sh <version>
#   Example: scripts/install_oe_version.sh 8.0.0.3
#
# Resolve order for <version>:
#   1. docker pull openemr/openemr:<version>   (official image; used as-is if the tag exists)
#   2. git source-build of the matching release tag v<ver_with_underscores>, reusing the
#      proven php:8.2-apache source-build path (the one behind the 8.0.0.0 build on 8085).
#      For a patch release of an already-installed minor, it warm-clones that sibling's
#      built tree (vendor/ + node_modules/ are valid because composer.lock/package-lock are
#      unchanged across patch releases) and seeds the new DB from the sibling (identical
#      schema across patch releases), so no multi-minute composer/npm rebuild is needed.
#
# It allocates the next free port from 8087, brings up MariaDB + the app, waits for HTTP 200,
# runs the existing stage0 provisioning (admin, low-priv clinician, OAuth client, portal),
# appends the target to logs/lab_targets.json, logs the run to logs/training/amender.jsonl,
# and prints the port as  PORT=<n>  on the last line.
#
# Idempotent: if <version> is already recorded in logs/lab_targets.json and its port answers,
# it prints that port and exits without rebuilding.
#
# Local lab only. Benign provisioning only. The password is read from AMENDER_PASSWORD and is
# never written to any file.
set -euo pipefail

VER="${1:-}"
[ -n "$VER" ] || { echo "usage: $0 <version>  (e.g. 8.0.0.3)" >&2; exit 2; }

# --- resolve project root (dir containing src/ data/ modules/ logs/) ---
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$here"
while [ "$ROOT" != "/" ] && ! { [ -d "$ROOT/src" ] && [ -d "$ROOT/logs" ] && [ -d "$ROOT/modules" ]; }; do
  ROOT="$(dirname "$ROOT")"
done
[ -d "$ROOT/src" ] || { echo "cannot find project root from $here" >&2; exit 2; }
cd "$ROOT"

PY="$ROOT/.amender-bvenv/bin/python"; [ -x "$PY" ] || PY="python3"
TARGETS_JSON="$ROOT/logs/lab_targets.json"
JSONL="$ROOT/logs/training/amender.jsonl"
START_TS=$(date +%s)

VER_US="${VER//./_}"            # 8.0.0.3 -> 8_0_0_3
GIT_TAG="v${VER_US}"
SLUG="${VER//./}"              # 8.0.0.3 -> 8003
MM="$(echo "$VER" | cut -d. -f1-2)"   # major.minor, e.g. 8.0
APP_C="openemr-${SLUG}src-app"
DB_C="openemr-${SLUG}src-mysql"
DB_HOST="mysql-${SLUG}s"
SRC_DIR="$HOME/openemr-src-${SLUG}"
COMPOSE_DIR="$HOME/openemr-${SLUG}src-lab"
WEBROOT="/var/www/html"

log(){ echo "[install_oe_version] $*" >&2; }

jrun(){ "$PY" - "$@"; }   # run an inline python3 snippet with args

record_jsonl(){ # $1=event $2=outcome $3=note
  "$PY" - "$VER" "$1" "$2" "${3:-}" "$JSONL" <<'PY'
import json,sys,time
ver,event,outcome,note,path=sys.argv[1:6]
rec={"ts":time.strftime("%Y-%m-%dT%H:%M:%S"),"tool":"openemr-version-installer",
     "version":ver,"event":event,"outcome":outcome,"note":note}
open(path,"a").write(json.dumps(rec)+"\n")
PY
}

http200(){ # $1=port  -> 0 if root returns a 200/302 login page
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:$1/interface/login/login.php?site=default" 2>/dev/null || echo 000)
  [ "$code" = "200" ] || [ "$code" = "302" ]
}

wait_http(){ # $1=port $2=timeout_s
  local p="$1" t="${2:-300}" waited=0
  while [ "$waited" -lt "$t" ]; do
    if http200 "$p"; then return 0; fi
    sleep 5; waited=$((waited+5))
    log "waiting for :$p web root ... ${waited}s"
  done
  return 1
}

# ---------- idempotency ----------
if [ -f "$TARGETS_JSON" ]; then
  EXIST_PORT=$(jrun "$TARGETS_JSON" "$VER" <<'PY' || true
import json,sys
try: data=json.load(open(sys.argv[1]))
except Exception: data=[]
for e in data:
    if str(e.get("version"))==sys.argv[2] and e.get("port"):
        print(e["port"]); break
PY
)
  if [ -n "${EXIST_PORT:-}" ] && http200 "$EXIST_PORT"; then
    log "version $VER already installed and healthy on :$EXIST_PORT (idempotent)"
    record_jsonl install idempotent "already up on :$EXIST_PORT"
    echo "PORT=$EXIST_PORT"; exit 0
  fi
fi

# ---------- allocate next free port from 8087 ----------
PORT=8087
while ss -ltn 2>/dev/null| /bin/grep -q ":$PORT " || /bin/grep -q "\"port\": *$PORT" "$TARGETS_JSON" 2>/dev/null; do
  PORT=$((PORT+1))
done
log "allocated port :$PORT for OpenEMR $VER"

# ---------- resolve source ----------
SOURCE=""
if [ -n "${OE_FORCE_BUILD:-}" ]; then
  # Force the git source-build even when an official tag exists. Useful for a clean-room
  # build made the same way as a sibling (ideal patch-diff pair), or when the official
  # image's slow first-boot auto-install is undesirable on a loaded host.
  SOURCE="git-build:$GIT_TAG"
  log "OE_FORCE_BUILD set -> git source-build $GIT_TAG (skipping docker pull)"
elif docker pull "openemr/openemr:$VER" >/dev/null 2>&1; then
  SOURCE="docker:openemr/openemr:$VER"
  log "resolved via official Docker tag openemr/openemr:$VER"
else
  SOURCE="git-build:$GIT_TAG"
  log "no Docker tag openemr/openemr:$VER; will git source-build $GIT_TAG"
fi

# ======================================================================
# PATH A: official Docker image
# ======================================================================
if [[ "$SOURCE" == docker:* ]]; then
  IMG="${SOURCE#docker:}"
  # The image's entrypoint chmods all ~64k web-root files on first boot. On overlay2 each chmod
  # copies the file up to the container layer (hours on a slow disk). The "webroot" named volume
  # is filled by Docker from the image's own web root, so the chmod happens in place instead.
  mkdir -p "$COMPOSE_DIR"
  cat > "$COMPOSE_DIR/docker-compose.yml" <<YML
services:
  ${DB_HOST}:
    image: mariadb:10.11
    container_name: ${DB_C}
    restart: unless-stopped
    command: ['mariadbd','--character-set-server=utf8mb4']
    environment: { MYSQL_ROOT_PASSWORD: root }
    volumes: [ "${DB_C}-data:/var/lib/mysql" ]
    networks: [ net ]
    healthcheck:
      test: ["CMD","healthcheck.sh","--connect","--innodb_initialized"]
      interval: 10s
      timeout: 5s
      retries: 20
  openemr:
    image: ${IMG}
    container_name: ${APP_C}
    restart: unless-stopped
    depends_on: { ${DB_HOST}: { condition: service_healthy } }
    ports: [ "127.0.0.1:${PORT}:80" ]
    environment:
      MYSQL_HOST: ${DB_HOST}
      MYSQL_ROOT_PASS: root
      MYSQL_USER: openemr
      MYSQL_PASS: openemr
      OE_USER: admin
      OE_PASS: pass
    volumes: [ "webroot:/var/www/localhost/htdocs/openemr" ]
    networks: [ net ]
volumes: { ${DB_C}-data: {}, webroot: {} }
networks: { net: { driver: bridge } }
YML
  log "bringing up official-image stack (auto-install can take several minutes)..."
  ( cd "$COMPOSE_DIR" && docker compose up -d )
  wait_http "$PORT" 900 || { record_jsonl install fail "web root never 200 (docker path)"; echo "web root never came up" >&2; exit 1; }

# ======================================================================
# PATH B: git source-build (warm-clone sibling of same major.minor)
# ======================================================================
else
  # find an installed sibling of the same major.minor to warm-clone the built tree + seed the DB
  SIB_SRC=""; SIB_DB=""
  for c in $(docker ps --format '{{.Names}}'| /bin/grep -iE 'openemr|oe' || true); do
    v=$( { docker exec "$c" sh -lc 'for f in /var/www/html/version.php /var/www/localhost/htdocs/openemr/version.php; do [ -f "$f" ] && cat "$f"; done' 2>/dev/null \
        | awk -F"'" '/v_major/{mj=$2} /v_minor/{mn=$2} END{if(mj!="")print mj"."mn}'; } || true)
    if [ "$v" = "$MM" ]; then
      # prefer a bind-mounted source build (has a host working tree we can clone)
      mnt=$(docker inspect "$c" --format '{{range .Mounts}}{{if or (eq .Destination "/var/www/html") (eq .Destination "/var/www/localhost/htdocs/openemr")}}{{.Source}}{{end}}{{end}}' 2>/dev/null)
      if [ -n "$mnt" ] && [ -d "$mnt/.git" ]; then SIB_SRC="$mnt"; fi
    fi
  done
  # fall back to the known 8.0.0.0 source sibling if auto-detect is incomplete
  [ -n "$SIB_SRC" ] || SIB_SRC="$HOME/openemr-src-800"
  SIB_DB="$(docker ps --format '{{.Names}}'| /bin/grep -E '800src-mysql' | head -1)"
  [ -n "$SIB_DB" ] || SIB_DB="openemr-800src-mysql"
  log "warm sibling: tree=$SIB_SRC  db=$SIB_DB"
  [ -d "$SIB_SRC/.git" ] || { echo "no warm sibling source tree for $MM; use the official Docker tag path" >&2; record_jsonl install fail "no warm sibling for $MM"; exit 1; }

  # 1) clone sibling repo (local, hardlinked objects -> ~0 extra disk), checkout exact tag
  if [ ! -d "$SRC_DIR/.git" ]; then
    log "git clone --local $SIB_SRC -> $SRC_DIR (hardlinked objects)"
    git clone --local --no-checkout "$SIB_SRC" "$SRC_DIR"
  elif [ ! -w "$SRC_DIR/sites/default" ] 2>/dev/null; then
    # reusing a clone that a previous container run chowned sites/ to www-data (uid 33);
    # reset ownership via a root helper container so git checkout can update those files.
    log "resetting $SRC_DIR ownership (container had chowned sites/) so git can update it"
    docker run --rm -v "$SRC_DIR":/t mariadb:10.11 chown -R "$(id -u):$(id -g)" /t 2>/dev/null || true
  fi
  ( cd "$SRC_DIR"
    git fetch --tags "$SIB_SRC" "$GIT_TAG" 2>/dev/null || git fetch --tags origin "$GIT_TAG" 2>/dev/null || true
    git checkout -f "$GIT_TAG" )
  # 2) bring over gitignored built artifacts from the sibling (locks identical across a patch line).
  #    vendor/ + node_modules/ are immutable -> hardlink (cp -al, ~0 extra disk, shared read-only).
  #    sites/ is MUTABLE (documents, sqlconf.php) -> must be a REAL copy, never a hardlink, or
  #    writes/edits (incl. the sqlconf host rewrite below) would bleed into the sibling build.
  for d in vendor node_modules; do
    if [ ! -e "$SRC_DIR/$d" ] && [ -e "$SIB_SRC/$d" ]; then
      log "hardlink-copy $d from sibling (cp -al)"
      cp -al "$SIB_SRC/$d" "$SRC_DIR/$d" 2>/dev/null || cp -a "$SIB_SRC/$d" "$SRC_DIR/$d"
    fi
  done
  if [ ! -e "$SRC_DIR/sites" ] && [ -e "$SIB_SRC/sites" ]; then
    log "deep-copy sites/ from sibling (real copy, mutable)"
    cp -a "$SIB_SRC/sites" "$SRC_DIR/sites"
  fi
  # 2b) if composer/package locks DID change vs the sibling tag, rebuild deps (robustness for non-patch builds)
  if ! git -C "$SRC_DIR" diff --quiet "$GIT_TAG" -- composer.lock 2>/dev/null; then
    log "composer.lock differs -> composer install"; ( cd "$SRC_DIR" && composer install --no-dev --no-interaction 2>/dev/null || true )
  fi

  # 3) sqlconf.php is tracked, so `git checkout` reverts it to the UNINSTALLED template
  #    ($config=0, host=localhost). Restore the sibling's LIVE installed sqlconf ($config=1),
  #    then repoint the host at this build's own DB container. (The seeded DB matches it.)
  SQLCONF="$SRC_DIR/sites/default/sqlconf.php"
  if [ -f "$SIB_SRC/sites/default/sqlconf.php" ]; then
    mkdir -p "$SRC_DIR/sites/default"
    cp -f "$SIB_SRC/sites/default/sqlconf.php" "$SQLCONF"
  fi
  if [ -f "$SQLCONF" ]; then
    sed -i -E "s/\\\$host[[:space:]]*=[[:space:]]*'[^']*'/\$host\t= '${DB_HOST}'/" "$SQLCONF"
  fi

  # 4) compose project reusing the proven source-build Dockerfile/entrypoint
  mkdir -p "$COMPOSE_DIR"
  SIB_COMPOSE="$HOME/openemr-800src-lab"
  cp "$SIB_COMPOSE/Dockerfile" "$SIB_COMPOSE/docker-entrypoint.sh" "$COMPOSE_DIR/" 2>/dev/null || {
    echo "cannot find source-build Dockerfile scaffold at $SIB_COMPOSE" >&2; exit 1; }
  cat > "$COMPOSE_DIR/docker-compose.yml" <<YML
# OpenEMR ${VER} source build (git ${GIT_TAG}) — port ${PORT}
services:
  ${DB_HOST}:
    image: mariadb:10.11
    container_name: ${DB_C}
    restart: unless-stopped
    command: ['mariadbd','--character-set-server=utf8mb4']
    environment: { MYSQL_ROOT_PASSWORD: root }
    volumes: [ "${DB_C}-data:/var/lib/mysql" ]
    networks: [ net ]
    healthcheck:
      test: ["CMD","healthcheck.sh","--connect","--innodb_initialized"]
      interval: 10s
      timeout: 5s
      retries: 20
  openemr:
    build: { context: ., dockerfile: Dockerfile }
    image: openemr-${SLUG}src-lab:${VER_US}
    container_name: ${APP_C}
    restart: unless-stopped
    depends_on: { ${DB_HOST}: { condition: service_healthy } }
    ports: [ "127.0.0.1:${PORT}:80" ]
    volumes: [ "${SRC_DIR}:/var/www/html" ]
    networks: [ net ]
volumes: { ${DB_C}-data: {} }
networks: { net: { driver: bridge } }
YML
  log "building + starting source stack on :$PORT ..."
  ( cd "$COMPOSE_DIR" && docker compose up -d --build )

  # 5) wait for MariaDB, then seed schema+data from the sibling (identical schema across a patch line)
  log "waiting for MariaDB ($DB_C) ..."
  for i in $(seq 1 60); do
    docker exec "$DB_C" sh -lc 'mariadb -uroot -proot -e "SELECT 1" >/dev/null 2>&1' && break
    sleep 3
  done
  log "seeding DB from sibling $SIB_DB (dump -> compressed file -> load) ..."
  docker exec "$DB_C" sh -lc 'mariadb -uroot -proot -e "CREATE DATABASE IF NOT EXISTS openemr CHARACTER SET utf8mb4; CREATE USER IF NOT EXISTS \"openemr\"@\"%\" IDENTIFIED BY \"openemr\"; GRANT ALL ON openemr.* TO \"openemr\"@\"%\"; FLUSH PRIVILEGES;"'
  # Dump to a compressed host file FIRST, then load. Streaming mysqldump straight across two
  # docker-exec pipes stalls under backpressure on big tables (lang_definitions ~40k rows) and
  # the source server drops the connection (Error 2013). --quick + a large packet avoids that.
  DUMP="$COMPOSE_DIR/seed_${SLUG}.sql.gz"
  docker exec "$SIB_DB" sh -lc 'mysqldump -uroot -proot --single-transaction --quick --max-allowed-packet=1G --net-buffer-length=1048576 --routines --triggers openemr | gzip -c' > "$DUMP"
  gzip -t "$DUMP" || { record_jsonl install fail "dump from sibling failed"; echo "dump failed" >&2; exit 1; }
  gunzip -c "$DUMP" | docker exec -i "$DB_C" sh -lc 'mariadb -uroot -proot --max-allowed-packet=1G openemr'
  rm -f "$DUMP"
  docker restart "$APP_C" >/dev/null

  wait_http "$PORT" 300 || { record_jsonl install fail "web root never 200 (source path)"; echo "web root never came up" >&2; exit 1; }
fi

log "web root is up on :$PORT"

# ---------- register the target BEFORE provisioning (so stage0/db_snapshot resolve it) ----------
"$PY" - "$TARGETS_JSON" "$VER" "$PORT" "$SOURCE" "$APP_C" "$DB_C" "$DB_HOST" "$WEBROOT" <<'PY'
import json,sys
path,ver,port,source,app,db,host,webroot=sys.argv[1:9]
try: data=json.load(open(path))
except Exception: data=[]
data=[e for e in data if not (str(e.get("version"))==ver or e.get("port")==int(port))]
data.append({"version":ver,"port":int(port),"source":source,"provisioned":False,
             "app_container":app,"db_container":db,"db_host":host,"webroot":webroot})
json.dump(data,open(path,"w"),indent=2)
PY
log "registered :$PORT in logs/lab_targets.json"

# ---------- stage0 provisioning (admin, low-priv clinician, OAuth client, portal) ----------
PROVOK=true
if [ -n "${AMENDER_PASSWORD:-}" ]; then
  log "stage0 provisioning :$PORT ..."
  AMENDER_PASSWORD="$AMENDER_PASSWORD" "$PY" "$ROOT/src/stage0.py" --port "$PORT" || PROVOK=false
  AMENDER_PASSWORD="$AMENDER_PASSWORD" "$PY" "$ROOT/src/stage0_portal.py" --port "$PORT" --base "http://127.0.0.1:$PORT" || PROVOK=false
else
  log "AMENDER_PASSWORD not set -> skipping stage0 provisioning (build is up but not provisioned)"
  PROVOK=false
fi

# ---------- mark provisioned ----------
"$PY" - "$TARGETS_JSON" "$VER" "$PROVOK" <<'PY'
import json,sys
path,ver,ok=sys.argv[1:4]
data=json.load(open(path))
for e in data:
    if str(e.get("version"))==ver: e["provisioned"]=(ok=="true")
json.dump(data,open(path,"w"),indent=2)
PY

ELAPSED=$(( $(date +%s) - START_TS ))
record_jsonl install "$([ "$PROVOK" = true ] && echo success || echo partial)" "port=$PORT source=$SOURCE provisioned=$PROVOK ${ELAPSED}s"
log "done: OpenEMR $VER on :$PORT (source=$SOURCE, provisioned=$PROVOK, ${ELAPSED}s)"
echo "PORT=$PORT"
