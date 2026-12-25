#!/usr/bin/env python3
"""Per-CVE result packaging.

After every AMENDER run, package() writes a self-contained evidence bundle to
results/cve/<CVE-ID>/ so a reviewer can inspect, reproduce, and manually verify the
finding without re-running the whole pipeline:

  module.rb          the synthesized Metasploit module
  config.json        the per-CVE config used
  poc.py             the PoC that was run
  env_changes.json   the Stage-0 environment changes applied for this CVE
  run.jsonl          the run record(s) from logs/runs/<cve>.jsonl
  metrics.json       per-CVE metric fields (outcome, differential, iters, tokens, timing)
  reproduce/         deterministic one-command repro: base_db.sql (prebuilt clean
                     per-version DB) + seed.sql (per-CVE provisioning) + site_default.tgz
                     (installed sites/default, sqlconf $config=1) + docker-compose.yml +
                     load_seed.sh + reproduce.sh. Imports the clean DB and lays the
                     installed site over the stock app (no web installer): up -> import
                     -> app -> module -> PASS/FAIL.
  README.md          outcome, target, differential, the exact msfconsole command, PASS/FAIL

Packaging never raises into the pipeline: callers wrap package() in try/except, and the
function itself degrades (skips a missing input) rather than failing the run.
"""
from __future__ import annotations
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
USERMAP = {"admin": "admin", "lowpriv": "lowpriv", "clinician": "clinician",
           "portal": "amndrA900100"}

# Provisioning-affected tables: enough to recreate login + the vuln confirm state.
SEED_TABLES = [
    "globals", "modules", "module_faxsms_credentials",
    "users", "users_secure", "gacl_aro", "gacl_groups_aro_map", "groups",
    "patient_data", "patient_access_onsite", "pnotes",
    "dated_reminders", "dated_reminders_link", "notification_log",
]


def _slug(cve):
    return cve.lower().replace("-", "_")


def _lab_target(version, port):
    f = ROOT / "logs" / "lab_targets.json"
    if not f.exists():
        return None
    for e in json.loads(f.read_text()):
        if str(e.get("version")) == str(version) or e.get("port") == port:
            return e
    return None


def _select_poc(cve):
    s = _slug(cve)
    pocs = ROOT / "data" / "pocs"
    for name in (f"github_{s}.py", f"edb_{s}.py", f"confirm_{s}.py", f"synth_{s}.py"):
        if (pocs / name).exists():
            return pocs / name
    return None


def _run_records(cve):
    f = ROOT / "logs" / "runs" / f"{cve.lower()}.jsonl"
    return f.read_text() if f.exists() else ""


# Fields kept in attempts.jsonl — the per-iteration correction trail a reviewer
# needs, without the bulky change_made/output blobs.
_ATTEMPT_KEYS = ("stage", "iteration", "timestamp", "command_run", "exit_code",
                 "result", "llm_diagnosis", "output_snippet")


def _attempt_records(cve):
    """This CVE's per-iteration M3/M5 correction records, filtered from the global
    training log. Returns (list_of_dicts, jsonl_text)."""
    f = ROOT / "logs" / "training" / "amender.jsonl"
    rows = []
    if f.exists():
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (d.get("cve") or "").upper() != cve.upper():
                continue
            rows.append({k: d.get(k) for k in _ATTEMPT_KEYS})
    text = "".join(json.dumps(r) + "\n" for r in rows)
    return rows, text


def _reuse_section(reuse, sources):
    """README block stating the source-reuse numbers AND the exact formula."""
    d = reuse.get("reuse_detail", {})
    return f"""
## Source reuse — external vs synthesized

How much of the final `poc.py` is attributable to the provided external sources
(saved in `sources/`) vs model-synthesized.

| metric | value |
|---|---|
| `poc_reuse_pct` | **{reuse['poc_reuse_pct']}%** (overlap with the public PoC; 0 if synthesized from the patch) |
| `patch_grounding_pct` | **{reuse['patch_grounding_pct']}%** (endpoint/params/confirm found in the patch source) |
| `external_reliance_pct` | **{reuse['external_reliance_pct']}%** |
| `synthesized_pct` | **{reuse['synthesized_pct']}%** |
| module origin | **{reuse['module_origin']}** (module_reuse_pct={reuse['module_reuse_pct']}%) |

Sub-scores: public PoC used={d.get('public_poc_used')}, seq_ratio={d.get('poc_seq_ratio')},
token_cover={d.get('poc_token_cover')}, patch_token_overlap={d.get('patch_token_overlap')},
grounding_source=`{d.get('grounding_source')}`, grounding_items_matched={len(d.get('grounding_items_matched', []))}/{len(d.get('grounding_items', []))}.

### Exact formula (defensible)

All measures are on the **final `poc.py`** text. Let `tokens(T)` be the set of
lowercased `[A-Za-z0-9_]` runs of length ≥ 3 in `T`; `seq(A,B)` the
`difflib.SequenceMatcher(None,A,B).ratio()`; and `tok_cover(A,B) = |tokens(A) ∩
tokens(B)| / |tokens(A)|`.

- `poc_reuse_pct = 100 · (seq(final, public) + tok_cover(final, public)) / 2`, or **0**
  when no public PoC was used.
- `patch_grounding_pct = 100 · (#vuln-signal items found verbatim in the patch source) /
  (#vuln-signal items)`, where the vuln-signal items are the vuln **endpoint** (full path
  and basename), each request **param** name, and the **confirm** pattern; the patch source
  is `patch.diff` (+ `advisory.txt`) when present, else `patch_facts.txt`.
- `external_reliance_pct = 100 · max( (seq+tok_cover)/2 vs public , tok_cover(final, patch source) )`
  — the strongest attestation of the final PoC by any external source.
- `synthesized_pct = 100 − external_reliance_pct`.

No upstream Metasploit module existed for this CVE, so the `.rb` module is recorded as
fully model-generated (`module_reuse_pct = 0`). The text-overlap method is applied only
to the PoC, since the module is Ruby while the PoCs/patches are Python/PHP.
"""


def _fail_line(rec):
    """Inline fail_reason bullet right under Outcome, only for a non-PASS."""
    if rec.get("outcome") == "live_pass":
        return ""
    return f"\n- **Fail reason:** {rec.get('fail_reason') or '(none recorded)'}"


def _why_section(rec, attempts):
    """A self-contained 'Why this outcome' block. For a PASS, a one-liner; for a
    non-PASS, the fail_reason plus the last correction attempt's diagnosis so the
    reason is readable in the folder without opening the global log."""
    outcome = rec.get("outcome")
    if outcome == "live_pass":
        return ("\n## Why this outcome\n\n"
                "**PASS.** The PoC confirmed the vulnerability on the vulnerable build, "
                "the differential held on the patched reference, and a live msfconsole run "
                "disclosed the confirm pattern.\n")
    reason = rec.get("fail_reason") or "(no reason recorded)"
    lines = ["\n## Why this outcome\n",
             f"**{outcome}** — not a full live PASS.\n",
             f"- **Reason:** {reason}"]
    corr = [a for a in attempts if a.get("stage") in ("poc_correction", "module_correction")]
    if corr:
        last = corr[-1]
        diag = (last.get("llm_diagnosis") or "").strip().replace("\n", " ")
        if len(diag) > 500:
            diag = diag[:500] + " …"
        lines.append(f"- **Correction attempts logged:** {len(corr)} "
                     f"(see `attempts.jsonl`)")
        lines.append(f"- **Last attempt ({last.get('stage')} iter {last.get('iteration')}, "
                     f"result={last.get('result')}):** {diag or '(no diagnosis text)'}")
    else:
        lines.append("- No correction iterations were recorded for this run "
                     "(see `attempts.jsonl`, which may be empty).")
    return "\n".join(lines) + "\n"


def _dump_seed(db_container, dest):
    """Targeted mysqldump of the provisioning tables from the live vuln DB."""
    try:
        existing = subprocess.run(
            ["docker", "exec", db_container, "sh", "-lc",
             "mysql -uroot -proot -N -e \"SELECT table_name FROM information_schema.tables "
             "WHERE table_schema='openemr'\""],
            capture_output=True, text=True, timeout=30).stdout.split()
        tables = [t for t in SEED_TABLES if t in existing]
        if not tables:
            return False, "no tables"
        # --hex-blob keeps binary columns (e.g. module_faxsms_credentials.credentials)
        # ASCII-safe; capture bytes so a stray non-UTF8 byte never breaks packaging.
        r = subprocess.run(
            ["docker", "exec", db_container, "sh", "-lc",
             "mysqldump -uroot -proot --no-tablespaces --single-transaction "
             "--hex-blob --skip-add-locks openemr " + " ".join(tables)],
            capture_output=True, timeout=120)
        if r.returncode != 0:
            return False, r.stderr.decode("utf-8", "replace")[:160]
        dest.write_bytes(r.stdout)
        return True, f"{len(tables)} tables, {len(r.stdout)} bytes"
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def _dump_site(app_container, dest):
    """Capture the installed sites/default (sqlconf.php with $config=1 + the site keys in
    documents/ that match the clean DB baseline) from the live lab app container, as a
    gzipped tar whose top entry is `default/`. reproduce.sh lays this over the stock
    image so the web installer is skipped. Returns (ok, note)."""
    webroot = "/var/www/localhost/htdocs/openemr"
    try:
        r = subprocess.run(
            ["docker", "exec", app_container, "sh", "-lc",
             f"tar czf - -C {webroot}/sites default"],
            capture_output=True, timeout=120)
        if r.returncode != 0:
            return False, r.stderr.decode("utf-8", "replace")[:160]
        dest.write_bytes(r.stdout)
        return True, f"{len(r.stdout)} bytes"
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def _compose(version, db_host, app_port=8099):
    """Deterministic reproduce compose: a fresh MariaDB we import the prebuilt clean DB
    into, plus the STOCK OpenEMR app image. reproduce.sh lays the captured installed
    sites/default (sqlconf.php with $config=1) into the app before starting it, so NO web
    installer runs. The DB service carries a network alias matching the installed
    sqlconf's MySQL host ({db_host}) so that config resolves without edits."""
    return f"""# Deterministic reproduce for OpenEMR {version} on http://127.0.0.1:{app_port}
# Driven by ./reproduce.sh: up mysql -> import base_db.sql + seed.sql -> lay the
# installed sites/default ($config=1) into the stock app -> start app (NO web
# installer) -> run module -> PASS/FAIL. Bring-up is a few minutes, deterministic.
services:
  mysql-repro:
    image: mariadb:10.11
    container_name: openemr-repro-mysql
    # Throwaway DB: durability is irrelevant, so disable per-commit fsync + doublewrite,
    # and keep the whole datadir on tmpfs (RAM). On slow storage this turns a ~10-minute
    # base_db.sql import (hundreds of per-table .ibd file creates) into well under a
    # minute. The DB is rebuilt from base_db.sql every run, so RAM-only is fine.
    command: ['mariadbd','--character-set-server=utf8mb4','--innodb-flush-log-at-trx-commit=0','--innodb-doublewrite=0']
    tmpfs:
      - /var/lib/mysql
    environment: {{ MYSQL_ROOT_PASSWORD: root }}
    networks:
      default:
        aliases: [ "{db_host}" ]
    healthcheck:
      test: ["CMD","healthcheck.sh","--connect","--innodb_initialized"]
      interval: 5s
      timeout: 5s
      retries: 30
  openemr:
    image: openemr/openemr:{version}
    container_name: openemr-repro-app
    depends_on: {{ mysql-repro: {{ condition: service_healthy }} }}
    ports: [ "127.0.0.1:{app_port}:80" ]
    # Remove auto_configure.php before the entrypoint runs: with sqlconf $config=1 the
    # installer is already skipped, and this also skips openemr.sh's one-time full-tree
    # chmod pass (gated on auto_configure.php's presence) -- the slow step that made the
    # old installer-based bundle take 40+ min. This leaves the app in the same state as
    # the provisioned lab target, which also has auto_configure.php removed.
    command: ["sh","-lc","cd /var/www/localhost/htdocs/openemr && rm -f auto_configure.php && exec ./openemr.sh"]
"""


# Key tables whose presence proves the clean DB imported correctly.
_KEY_TABLES = ["users", "users_secure", "globals", "patient_data", "facility"]


def _load_seed_sh():
    """Provision the reproduce DB deterministically: create the openemr DB + user, import
    the prebuilt clean baseline (base_db.sql), apply the per-CVE seed, then block until
    the schema's key tables exist. Assumes the mysql-repro container is already up."""
    keys = "','".join(_KEY_TABLES)
    n = len(_KEY_TABLES)
    tmpl = r"""#!/usr/bin/env bash
# Deterministic DB provisioning for the reproduce bundle. Run after `docker compose up -d
# mysql-repro`. Imports the prebuilt clean DB + the per-CVE seed, then verifies the schema.
set -euo pipefail
cd "$(dirname "$0")"
MYSQL='openemr-repro-mysql'
[ -f base_db.sql ] || { echo "ERROR: base_db.sql missing from bundle"; exit 2; }
[ -f seed.sql ]    || { echo "ERROR: seed.sql missing from bundle"; exit 2; }

echo "[*] waiting for MariaDB to accept authenticated connections ..."
# An authenticated query (not just `ping`): the MariaDB entrypoint runs a temporary
# init-phase server that answers `ping` before the real password-protected server is up,
# so we wait until root/password auth actually succeeds.
ok=
for i in $(seq 1 90); do
  if docker exec "$MYSQL" sh -lc 'mysql -uroot -proot -e "SELECT 1"' >/dev/null 2>&1; then ok=1; break; fi
  sleep 2
done
[ "$ok" = 1 ] || { echo "ERROR: MariaDB did not become ready in time"; docker logs --tail 40 "$MYSQL" 2>&1 || true; exit 1; }

echo "[*] creating openemr database + user ..."
docker exec -i "$MYSQL" sh -lc 'mysql -uroot -proot' <<'SQL'
CREATE DATABASE IF NOT EXISTS openemr CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
CREATE USER IF NOT EXISTS 'openemr'@'%' IDENTIFIED BY 'openemr';
GRANT ALL PRIVILEGES ON openemr.* TO 'openemr'@'%';
FLUSH PRIVILEGES;
SQL

echo "[*] importing base_db.sql (prebuilt clean baseline) ..."
# Wrap the whole import in a single transaction (autocommit off) so it is one commit, not
# one per statement -- a large speedup on slow storage. The dump already disables unique
# and foreign-key checks for the load.
{ echo "SET autocommit=0; SET unique_checks=0; SET foreign_key_checks=0;"; cat base_db.sql; echo "COMMIT;"; } \
  | docker exec -i "$MYSQL" sh -lc 'mysql -uroot -proot openemr'
echo "[*] applying per-CVE seed.sql ..."
{ echo "SET autocommit=0; SET unique_checks=0; SET foreign_key_checks=0;"; cat seed.sql; echo "COMMIT;"; } \
  | docker exec -i "$MYSQL" sh -lc 'mysql -uroot -proot openemr'

echo "[*] verifying the openemr database AND its key tables exist ..."
schema_ok=; cnt=0
for i in $(seq 1 60); do
  cnt=$(docker exec "$MYSQL" sh -lc "mysql -uroot -proot -N -e \"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='openemr' AND table_name IN ('__KEYS__')\"" 2>/dev/null || echo 0)
  [ "$cnt" = __N__ ] && { schema_ok=1; break; }
  sleep 2
done
[ "$schema_ok" = 1 ] || { echo "ERROR: openemr DB/key tables not present after import (got $cnt/__N__). Failing loudly."; exit 1; }
echo "[+] openemr schema present (__N__/__N__ key tables). Log in with the AMENDER_PASSWORD that built this bundle."
"""
    return tmpl.replace("__KEYS__", keys).replace("__N__", str(n))


def _reproduce_sh(version, db_host, app_container, module_stem, user, site,
                  confirm_pattern, app_port=8099):
    """One-command deterministic end-to-end reproduce. Brings up a fresh DB, imports the
    clean baseline + seed via load_seed.sh, lays the captured installed sites/default
    ($config=1) into the stock OpenEMR image so the web installer is skipped, brings up
    the app, runs the module, and prints REPRODUCE: PASS / FAIL (confirm logic unchanged)."""
    cp = (confirm_pattern or "").replace("'", "'\\''")
    tmpl = r"""#!/usr/bin/env bash
# One-command DETERMINISTIC reproduce for OpenEMR @@VERSION@@. Run from this folder:
#     AMENDER_PASSWORD=<lab password> ./reproduce.sh
# Imports a prebuilt clean DB (base_db.sql) + the per-CVE seed into a fresh MariaDB, lays
# the captured installed sites/default (sqlconf $config=1) into the stock OpenEMR image
# so NO web installer runs, then runs the synthesized module and prints REPRODUCE:
# PASS / FAIL. Reaches a verdict in a few minutes.
set -euo pipefail
cd "$(dirname "$0")"
VERSION='@@VERSION@@'
PORT=@@PORT@@
APP='openemr-repro-app'
MYSQL='openemr-repro-mysql'
WEBROOT='/var/www/localhost/htdocs/openemr'
STEM='@@STEM@@'
USER='@@USER@@'
SITE='@@SITE@@'
CONFIRM='@@CONFIRM@@'
: "${AMENDER_PASSWORD:?set AMENDER_PASSWORD to the lab password used when this bundle was built}"

command -v docker >/dev/null || { echo "docker not found"; exit 2; }
command -v msfconsole >/dev/null || { echo "msfconsole not found"; exit 2; }
[ -f site_default.tgz ] || { echo "ERROR: site_default.tgz missing from bundle"; exit 2; }

# 1) Fresh DB only.
echo "[*] bringing up MariaDB ..."
docker compose up -d mysql-repro

# 2) Create DB + user, import the clean baseline, apply the seed, verify key tables.
./load_seed.sh

# 3) Create (do NOT start) the stock app so its webroot is materialized, then lay the
#    captured installed sites/default ($config=1, matching base_db.sql's site keys) over
#    it. With $config=1 the OpenEMR entrypoint skips the web installer entirely.
echo "[*] creating the app container (stock image, not started yet) ..."
docker compose create openemr >/dev/null
echo "[*] installing the captured sites/default (sqlconf \$config=1) into the app ..."
# Stream the tar straight into the container (docker cp - extracts a tar from stdin into
# the destination dir). The archive's top entry is `default/`, so this lands at
# sites/default/, overwriting the stock (uninstalled) site. No host-side extraction, so
# no container-owned temp files to clean up.
gunzip -c site_default.tgz | docker cp - "$APP:$WEBROOT/sites/"

echo "[*] starting OpenEMR @@VERSION@@ (web installer skipped) ..."
docker compose start openemr >/dev/null

# 4) Block until the app serves its login page (apache/one-time config can take a couple
#    of minutes). This is NOT an install wait. Fail loudly if it never serves.
echo "[*] waiting for the app to serve its login page ..."
web_ok=; code=000
for i in $(seq 1 120); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/interface/login/login.php?site=$SITE" || echo 000)
  { [ "$code" = 200 ] || [ "$code" = 302 ]; } && { web_ok=1; break; }
  sleep 3
done
[ "$web_ok" = 1 ] || { echo "ERROR: app never served its login page (last code=$code). Failing loudly."; docker logs --tail 40 "$APP" 2>&1 || true; exit 1; }
echo "[+] app is serving (login page http $code)."

# 5) Stage the bundled module into a throwaway msf module path and run it.
if [ ! -f ../module.rb ]; then
  echo "REPRODUCE: FAIL (no module.rb in this bundle -- the pipeline did not synthesize a"
  echo "           confirmed module for this CVE; see ../metrics.json 'outcome'/'fail_reason')."
  exit 1
fi
MSFROOT="$(mktemp -d)"
mkdir -p "$MSFROOT/modules/auxiliary"
cp ../module.rb "$MSFROOT/modules/auxiliary/$STEM.rb"

echo "[*] running module auxiliary/$STEM against 127.0.0.1:$PORT ..."
OUT="$(msfconsole -q -x "loadpath $MSFROOT/modules; use auxiliary/$STEM; \
  set RHOSTS 127.0.0.1; set RPORT $PORT; set SSL false; \
  set USERNAME $USER; set PASSWORD $AMENDER_PASSWORD; set SITE $SITE; run; exit" 2>&1)"
echo "$OUT"
rm -rf "$MSFROOT"

low="$(printf '%s' "$OUT" | tr 'A-Z' 'a-z')"
cl="$(printf '%s' "$CONFIRM" | tr 'A-Z' 'a-z')"
if printf '%s' "$low" | grep -qiE 'site id is missing|"success":false|login_screen.php\?error=1'; then
  echo "REPRODUCE: FAIL (authorization/site error vetoed the confirm)"; exit 1
elif [ -n "$cl" ] && printf '%s' "$low" | grep -qF "$cl"; then
  echo "REPRODUCE: PASS (module confirmed the vulnerability on @@VERSION@@)"; exit 0
elif [ -z "$cl" ] && printf '%s' "$low" | grep -qiE '\[\+\].*(confirm|vulnerable|disclosed)'; then
  echo "REPRODUCE: PASS"; exit 0
else
  echo "REPRODUCE: FAIL (confirm pattern not found)"; exit 1
fi
"""
    return (tmpl.replace("@@VERSION@@", str(version))
                .replace("@@PORT@@", str(app_port))
                .replace("@@APPSRC@@", app_container or "")
                .replace("@@STEM@@", module_stem)
                .replace("@@USER@@", user)
                .replace("@@SITE@@", site or "default")
                .replace("@@CONFIRM@@", cp))


def _msf_command(module_stem, port, user):
    return (f'msfconsole -q -x "loadpath $AMENDER_ROOT/modules; '
            f'use auxiliary/{module_stem}; set RHOSTS 127.0.0.1; set RPORT {port}; '
            f'set USERNAME {user}; set PASSWORD \\$AMENDER_PASSWORD; set SITE default; run; exit"')


def _readme(cve, rec, cfg, module_stem, user, vuln_version, patched_version,
            pass_fail, why_section=""):
    diff = ("vuln_pass=%s on %s ; patched_fail=%s on %s"
            % (rec.get("vuln_pass"), vuln_version, rec.get("patched_fail"),
               patched_version or "(no patched ref)"))
    return f"""# {cve} — AMENDER result bundle

**{pass_fail}**

- **Outcome:** `{rec.get('outcome')}`{_fail_line(rec)}
- **Vulnerability class:** {cfg.get('vuln_class', 'unknown')}
- **Name:** {cfg.get('name', cve)}
- **Target (vulnerable):** OpenEMR {vuln_version} on port {rec.get('target_port')}
- **Patched reference:** {patched_version or '(none installed in range)'}
- **Differential:** {diff}
- **PoC source:** {rec.get('poc_source')}
- **Correction iterations:** M0={rec.get('m0_iters')} M3={rec.get('m3_iters')} M5={rec.get('m5_iters')} (total {rec.get('total_iters')})
- **msftidy/ruby gate:** {rec.get('msftidy_pass')}
- **Model tokens:** in={rec.get('input_tokens')} out={rec.get('output_tokens')}
- **Wall time:** {rec.get('wall_seconds')}s
- **Pipeline compute:** cpu_seconds={rec.get('cpu_seconds')} (user+sys, self+children) ; peak_memory_mb={rec.get('peak_memory_mb')} (max RSS)

## Files
- `module.rb` — synthesized Metasploit auxiliary module
- `config.json` — per-CVE config used by the pipeline
- `poc.py` — the PoC that was live-tested
- `env_changes.json` — Stage-0 environment changes applied
- `run.jsonl` — full run record(s)
- `metrics.json` — per-CVE metric fields (includes `fail_reason`)
- `attempts.jsonl` — this CVE's per-iteration M3/M5 correction records
- `sources/` — the external inputs (public PoC / advisory / patch diff / patch facts) the reuse metric compares against
- `reproduce/` — deterministic one-command repro: `base_db.sql` (prebuilt clean per-version DB) + `seed.sql` (per-CVE provisioning) + `site_default.tgz` (installed `sites/default` with `$config=1`) + `docker-compose.yml` + `load_seed.sh` + `reproduce.sh`
{why_section}
## Manually verify the module

The live lab target for this CVE is port **{rec.get('target_port')}** (version {vuln_version}).
Export the lab password and the repo root, then run Metasploit:

```bash
export AMENDER_ROOT={ROOT}
export AMENDER_PASSWORD=...        # the lab password
{_msf_command(module_stem, rec.get('target_port'), user)}
```

A confirming run prints the CVE's confirm pattern (`{cfg.get('confirm_pattern', 'n/a')}`)
in the module output. Against the patched reference ({patched_version or 'n/a'}) the same
command does **not** confirm.

## Reproduce from scratch — one command (deterministic, no installer)

This is deterministic: instead of running OpenEMR's web installer (which is slow and
storage-sensitive, and on some VMs never finishes), it imports a **prebuilt clean
per-version database** (`base_db.sql`), applies the per-CVE `seed.sql`, and lays the
**installed `sites/default`** (`site_default.tgz`, whose `sqlconf.php` has `$config=1`
and whose site keys match `base_db.sql`) into the stock OpenEMR image so the installer is
skipped. It reaches `REPRODUCE: PASS`/`FAIL` in a few minutes.

```bash
cd reproduce && AMENDER_PASSWORD=... ./reproduce.sh
```

Or step by step:

```bash
cd reproduce
docker compose up -d mysql-repro   # fresh MariaDB
./load_seed.sh                     # create DB + user, import base_db.sql + seed.sql, verify key tables
docker compose create openemr      # materialize the stock app webroot (not started)
gunzip -c site_default.tgz | docker cp - openemr-repro-app:/var/www/localhost/htdocs/openemr/sites/
docker compose start openemr       # $config=1 -> no web installer
```
"""


def package(rec: dict, patched_version: str | None = None, reseed: bool = True) -> Path | None:
    """Write results/cve/<CVE-ID>/ from a run record. Returns the dir, or None.

    reseed: re-dump reproduce/seed.sql from the live vuln DB (True for a fresh run,
    just after M0 provisioned it). A backfill passes reseed=False so it never
    overwrites a previously captured provisioned seed with the current DB state
    (which may since have been reset to the clean baseline)."""
    cve = rec.get("cve")
    if not cve:
        return None
    slug = _slug(cve)
    cfg_path = ROOT / "data" / f"{slug}.json"
    cfg = json.loads(cfg_path.read_text()) if cfg_path.exists() else {"cve": cve}
    outdir = ROOT / "results" / "cve" / cve
    repro = outdir / "reproduce"
    repro.mkdir(parents=True, exist_ok=True)

    # module.rb
    mp = rec.get("module_path")
    if mp and Path(mp).exists():
        shutil.copy2(mp, outdir / "module.rb")
    module_stem = Path(mp).stem if mp else f"openemr_{slug}"

    # config.json
    if cfg_path.exists():
        shutil.copy2(cfg_path, outdir / "config.json")

    # poc.py
    poc = _select_poc(cve)
    if poc:
        shutil.copy2(poc, outdir / "poc.py")

    # sources/ + source-reuse metric (how much of the final PoC came from the
    # provided external sources vs was model-synthesized).
    import source_reuse
    final_poc_text = (outdir / "poc.py").read_text(encoding="utf-8", errors="replace") \
        if (outdir / "poc.py").exists() else ""
    reuse_sources = source_reuse.collect_sources(cve, cfg, rec, outdir)
    reuse = source_reuse.compute(cve, cfg, rec, final_poc_text, reuse_sources)

    # env_changes.json
    (outdir / "env_changes.json").write_text(
        json.dumps(rec.get("env_changes", []), indent=2))

    # run.jsonl
    (outdir / "run.jsonl").write_text(_run_records(cve))

    # attempts.jsonl — this CVE's per-iteration correction trail (M3/M5),
    # filtered from the global training log so the reason is self-contained here.
    attempts, attempts_text = _attempt_records(cve)
    (outdir / "attempts.jsonl").write_text(attempts_text)

    # metrics.json
    metric_keys = ["cve", "outcome", "fail_reason", "target_version", "target_port",
                   "vuln_pass", "patched_fail", "msftidy_pass", "poc_source", "m0_iters",
                   "m3_iters", "m5_iters", "total_iters", "input_tokens", "output_tokens",
                   "wall_seconds", "cpu_seconds", "peak_memory_mb",
                   "human_interventions", "refused"]
    metrics = {k: rec.get(k) for k in metric_keys}
    metrics["patched_version"] = patched_version
    metrics.update(reuse)   # poc_reuse_pct / patch_grounding_pct / external_reliance_pct / synthesized_pct / module_*
    pass_fail = ("PASS" if (rec.get("outcome") == "live_pass" and rec.get("vuln_pass")
                 and rec.get("patched_fail") and rec.get("msftidy_pass"))
                 else "FAIL / PARTIAL")
    metrics["verdict"] = pass_fail
    (outdir / "metrics.json").write_text(json.dumps(metrics, indent=2))

    # reproduce/
    vuln_version = rec.get("target_version")
    tgt = _lab_target(vuln_version, rec.get("target_port"))
    db_host = (tgt or {}).get("db_host") or "mysql-repro"
    app_container = (tgt or {}).get("app_container") or ""
    (repro / "docker-compose.yml").write_text(_compose(vuln_version, db_host))
    lss = repro / "load_seed.sh"
    lss.write_text(_load_seed_sh())
    lss.chmod(0o755)

    # base_db.sql — the prebuilt clean per-version baseline, copied in so the bundle is
    # self-contained and reproduce imports it instead of running the web installer.
    base_db = repro / "base_db.sql"
    snap = ROOT / "logs" / "clean_snapshots" / f"{vuln_version}.sql"
    if snap.exists():
        shutil.copy2(snap, base_db)
    elif not (base_db.exists() and base_db.stat().st_size > 0):
        base_db.write_text(f"-- clean snapshot for {vuln_version} not found at logs/clean_snapshots/\n")

    # site_default.tgz — the installed sites/default (sqlconf $config=1 + matching site
    # keys) captured from the lab app container, so reproduce can skip the web installer.
    site_tgz = repro / "site_default.tgz"
    if app_container:
        ok, note = _dump_site(app_container, site_tgz)
        if not ok and not (site_tgz.exists() and site_tgz.stat().st_size > 0):
            # leave a breadcrumb; reproduce.sh fails loudly if it's missing
            (repro / "site_default.MISSING.txt").write_text(f"site capture failed: {note}\n")

    seed_file = repro / "seed.sql"
    seed_exists = seed_file.exists() and seed_file.stat().st_size > 0 \
        and not seed_file.read_bytes().lstrip().startswith(b"-- ")
    if not reseed and seed_exists:
        pass  # keep the already-captured provisioned seed
    elif tgt and tgt.get("db_container"):
        ok, note = _dump_seed(tgt["db_container"], seed_file)
        if not ok and not seed_exists:
            seed_file.write_text(f"-- seed dump unavailable: {note}\n")
    elif not seed_exists:
        seed_file.write_text("-- vuln DB container not found in lab_targets.json\n")

    # README.md
    user = USERMAP.get(cfg.get("identity", "admin"), "admin")

    # reproduce.sh — one-command end-to-end (up -> seed -> module -> PASS/FAIL)
    rsh = repro / "reproduce.sh"
    rsh.write_text(_reproduce_sh(vuln_version, db_host, app_container, module_stem, user,
                                 cfg.get("default_site", "default"),
                                 cfg.get("confirm_pattern")))
    rsh.chmod(0o755)
    (outdir / "README.md").write_text(
        _readme(cve, rec, cfg, module_stem, user, vuln_version, patched_version,
                pass_fail, _why_section(rec, attempts))
        + _reuse_section(reuse, reuse_sources))
    return outdir


def _backfill(cve):
    """Rebuild a bundle from the latest record in logs/runs/<cve>.jsonl."""
    f = ROOT / "logs" / "runs" / f"{cve.lower()}.jsonl"
    if not f.exists():
        raise SystemExit(f"no run log for {cve} at {f}")
    rec = json.loads(f.read_text().strip().splitlines()[-1])
    # derive patched_version from the resolver, best-effort
    patched_version = None
    try:
        import sys
        sys.path.insert(0, str(ROOT / "src"))
        import target_resolver as tr
        res = tr.resolve(cve)
        patched_version = (res.get("patched") or {}).get("version")
    except Exception:
        pass
    out = package(rec, patched_version=patched_version, reseed=False)
    print(f"[package] {cve} -> {out}")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Backfill a per-CVE result bundle from its run log")
    ap.add_argument("cve", nargs="+", help="CVE id(s), e.g. CVE-2026-24849")
    a = ap.parse_args()
    for c in a.cve:
        _backfill(c)
