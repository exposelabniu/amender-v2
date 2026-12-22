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
  reproduce/         docker-compose.yml (pinned vuln image) + seed.sql (targeted dump of
                     the provisioning-affected tables) + load_seed.sh + README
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


def _compose(version, app_port=8099):
    db = "mysql-repro"
    return f"""# Reproduce the CVE vuln state: OpenEMR {version} on http://127.0.0.1:{app_port}
# 1) docker compose up -d
# 2) wait for the login page, then:  ./load_seed.sh
# 3) log in as admin / $AMENDER_PASSWORD  (the password used when the bundle was made)
services:
  {db}:
    image: mariadb:10.11
    container_name: openemr-repro-mysql
    command: ['mariadbd','--character-set-server=utf8mb4']
    environment: {{ MYSQL_ROOT_PASSWORD: root }}
    healthcheck:
      test: ["CMD","healthcheck.sh","--connect","--innodb_initialized"]
      interval: 10s
      timeout: 5s
      retries: 20
  openemr:
    image: openemr/openemr:{version}
    container_name: openemr-repro-app
    depends_on: {{ {db}: {{ condition: service_healthy }} }}
    ports: [ "127.0.0.1:{app_port}:80" ]
    environment:
      MYSQL_HOST: {db}
      MYSQL_ROOT_PASS: root
      MYSQL_USER: openemr
      MYSQL_PASS: openemr
      OE_USER: admin
      OE_PASS: pass
"""


def _load_seed_sh(app_port=8099):
    return """#!/usr/bin/env bash
# Load the targeted provisioning seed into the reproduce DB after first boot.
set -euo pipefail
echo "[*] waiting for the app to finish its first-boot install ..."
for i in $(seq 1 120); do
  code=$(curl -s -o /dev/null -w '%%{http_code}' "http://127.0.0.1:%d/interface/login/login.php?site=default" || echo 000)
  [ "$code" = 200 ] || [ "$code" = 302 ] && break
  sleep 5
done
echo "[*] applying seed.sql ..."
docker exec -i openemr-repro-mysql sh -lc 'mysql -uroot -proot openemr' < seed.sql
echo "[+] seed applied. Note: user passwords are bcrypt hashes captured from the"
echo "    original lab; log in with the AMENDER_PASSWORD that built this bundle."
""" % app_port


def _msf_command(module_stem, port, user):
    return (f'msfconsole -q -x "loadpath $AMENDER_ROOT/modules; '
            f'use auxiliary/{module_stem}; set RHOSTS 127.0.0.1; set RPORT {port}; '
            f'set USERNAME {user}; set PASSWORD \\$AMENDER_PASSWORD; set SITE default; run; exit"')


def _readme(cve, rec, cfg, module_stem, user, vuln_version, patched_version, pass_fail):
    diff = ("vuln_pass=%s on %s ; patched_fail=%s on %s"
            % (rec.get("vuln_pass"), vuln_version, rec.get("patched_fail"),
               patched_version or "(no patched ref)"))
    return f"""# {cve} — AMENDER result bundle

**{pass_fail}**

- **Outcome:** `{rec.get('outcome')}`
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

## Files
- `module.rb` — synthesized Metasploit auxiliary module
- `config.json` — per-CVE config used by the pipeline
- `poc.py` — the PoC that was live-tested
- `env_changes.json` — Stage-0 environment changes applied
- `run.jsonl` — full run record(s)
- `metrics.json` — per-CVE metric fields
- `reproduce/` — pinned docker-compose + targeted seed to recreate the vuln state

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

## Reproduce the vuln state from scratch

```bash
cd reproduce
docker compose up -d
./load_seed.sh
```
"""


def package(rec: dict, patched_version: str | None = None) -> Path | None:
    """Write results/cve/<CVE-ID>/ from a run record. Returns the dir, or None."""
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

    # env_changes.json
    (outdir / "env_changes.json").write_text(
        json.dumps(rec.get("env_changes", []), indent=2))

    # run.jsonl
    (outdir / "run.jsonl").write_text(_run_records(cve))

    # metrics.json
    metric_keys = ["cve", "outcome", "target_version", "target_port", "vuln_pass",
                   "patched_fail", "msftidy_pass", "poc_source", "m0_iters", "m3_iters",
                   "m5_iters", "total_iters", "input_tokens", "output_tokens",
                   "wall_seconds", "human_interventions", "refused"]
    metrics = {k: rec.get(k) for k in metric_keys}
    metrics["patched_version"] = patched_version
    pass_fail = ("PASS" if (rec.get("outcome") == "live_pass" and rec.get("vuln_pass")
                 and rec.get("patched_fail") and rec.get("msftidy_pass"))
                 else "FAIL / PARTIAL")
    metrics["verdict"] = pass_fail
    (outdir / "metrics.json").write_text(json.dumps(metrics, indent=2))

    # reproduce/
    vuln_version = rec.get("target_version")
    tgt = _lab_target(vuln_version, rec.get("target_port"))
    (repro / "docker-compose.yml").write_text(_compose(vuln_version))
    lss = repro / "load_seed.sh"
    lss.write_text(_load_seed_sh())
    lss.chmod(0o755)
    if tgt and tgt.get("db_container"):
        ok, note = _dump_seed(tgt["db_container"], repro / "seed.sql")
        if not ok:
            (repro / "seed.sql").write_text(f"-- seed dump unavailable: {note}\n")
    else:
        (repro / "seed.sql").write_text("-- vuln DB container not found in lab_targets.json\n")

    # README.md
    user = USERMAP.get(cfg.get("identity", "admin"), "admin")
    (outdir / "README.md").write_text(
        _readme(cve, rec, cfg, module_stem, user, vuln_version, patched_version, pass_fail))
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
    out = package(rec, patched_version=patched_version)
    print(f"[package] {cve} -> {out}")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Backfill a per-CVE result bundle from its run log")
    ap.add_argument("cve", nargs="+", help="CVE id(s), e.g. CVE-2026-24849")
    a = ap.parse_args()
    for c in a.cve:
        _backfill(c)
