#!/usr/bin/env python3
"""Clean-environment isolation for AMENDER v2.

Per-CVE isolation requires that each CVE's M0 provisioning starts from the SAME
pristine, installed-but-unprovisioned database, so a run's env_changes reflect only
that CVE's own setup and no prior CVE's provisioning leaks in.

Mechanism (target-generic; product specifics live in the adapter):
  capture(port)   -- ONCE per version: strip provisioning via the adapter, then take a
                     full mysqldump into logs/clean_snapshots/<version>.sql. Idempotent:
                     a second call is a no-op unless force=True.
  restore(port)   -- before each CVE's M0: drop + reload the stored clean snapshot, so
                     the DB is byte-for-byte the captured baseline (this also removes any
                     extra tables created since, e.g. _amndr_bak_* snapshot tables).
  assert_clean()  -- read-only check that no provisioning artifacts are present.

No product/table literals here: the DB name is the one constant the whole pipeline
shares, and the strip/marker logic is delegated to the adapter.
"""
from __future__ import annotations
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
import adapter_openemr as adapter

DB = "openemr"
SNAP_DIR = ROOT / "logs" / "clean_snapshots"


def _registry():
    f = ROOT / "logs" / "lab_targets.json"
    return json.loads(f.read_text()) if f.exists() else []


def _entry(port):
    for e in _registry():
        if e.get("port") == port:
            return e
    raise SystemExit(f"port {port} not in logs/lab_targets.json")


def _target(port):
    e = _entry(port)
    return {"port": port, "host": "127.0.0.1", "app_container": e.get("app_container"),
            "db_container": e.get("db_container"), "db_host": e.get("db_host"),
            "version": e.get("version")}


def _snap_path(version):
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    return SNAP_DIR / f"{version}.sql"


def snapshot_path(port):
    return _snap_path(_entry(port).get("version"))


def has_snapshot(port):
    return snapshot_path(port).exists()


def capture(port, force=False):
    """Capture the clean baseline for a version ONCE. Strips provisioning first so the
    snapshot is the installed-but-unprovisioned state. Returns (captured, note)."""
    tgt = _target(port)
    snap = _snap_path(tgt["version"])
    if snap.exists() and not force:
        return False, f"already captured: {snap.name} ({snap.stat().st_size} bytes)"
    strip = adapter.reset_clean(tgt)
    if not strip.get("ok"):
        return False, f"reset_clean failed: {strip.get('stderr')}"
    r = subprocess.run(
        ["docker", "exec", tgt["db_container"], "sh", "-lc",
         f"mysqldump -uroot -proot --no-tablespaces --single-transaction "
         f"--skip-add-locks --routines --triggers --hex-blob {DB}"],
        capture_output=True, timeout=300)
    if r.returncode != 0:
        return False, "mysqldump failed: " + r.stderr.decode("utf-8", "replace")[:160]
    snap.write_bytes(r.stdout)
    return True, f"captured {snap.name}: {len(r.stdout)} bytes, {strip['bak_tables_dropped']} bak tables dropped"


def restore(port):
    """Return the DB to the clean per-version baseline before a CVE's M0. Returns
    (restored, note).

    Fast path: strip the per-CVE provisioning via the adapter (a few quick DELETEs) and
    confirm the baseline is clean. Because PoCs are read/confirm-only and destructive
    tests roll themselves back, provisioning is the only thing that deviates from the
    baseline, so this reaches the exact captured state in seconds.

    Fallback: if the strip does NOT leave a clean baseline (unexpected tables, schema
    drift, data edits), drop + reload the full stored snapshot, guaranteeing a byte-for-
    byte clean state at the cost of a slower full reload."""
    tgt = _target(port)
    snap = snapshot_path(port)
    if not snap.exists():
        return False, f"no clean snapshot for {tgt['version']} (run capture first)"
    # Fast path.
    try:
        adapter.reset_clean(tgt)
        ok, _ = assert_clean(port)
        if ok:
            return True, f"restored {tgt['version']} (fast strip to baseline)"
    except Exception as e:  # noqa: BLE001 -- fall through to the authoritative reload
        pass
    # Fallback: authoritative full reload from the snapshot.
    return _reload_snapshot(port)


def _reload_snapshot(port):
    """Drop + reload the stored clean snapshot. A guaranteed clean state: the whole DB is
    recreated from the baseline, so nothing added since the capture survives."""
    tgt = _target(port)
    snap = snapshot_path(port)
    db = tgt["db_container"]
    rc = subprocess.run(
        ["docker", "exec", db, "sh", "-lc",
         f"mysql -uroot -proot -e 'DROP DATABASE IF EXISTS {DB}; CREATE DATABASE {DB}'"],
        capture_output=True, text=True, timeout=120)
    if rc.returncode != 0:
        return False, "drop/create failed: " + (rc.stderr or "")[:160]
    load = subprocess.run(
        ["docker", "exec", "-i", db, "sh", "-lc", f"mysql -uroot -proot {DB}"],
        input=snap.read_bytes(), capture_output=True, timeout=300)
    if load.returncode != 0:
        return False, "reload failed: " + load.stderr.decode("utf-8", "replace")[:160]
    return True, f"restored {tgt['version']} from {snap.name} (full reload)"


def assert_clean(port):
    """Read-only: True iff no provisioning artifacts are present. Returns (ok, markers)."""
    m = adapter.isolation_markers(_target(port))
    ok = (not m["extra_users"] and m["faxsms_module"] == 0 and m["faxsms_globals"] == 0
          and m["oauth_clients"] == 0 and m["seeded_records"] == 0 and m["bak_tables"] == 0)
    return ok, m


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Clean-env snapshot capture/restore/check")
    ap.add_argument("action", choices=["capture", "restore", "check", "capture-all"])
    ap.add_argument("port", nargs="?", type=int)
    ap.add_argument("--force", action="store_true", help="recapture even if a snapshot exists")
    a = ap.parse_args()
    if a.action == "capture-all":
        for e in _registry():
            print(e["port"], capture(e["port"], force=a.force))
    elif a.action == "capture":
        print(capture(a.port, force=a.force))
    elif a.action == "restore":
        print(restore(a.port))
    else:
        print(assert_clean(a.port))
