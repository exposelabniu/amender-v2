#!/usr/bin/env python3
"""
AMENDER DB snapshot/restore helper for read/confirm-only testing of DESTRUCTIVE bugs.

Wrap a destructive confirm (delete/update SQLi, IDOR delete/update) in:
    snap = snapshot(port, tables)        # mysqldump the affected table(s)
    <seed a throwaway row, trigger the destructive op against it>
    proof = restore(port, snap, tables)  # restore + report before/after/restored row counts

So the vulnerability is proven on a seeded throwaway row and the DB is rolled back to its
exact prior state. Nothing in the real dataset is modified.

Container map keyed by the lab HTTP port.
"""
from __future__ import annotations
import subprocess, time, os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRATCH = os.environ.get("AMENDER_SCRATCH",
                         "/tmp/claude-1000/-home-rezwan-openemr-lab/dd24d9c9-f412-4e7b-88e9-3707ee7d3609/scratchpad")

# No hardcoded ports: populated from logs/lab_targets.json by _merge_lab_targets().
DB_CONTAINER = {}


def _merge_lab_targets():
    """Auto-register any ports stood up by the openemr-version-installer skill
    (logs/lab_targets.json), so builds added after this file was written are
    usable without editing the hardcoded map above."""
    import json
    f = ROOT / "logs" / "lab_targets.json"
    if not f.exists():
        return
    try:
        for e in json.loads(f.read_text()):
            p, c = e.get("port"), e.get("db_container")
            if p and c:
                DB_CONTAINER.setdefault(int(p), c)
    except Exception:
        pass


_merge_lab_targets()
DB = "openemr"


def _sh(container, cmd, inp=None):
    return subprocess.run(["docker", "exec", "-i", container, "sh", "-lc", cmd],
                          input=inp, capture_output=True, text=True, timeout=180)


def row_count(port, table, where="1"):
    c = DB_CONTAINER[port]
    sql = f"SELECT COUNT(*) FROM {DB}.`{table}` WHERE {where}"
    r = _sh(c, f"mysql -uroot -proot -N -e {_q(sql)}")
    try:
        return int((r.stdout or "0").strip() or 0)
    except ValueError:
        return -1


def _bak(table):
    return f"_amndr_bak_{table}"[:64]


def snapshot(port, tables):
    """Fast in-engine snapshot: copy each table's rows into a backup table. Returns the
    list of snapshotted tables (the token passed to restore). No data leaves MySQL."""
    c = DB_CONTAINER[port]
    stmts = ["SET FOREIGN_KEY_CHECKS=0;"]
    for t in tables:
        b = _bak(t)
        stmts.append(f"DROP TABLE IF EXISTS `{b}`;")
        stmts.append(f"CREATE TABLE `{b}` AS SELECT * FROM `{t}`;")
    sql = " ".join(stmts)
    r = _sh(c, f"mysql -uroot -proot {DB} -e {_q(sql)}")
    if r.returncode != 0:
        raise RuntimeError(f"snapshot failed: {r.stderr[:200]}")
    return list(tables)


def restore(port, tables, _ignored=None):
    """Restore each table's rows from its backup table, then drop the backups."""
    c = DB_CONTAINER[port]
    stmts = ["SET FOREIGN_KEY_CHECKS=0;"]
    for t in tables:
        b = _bak(t)
        stmts.append(f"DELETE FROM `{t}`;")
        stmts.append(f"INSERT INTO `{t}` SELECT * FROM `{b}`;")
        stmts.append(f"DROP TABLE IF EXISTS `{b}`;")
    sql = " ".join(stmts)
    r = _sh(c, f"mysql -uroot -proot {DB} -e {_q(sql)}")
    if r.returncode != 0:
        raise RuntimeError(f"restore failed: {r.stderr[:200]}")
    return True


def _q(s):
    return "'" + s.replace("'", "'\\''") + "'"


if __name__ == "__main__":
    import sys
    # quick self-test: snapshot a table, show count
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    table = sys.argv[2] if len(sys.argv) > 2 else "pnotes"
    print("count:", row_count(port, table))
    s = snapshot(port, [table])
    print("snapshot:", s, Path(s).stat().st_size, "bytes")
