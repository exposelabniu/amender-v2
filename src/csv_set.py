#!/usr/bin/env python3
"""Atomic single-row updater for logs/batch_results_2026.csv.
Usage: python3 src/csv_set.py CVE-2026-XXXXX field=value [field=value ...]
Creates the row if absent (filling CVE_ID + given fields, blanks elsewhere).
Fields: CVE_ID,chosen_target,chosen_version,poc_source,vuln_class,provisioned,
stage_reached,outcome,m3_iters,m5_iters,live_test,fail_reason,module_path,seconds
"""
import csv, os, sys, tempfile
from pathlib import Path

FIELDS = ["CVE_ID","chosen_target","chosen_version","poc_source","vuln_class",
          "provisioned","stage_reached","outcome","m3_iters","m5_iters","live_test",
          "fail_reason","module_path","seconds"]
PATH = Path(__file__).resolve().parent.parent / "logs" / "batch_results_2026.csv"


def main():
    cve = sys.argv[1]
    updates = {}
    for kv in sys.argv[2:]:
        k, _, v = kv.partition("=")
        updates[k] = v
    rows = list(csv.reader(open(PATH)))
    hdr = rows[0]
    idx = {name: i for i, name in enumerate(hdr)}
    found = False
    for r in rows[1:]:
        if r and r[0] == cve:
            for k, v in updates.items():
                if k in idx:
                    while len(r) < len(hdr):
                        r.append("")
                    r[idx[k]] = v
            found = True
            break
    if not found:
        r = [""] * len(hdr)
        r[idx["CVE_ID"]] = cve
        for k, v in updates.items():
            if k in idx:
                r[idx[k]] = v
        rows.append(r)
    fd, tmp = tempfile.mkstemp(dir=str(PATH.parent))
    with os.fdopen(fd, "w", newline="") as f:
        csv.writer(f).writerows(rows)
    os.replace(tmp, PATH)
    print("ok:", cve, updates.get("outcome", ""))


if __name__ == "__main__":
    main()
