#!/usr/bin/env python3
"""
AMENDER v2 batch orchestrator — FULL 2026 coverage pass.

Routes every CVE in openemr_cves.csv whose ID year is >= 2026 to the installed
build inside its affected range (REAL version.php patch level), then drives the
per-CVE pipeline (Stage 0 -> M1 -> M3 -> M4 -> M5 -> live msfconsole) through the
existing AMENDER scripts. Exception-wrapped per CVE, resumable, wave-capped.

Writes ONE row per CVE to logs/batch_results_2026.csv (schema below).

Usage:
  python3 src/batch_2026.py --route-only          # classify all, write CSV, no exec
  python3 src/batch_2026.py --wave 5              # run up to 5 non-terminal CVEs
  python3 src/batch_2026.py --wave 5 --have-config-only   # only CVEs with a config

Password: AMENDER_PASSWORD env (never written to disk). Not needed for --route-only.
"""
from __future__ import annotations
import argparse, csv, os, re, subprocess, sys, time, traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # allow `import batch_exec` under -I
ROOT = Path(__file__).resolve().parent.parent
CSV_IN = ROOT / "openemr_cves_2026.csv"
CSV_OUT = ROOT / "logs" / "batch_results_2026.csv"

# --- REAL installed builds: version.php (major.minor.patch.realpatch) -> port ---
# Verified live via `docker exec ... grep v_ version.php` on 2026-11-27.
INSTALLED = {
    (5, 0, 1, 3): 8082,   # openemr-5x-app            (5.0.1.3)
    (7, 0, 2, 2): 8080,   # openemr-lab-openemr-1     (7.0.2.2)
    (7, 0, 3, 4): 8084,   # openemr-703-lab           (7.0.3.4)
    (7, 0, 4, 0): 8081,   # openemr-lab-704           (7.0.4.0)
    (8, 0, 0, 0): 8085,   # openemr-800src-app        (8.0.0.0 unpatched source)
    (8, 0, 0, 3): 8083,   # openemr-800-lab           (8.0.0.3  docker tag 8.0.0)
    (8, 2, 0, 0): 8086,   # openemr-820-lab           (8.2.0.0)
}
HOST = "127.0.0.1"
FIELDS = ["CVE_ID", "chosen_target", "chosen_version", "poc_source", "vuln_class",
          "provisioned", "stage_reached", "outcome", "m3_iters", "m5_iters",
          "live_test", "fail_reason", "module_path", "seconds"]

# Outcomes that are DONE — never retried on resume.
TERMINAL = {"live_pass", "module_ready", "confirmed", "exhausted", "no_poc",
            "needs_unrealistic_config", "no_local_target", "out_of_scope", "env_error"}


def ver_tuple(s: str):
    parts = re.findall(r"\d+", s)
    if not parts:
        return None
    t = [int(x) for x in parts[:4]]
    while len(t) < 4:
        t.append(0)
    return tuple(t)


def parse_range(aff: str):
    """Return a predicate(ver_tuple)->bool for the affected range, or None if unparseable."""
    aff = (aff or "").strip()
    if not aff:
        return None
    lo = hi = None
    lo_incl = hi_incl = False
    exact = None
    # patterns: '< X', '<= X', '>= A < B', '>= A', exact 'X'
    m_ge = re.search(r">=\s*([\d.]+)", aff)
    m_gt = re.search(r">\s*([\d.]+)", aff.replace(">=", ""))
    m_le = re.search(r"<=\s*([\d.]+)", aff)
    m_lt = re.search(r"<\s*([\d.]+)", aff.replace("<=", ""))
    if m_ge:
        lo = ver_tuple(m_ge.group(1)); lo_incl = True
    elif m_gt:
        lo = ver_tuple(m_gt.group(1)); lo_incl = False
    if m_le:
        hi = ver_tuple(m_le.group(1)); hi_incl = True
    elif m_lt:
        hi = ver_tuple(m_lt.group(1)); hi_incl = False
    if lo is None and hi is None:
        # maybe a bare exact version like "8.0.0"
        v = ver_tuple(aff)
        if v is None:
            return None
        exact = v
    def pred(t):
        if exact is not None:
            return t == exact
        if lo is not None:
            if lo_incl and t < lo:
                return False
            if not lo_incl and t <= lo:
                return False
        if hi is not None:
            if hi_incl and t > hi:
                return False
            if not hi_incl and t >= hi:
                return False
        return True
    return pred


def route(aff: str):
    """Pick the highest installed build satisfying the range. -> (ver_tuple, port) or (None, reason)."""
    pred = parse_range(aff)
    if pred is None:
        return None, f"affected range empty/unparseable {aff!r} - cannot place on an installed build"
    cands = [v for v in INSTALLED if pred(v)]
    if not cands:
        return None, f"no installed build satisfies range {aff!r} (installed: {sorted(INSTALLED)})"
    best = max(cands)
    return best, INSTALLED[best]


def year_of(cve: str):
    m = re.search(r"CVE-(\d{4})-", cve or "")
    return int(m.group(1)) if m else 0


def slug(cve: str):
    return cve.lower().replace("-", "_")


def load_existing():
    rows = {}
    if CSV_OUT.exists():
        with open(CSV_OUT, newline="") as f:
            for r in csv.DictReader(f):
                rows[r["CVE_ID"]] = r
    return rows


def write_rows(rows_by_cve, order):
    CSV_OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(CSV_OUT, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for cve in order:
            r = rows_by_cve.get(cve)
            if r:
                w.writerow({k: r.get(k, "") for k in FIELDS})


def blank_row(cve):
    return {k: "" for k in FIELDS} | {"CVE_ID": cve, "poc_source": "none",
            "stage_reached": "none", "outcome": "", "m3_iters": "0",
            "m5_iters": "0", "live_test": "na", "seconds": "0.0", "provisioned": ""}


def classify(cve_rows):
    """Routing pass: assign target/outcome for every in-scope CVE. No execution."""
    out = {}
    order = []
    for src in cve_rows:
        cve = src["CVE_ID"]
        order.append(cve)
        row = blank_row(cve)
        if year_of(cve) < 2026:
            row["outcome"] = "out_of_scope"
            row["fail_reason"] = "CVE year < 2026"
            out[cve] = row
            continue
        ver, port_or_reason = route(src.get("Affected_Versions", ""))
        if ver is None:
            row["outcome"] = "no_local_target"
            row["fail_reason"] = port_or_reason
            out[cve] = row
            continue
        row["chosen_version"] = ".".join(map(str, ver))
        row["chosen_target"] = f"http://{HOST}:{port_or_reason}"
        has_cfg = (ROOT / "data" / f"{slug(cve)}.json").exists()
        row["poc_source"] = "config-present" if has_cfg else "needs-synthesis"
        row["outcome"] = "pending"   # non-terminal: a wave will pick it up
        row["fail_reason"] = "" if has_cfg else "config/PoC not yet synthesized"
        out[cve] = row
    return out, order


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--route-only", action="store_true")
    ap.add_argument("--wave", type=int, default=0, help="run up to N non-terminal CVEs")
    ap.add_argument("--have-config-only", action="store_true",
                    help="in a wave, only process CVEs that already have data/<slug>.json")
    args = ap.parse_args()

    src_rows = [r for r in csv.DictReader(open(CSV_IN)) if year_of(r["CVE_ID"]) >= 2026]
    fresh, order = classify(src_rows)

    existing = load_existing()
    # Merge: keep terminal existing rows; otherwise take fresh classification.
    merged = {}
    for cve in order:
        ex = existing.get(cve)
        if ex and ex.get("outcome") in TERMINAL:
            merged[cve] = ex
        else:
            merged[cve] = fresh[cve]

    if args.route_only or args.wave == 0:
        write_rows(merged, order)
        summarize(merged, order)
        return

    # Wave execution handled by process_cve (requires AMENDER_PASSWORD).
    from batch_exec import process_cve  # noqa
    if not os.environ.get("AMENDER_PASSWORD"):
        sys.exit("AMENDER_PASSWORD not set — required for an execution wave.")
    todo = [cve for cve in order if merged[cve]["outcome"] not in TERMINAL]
    if args.have_config_only:
        todo = [c for c in todo if (ROOT / "data" / f"{slug(c)}.json").exists()]
    todo = todo[: args.wave]
    print(f"[wave] processing {len(todo)}: {todo}")
    for cve in todo:
        try:
            merged[cve] = process_cve(cve, merged[cve], INSTALLED, HOST)
        except Exception as e:  # one failure never kills the batch
            merged[cve]["outcome"] = "exhausted"
            merged[cve]["fail_reason"] = f"orchestrator exception: {e!r}"[:300]
            traceback.print_exc()
        write_rows(merged, order)  # checkpoint after each CVE
    summarize(merged, order)


def summarize(merged, order):
    from collections import Counter
    counts = Counter(merged[c]["outcome"] for c in order)
    attempted = sum(1 for c in order if merged[c]["outcome"] != "pending")
    print("\n===== 2026 COVERAGE SUMMARY =====")
    print(f"total in scope   : {len(order)}")
    print(f"attempted        : {attempted}")
    print(f"module_ready     : {counts.get('module_ready',0)}")
    print(f"live_pass        : {counts.get('live_pass',0)}")
    print(f"confirmed        : {counts.get('confirmed',0)}")
    print(f"exhausted        : {counts.get('exhausted',0)}")
    print(f"no_poc           : {counts.get('no_poc',0)}")
    print(f"needs_unrealistic_config : {counts.get('needs_unrealistic_config',0)}")
    print(f"no_local_target  : {counts.get('no_local_target',0)}")
    print(f"out_of_scope     : {counts.get('out_of_scope',0)}")
    print(f"pending (unrun)  : {counts.get('pending',0)}")
    print("\n--- grouped fail_reason ---")
    fr = Counter((merged[c]["fail_reason"] or "(none)")[:70] for c in order
                 if merged[c]["outcome"] not in ("live_pass", "module_ready", "confirmed"))
    for reason, n in fr.most_common():
        print(f"  {n:3}  {reason}")
    print(f"\nCSV: {CSV_OUT}")


if __name__ == "__main__":
    main()
