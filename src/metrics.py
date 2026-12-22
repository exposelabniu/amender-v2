#!/usr/bin/env python3
"""AMENDER evaluation metrics.

Reads:
  logs/batch_results_2026.csv   (per-CVE pipeline outcomes)
  logs/training/amender.jsonl   (per-stage run log; token usage where instrumented)

Writes:
  logs/metrics_report.csv       (one row per CVE + the computed metrics)
and prints a summary (success rate by class, first-pass rate, false-positives caught,
mean attempts, mean wall-clock time, token totals).

Token usage is only present for runs recorded AFTER the llm_usage instrumentation landed; for
earlier runs the token columns are written as "not-recorded" and are NEVER fabricated or inferred.

Code-reuse metric (per CVE):
  - If a saved public source PoC exists (data/pocs/github_cve_<slug>.py), reuse is measured as the
    overlap of the synthesized artifact against that source.
  - Otherwise, for patch-grounded CVEs, overlap is measured against the saved advisory text
    (data/pocs/cve_<slug>.advisory.txt) as a proxy, clearly labelled, because the raw patch diff
    is referenced by URL (data/<slug>.json poc_url) and not stored locally.
  - line_reuse_pct = % of the synthesized artifact's non-blank lines that also appear in the source.
  - token_reuse_pct = % of the synthesized artifact's identifier tokens that also appear in source.

Usage:
  python3 src/metrics.py [--csv ...] [--jsonl ...] [--out logs/metrics_report.csv]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POCS = os.path.join(ROOT, "data", "pocs")

PASS_OUTCOMES = {"live_pass"}
CONFIRM_OUTCOMES = {"confirmed", "module_ready"}
GOOD_OUTCOMES = PASS_OUTCOMES | CONFIRM_OUTCOMES
NR = "not-recorded"


# --------------------------------------------------------------------------- helpers
def _int(v, default=0):
    try:
        return int(str(v).strip())
    except (ValueError, TypeError):
        return default


def _float(v):
    try:
        return float(str(v).strip())
    except (ValueError, TypeError):
        return None


def _slug(cve: str) -> str:
    return cve.lower().replace("-", "_")


def _lines(text: str):
    return [ln.strip() for ln in text.splitlines() if ln.strip()]


def _tokens(text: str):
    return set(re.findall(r"[A-Za-z0-9_]{2,}", text.lower()))


def _read(path: str):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _parse_ts(ts: str):
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


# --------------------------------------------------------------------------- loaders
def load_csv(path: str):
    rows = {}
    with open(path, encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            cve = (r.get("CVE_ID") or "").strip()
            if cve:
                rows[cve] = r
    return rows


def load_jsonl(path: str):
    """Group entries by CVE; return dict cve -> list[entry]."""
    by_cve = defaultdict(list)
    if not os.path.exists(path):
        return by_cve
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            cve = (e.get("cve") or "").strip()
            if cve:
                by_cve[cve].append(e)
    return by_cve


# --------------------------------------------------------------------------- code reuse
def reuse_metric(cve: str):
    """Return (basis, line_pct, token_pct, synth_name, source_name) or (basis, None,None,...)."""
    slug = _slug(cve)
    synth_path = os.path.join(POCS, f"synth_{slug}.py")
    synth = _read(synth_path)
    synth_name = f"synth_{slug}.py" if synth else None

    # prefer a saved public PoC; else the advisory text (patch proxy).
    # slug already looks like "cve_2026_34055"; files: github_<slug>.py, <slug>.advisory.txt
    pub = os.path.join(POCS, f"github_{slug}.py")
    adv = os.path.join(POCS, f"{slug}.advisory.txt")
    if os.path.exists(pub):
        source, source_name, basis = _read(pub), f"github_{slug}.py", "public_poc"
    elif os.path.exists(adv):
        source, source_name, basis = _read(adv), f"{slug}.advisory.txt", "advisory(patch-not-stored)"
    else:
        return ("no-source", None, None, synth_name, None)

    if not synth or not source:
        return (basis, None, None, synth_name, source_name)

    sl, src_l = set(_lines(synth)), set(_lines(source))
    st, src_t = _tokens(synth), _tokens(source)
    line_pct = round(100 * len(sl & src_l) / len(sl), 1) if sl else 0.0
    token_pct = round(100 * len(st & src_t) / len(st), 1) if st else 0.0
    return (basis, line_pct, token_pct, synth_name, source_name)


# --------------------------------------------------------------------------- per-CVE metrics
def module_line_count(module_path: str):
    if not module_path:
        return None
    p = module_path if os.path.isabs(module_path) else os.path.join(ROOT, module_path)
    txt = _read(p)
    return len(txt.splitlines()) if txt is not None else None


def per_cve_metrics(cve, row, entries):
    outcome = (row.get("outcome") or "").strip()
    vclass = (row.get("vuln_class") or "").strip() or "unknown"
    m3 = _int(row.get("m3_iters"))
    m5 = _int(row.get("m5_iters"))
    attempts = m3 + m5
    seconds = _float(row.get("seconds"))

    # wall-clock from the pipeline's own CSV seconds column. (The jsonl timestamp span is NOT
    # used as a fallback: amender.jsonl entries for a CVE can be days apart across re-runs, so a
    # span would overstate wall-clock. Blank seconds -> not-recorded rather than a fabricated span.)
    wall = seconds
    wall_src = "csv.seconds" if seconds is not None else None

    passed = outcome in GOOD_OUTCOMES
    first_pass = bool(passed and m3 == 0 and m5 == 0)

    # token usage from instrumented entries only
    in_tok = [e.get("input_tokens") for e in entries if e.get("input_tokens") is not None]
    out_tok = [e.get("output_tokens") for e in entries if e.get("output_tokens") is not None]
    tokens_recorded = bool(in_tok or out_tok)
    input_tokens = sum(in_tok) if in_tok else None
    output_tokens = sum(out_tok) if out_tok else None

    # false positive caught: a run/poc stage reported CONFIRMED (exit 0) but the CVE did NOT end as
    # a pass -> the pipeline did not accept that early confirmation (e.g. an admin confirm of a
    # privilege boundary that a low-priv re-test or later gate overturned). This is a structural
    # signal from the log, not a keyword match on free-text reasons (which gave false hits).
    confirmed_then = any(
        (str(e.get("result", "")).upper() == "CONFIRMED" or e.get("exit_code") == 0)
        and str(e.get("stage", "")).startswith(("poc", "run"))
        for e in entries
    )
    fp_caught = bool(confirmed_then and not passed)

    basis, line_reuse, token_reuse, synth_name, source_name = reuse_metric(cve)

    return {
        "cve": cve,
        "vuln_class": vclass,
        "outcome": outcome or NR,
        "first_pass": "yes" if first_pass else ("no" if passed else "n/a"),
        "m3_iters": m3,
        "m5_iters": m5,
        "attempts": attempts,
        "wall_clock_s": round(wall, 1) if wall is not None else NR,
        "wall_clock_src": wall_src or NR,
        "module_lines": module_line_count(row.get("module_path")) if module_line_count(row.get("module_path")) is not None else NR,
        "input_tokens": input_tokens if tokens_recorded else NR,
        "output_tokens": output_tokens if tokens_recorded else NR,
        "reuse_basis": basis,
        "line_reuse_pct": line_reuse if line_reuse is not None else NR,
        "token_reuse_pct": token_reuse if token_reuse is not None else NR,
        "source_artifact": source_name or NR,
        "synth_artifact": synth_name or NR,
        "false_positive_caught": "yes" if fp_caught else "no",
    }


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=os.path.join(ROOT, "logs", "batch_results_2026.csv"))
    ap.add_argument("--jsonl", default=os.path.join(ROOT, "logs", "training", "amender.jsonl"))
    ap.add_argument("--out", default=os.path.join(ROOT, "logs", "metrics_report.csv"))
    a = ap.parse_args()

    csv_rows = load_csv(a.csv)
    jsonl = load_jsonl(a.jsonl)

    metrics = [per_cve_metrics(cve, row, jsonl.get(cve, [])) for cve, row in sorted(csv_rows.items())]

    cols = ["cve", "vuln_class", "outcome", "first_pass", "m3_iters", "m5_iters", "attempts",
            "wall_clock_s", "wall_clock_src", "module_lines", "input_tokens", "output_tokens",
            "reuse_basis", "line_reuse_pct", "token_reuse_pct", "source_artifact",
            "synth_artifact", "false_positive_caught"]
    with open(a.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(metrics)

    _summary(metrics, a.out)


def _summary(metrics, out_path):
    total = len(metrics)
    passed = [m for m in metrics if m["outcome"] in PASS_OUTCOMES]
    confirmed_plus = [m for m in metrics if m["outcome"] in GOOD_OUTCOMES]

    # success rate by class (live_pass / all attempted in that class)
    by_class = defaultdict(lambda: [0, 0, 0])  # class -> [total, live_pass, confirmed+]
    for m in metrics:
        c = by_class[m["vuln_class"]]
        c[0] += 1
        if m["outcome"] in PASS_OUTCOMES:
            c[1] += 1
        if m["outcome"] in GOOD_OUTCOMES:
            c[2] += 1

    fp = sum(1 for m in metrics if m["false_positive_caught"] == "yes")
    fpass = [m for m in confirmed_plus if m["first_pass"] == "yes"]
    first_pass_rate = (100 * len(fpass) / len(confirmed_plus)) if confirmed_plus else 0.0

    att = [m["attempts"] for m in confirmed_plus]
    mean_attempts = sum(att) / len(att) if att else 0.0
    # mean/median over CVEs with an actual recorded pipeline run (>0s); 0s are skip/triage rows.
    times = sorted(m["wall_clock_s"] for m in metrics
                   if isinstance(m["wall_clock_s"], (int, float)) and m["wall_clock_s"] > 0)
    mean_time = sum(times) / len(times) if times else None
    median_time = times[len(times) // 2] if times else None

    tok_recorded = [m for m in metrics if m["input_tokens"] != NR]
    in_sum = sum(m["input_tokens"] for m in tok_recorded) if tok_recorded else 0
    out_sum = sum(m["output_tokens"] for m in tok_recorded) if tok_recorded else 0

    reuse_vals = [m["line_reuse_pct"] for m in metrics if isinstance(m["line_reuse_pct"], (int, float))]
    mean_reuse = sum(reuse_vals) / len(reuse_vals) if reuse_vals else None

    L = []
    L.append("# AMENDER metrics summary")
    L.append("")
    L.append(f"- CVEs in report: **{total}**")
    L.append(f"- live_pass: **{len(passed)}** ({100*len(passed)/total:.1f}%)")
    L.append(f"- confirmed+ (incl. live): **{len(confirmed_plus)}** ({100*len(confirmed_plus)/total:.1f}%)")
    L.append(f"- first-pass rate: **{first_pass_rate:.1f}%** "
             f"({len(fpass)}/{len(confirmed_plus)} of confirmed+ needed no M3/M5 correction)")
    L.append(f"- false-positives caught: **{fp}** "
             f"(a run/poc stage confirmed but the CVE did not end as a pass)")
    L.append(f"- mean attempts (M3+M5): **{mean_attempts:.2f}** (over confirmed+ CVEs)")
    L.append(f"- wall-clock on >0s runs: mean **{f'{mean_time:.1f}s' if mean_time is not None else NR}**, "
             f"median **{f'{median_time:.1f}s' if median_time is not None else NR}** "
             f"({len(times)} CVEs with a recorded run time)")
    L.append(f"- token usage recorded for: **{len(tok_recorded)}/{total}** CVEs "
             f"(input={in_sum}, output={out_sum}); the rest are **{NR}** "
             f"(runs predate the llm_usage instrumentation — never fabricated)")
    L.append(f"- mean line-reuse: **{f'{mean_reuse:.1f}%' if mean_reuse is not None else NR}** "
             f"({len(reuse_vals)} CVEs with a saved source; patch-grounded rows compare vs the "
             f"advisory because the raw patch is not stored locally)")
    L.append("")
    L.append("## success rate by vuln class  (live_pass / confirmed+ / total)")
    L.append("")
    L.append("| class | live_pass | confirmed+ | total | live% | confirmed+% |")
    L.append("|---|---|---|---|---|---|")
    for c in sorted(by_class):
        t, lp, cp = by_class[c]
        L.append(f"| {c} | {lp} | {cp} | {t} | {100*lp/t:.0f}% | {100*cp/t:.0f}% |")
    L.append("")
    L.append(f"per-CVE report: `{os.path.relpath(out_path, ROOT)}`")

    text = "\n".join(L)
    print(text)
    summary_path = os.path.join(os.path.dirname(out_path), "metrics_summary.md")
    with open(summary_path, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")
    print(f"\nsummary written to: {summary_path}")


if __name__ == "__main__":
    main()
