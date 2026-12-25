#!/usr/bin/env python3
"""Per-CVE JSON run logging for AMENDER v2.

One record per attempt, appended to logs/runs/<cve>.jsonl, with EXACTLY these fields:

  cve, attempt, outcome, fail_reason, target_version, target_port,
  m0_iters, m3_iters, m5_iters, total_iters, input_tokens, output_tokens,
  wall_seconds, human_interventions, env_changes[], poc_source,
  msftidy_pass, vuln_pass, patched_fail, refused, module_path,
  clean_env_restored, env_isolation_ok, env_isolation{},
  cpu_seconds, peak_memory_mb
"""
from __future__ import annotations
import json, os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNS = ROOT / "logs" / "runs"

FIELDS = ["cve", "attempt", "outcome", "fail_reason", "target_version", "target_port",
          "m0_iters", "m3_iters", "m5_iters", "total_iters", "input_tokens",
          "output_tokens", "wall_seconds", "human_interventions", "env_changes",
          "poc_source", "msftidy_pass", "vuln_pass", "patched_fail", "refused",
          "module_path", "clean_env_restored", "env_isolation_ok", "env_isolation",
          "cpu_seconds", "peak_memory_mb"]

DEFAULTS = {"attempt": 1, "outcome": "", "fail_reason": "", "target_version": None,
            "target_port": None, "m0_iters": 0, "m3_iters": 0, "m5_iters": 0,
            "total_iters": 0, "input_tokens": 0, "output_tokens": 0,
            "wall_seconds": 0.0, "human_interventions": 0, "env_changes": [],
            "poc_source": "", "msftidy_pass": False, "vuln_pass": False,
            "patched_fail": False, "refused": False, "module_path": None,
            "clean_env_restored": False, "env_isolation_ok": False,
            "env_isolation": {}, "cpu_seconds": 0.0, "peak_memory_mb": 0.0}


def new_record(cve, **kw):
    r = {"cve": cve}
    for f in FIELDS:
        if f == "cve":
            continue
        r[f] = kw.get(f, DEFAULTS[f])
    return r


def _path(cve):
    return RUNS / f"{cve.lower()}.jsonl"


def next_attempt(cve):
    p = _path(cve)
    if not p.exists():
        return 1
    return sum(1 for _ in p.open()) + 1


def write(record):
    """Append one record (exact schema, exact field order) to logs/runs/<cve>.jsonl."""
    RUNS.mkdir(parents=True, exist_ok=True)
    assert set(record) == set(FIELDS), (
        "record fields mismatch: missing=%s extra=%s"
        % (set(FIELDS) - set(record), set(record) - set(FIELDS)))
    ordered = {f: record[f] for f in FIELDS}
    with _path(record["cve"]).open("a", encoding="utf-8") as f:
        f.write(json.dumps(ordered) + "\n")
    return _path(record["cve"])
