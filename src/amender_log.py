#!/usr/bin/env python3
"""Append one atomic entry to logs/training/amender.jsonl (every attempt, pass or fail).

Usage:
  python3 src/amender_log.py --cve CVE-2026-XXXXX --stage live_test \
      --cmd "<command>" --exit 0 --output "<snippet>" --reason "<one-line>" [--iter 1]
Password is never logged; pass the command already redacted.
"""
import argparse, json, os, sys, time, fcntl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(ROOT, "logs", "training", "amender.jsonl")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cve", required=True)
    ap.add_argument("--stage", required=True)
    ap.add_argument("--cmd", default="")
    ap.add_argument("--exit", dest="exit_code", type=int, default=0)
    ap.add_argument("--output", default="")
    ap.add_argument("--reason", default="")
    ap.add_argument("--iter", dest="iteration", type=int, default=1)
    ap.add_argument("--diagnosis", default=None)
    ap.add_argument("--change", default=None)
    a = ap.parse_args()

    entry = {
        "cve": a.cve,
        "stage": a.stage,
        "iteration": a.iteration,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "command_run": a.cmd,
        "exit_code": a.exit_code,
        "output_snippet": a.output[:1200],
        "llm_diagnosis": a.diagnosis,
        "change_made": a.change,
        "result": a.reason,
    }
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    line = json.dumps(entry) + "\n"
    with open(LOG, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(line)
        fcntl.flock(f, fcntl.LOCK_UN)
    sys.stderr.write("logged %s/%s exit=%d\n" % (a.cve, a.stage, a.exit_code))


if __name__ == "__main__":
    main()
