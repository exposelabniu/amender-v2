#!/usr/bin/env python3
"""
AMENDER M3 – PoC Correction Loop
==================================
Invoked when run_poc.py exits with code 2 (PoC logic fail).

Uses the `claude` CLI (Claude Code) as the LLM backend — no separate API
key required; runs on your existing Claude Code subscription.

Usage:
    python3 correct_poc.py <poc_path> <error_log_path> [--cve CVE-XXXX-XXXXX]
                           [--target http://...] [--user admin] [--site default]
                           [--probe-file /etc/passwd] [--max-iter 50]
                           [--model claude-opus-5-6]

Exit codes (mirrors run_poc.py contract):
    0  CONFIRMED   — a corrected PoC reached CONFIRMED within the iteration budget
    2  EXHAUSTED   — all iterations used, still failing
    3  ENV_ERROR   — environment / CLI problem; do not retry automatically
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess

import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from llm_usage import query_claude, usage_fields  # noqa: E402
import sys
import tempfile
import textwrap
import time
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Optional import: reuse the project's logger if available on sys.path
# ---------------------------------------------------------------------------
try:
    from logger import write_entry as _log_entry          # noqa: F401
except ImportError:
    def _log_entry(**kwargs):                              # type: ignore[misc]
        """Fallback: write directly to the JSONL file."""
        log_dir = Path("logs/training")
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "amender.jsonl"
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(kwargs) + "\n")

# ---------------------------------------------------------------------------
# Credential redaction (keep in sync with logger.py)
# ---------------------------------------------------------------------------
_REDACT_PATTERNS = [
    re.compile(r'(?i)(clearPass|password|pass|token|secret|key)\s*[=:]\s*\S+'),
    re.compile(r'(?i)-P\s+\S+'),
    re.compile(r'(?i)--password\s+\S+'),
]


def _redact(text: str) -> str:
    if not text:
        return text
    for pat in _REDACT_PATTERNS:
        text = pat.sub(
            lambda m: m.group(0).split("=")[0].split(":")[0].split()[-1] + "=[REDACTED]",
            text,
        )
    return text


def _sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except FileNotFoundError:
        return "missing"


# ---------------------------------------------------------------------------
# Claude CLI backend
# ---------------------------------------------------------------------------

def _check_claude_cli() -> None:
    """Exit with ENV_ERROR if `claude` is not on PATH."""
    if not shutil.which("claude"):
        print(
            "[M3] ERROR: `claude` CLI not found in PATH.\n"
            "       Make sure Claude Code is installed and `claude` is accessible.\n"
            "       Try: which claude  (or)  claude --version",
            file=sys.stderr,
        )
        sys.exit(3)


def _query_llm(user_message: str, model: str = "claude-opus-5-6"):
    """
    Send a prompt to the `claude` CLI in non-interactive (print) mode, capturing token usage.
    The system instructions are prepended to the user message because the `claude -p` interface
    takes a single prompt string.

    Returns (response_text, usage_dict_or_None). Raises RuntimeError on CLI failure.
    """
    full_prompt = f"{_SYSTEM_PROMPT}\n\n---\n\n{user_message}"
    return query_claude(full_prompt, system=None, model=model, timeout=300)


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = textwrap.dedent("""\
    You are AMENDER, an expert vulnerability researcher and Python developer.
    Your task is to fix a Python proof-of-concept (PoC) exploit so that it
    successfully demonstrates the vulnerability against the target.

    Correction method = reflection by WHOLE-FILE REWRITE:
    1. Output the COMPLETE corrected PoC file, in full, ready to save and run
       as-is. Rewrite the whole file — NEVER a unified diff or patch.
    2. Wrap the file in a single ```python ... ``` fence and output nothing
       outside it (no prose, no explanations).
    3. Make the smallest set of changes that fixes the reported failure.
    4. Never remove safety guards; never change the target URL, credentials,
       or file paths unless they are clearly the source of the bug.
    5. If you cannot determine a fix, output exactly: CANNOT_FIX
""")


def _build_user_message(poc_source: str, error_output: str, iteration: int) -> str:
    return textwrap.dedent(f"""\
        ## Iteration {iteration}

        ### PoC source (current version)
        ```python
        {poc_source}
        ```

        ### Error / failure output
        ```
        {error_output[:3000]}
        ```

        Return the COMPLETE corrected PoC file (whole-file rewrite, no diff).
    """)


def _extract_file(llm_text: str) -> str:
    """Pull the full file body from the model's reply: the contents of a single
    fenced code block if present, else the raw text. Whole-file rewrite — no
    diff/patch parsing."""
    m = re.search(r"```(?:python|py)?\s*\n(.*?)```", llm_text, re.DOTALL)
    body = m.group(1) if m else llm_text
    return body.strip("\n") + "\n"


def _signal(exit_code: int, output: str) -> tuple:
    """Key response signal for the convergence check: exit code, output length,
    and the last non-empty line (status/confirm/fail marker)."""
    lines = [ln for ln in output.strip().splitlines() if ln.strip()]
    return (exit_code, len(output), lines[-1][:160] if lines else "")


# ---------------------------------------------------------------------------
# Run the PoC and capture exit code + output
# ---------------------------------------------------------------------------

def _run_poc(
    poc_path: Path,
    target: str,
    user: str,
    password: str,
    probe_file: str,
    site: str,
) -> tuple[int, str]:
    """Run the PoC script; return (exit_code, combined_output)."""
    cmd = [
        sys.executable, str(poc_path),
        "-t", target,
        "-u", user,
        "-P", password,
        "-f", probe_file,
        "--site", site,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        combined = (result.stdout + result.stderr).strip()
        return result.returncode, combined
    except subprocess.TimeoutExpired:
        return 3, "PoC timed out after 60 s"
    except Exception as exc:  # noqa: BLE001
        return 3, str(exc)


# ---------------------------------------------------------------------------
# Main correction loop
# ---------------------------------------------------------------------------

def correction_loop(
    poc_path: Path,
    error_log_path: Optional[Path],
    *,
    cve: str,
    target: str,
    user: str,
    password: str,
    probe_file: str,
    site: str,
    model: str = "claude-opus-5-6",
    max_iter: int = 50,
    usage_sink=None,
) -> int:
    """
    Drive the LLM correction loop.
    Returns 0 on CONFIRMED, 2 on EXHAUSTED, 3 on ENV_ERROR.

    If `usage_sink` (a llm_usage.UsageAccumulator) is given, the real token usage from
    every model call made here is accumulated into it.
    """
    _check_claude_cli()

    # Seed error from the log file if provided.
    if error_log_path and error_log_path.exists():
        initial_error = error_log_path.read_text(encoding="utf-8", errors="replace")
    else:
        initial_error = "PoC exited with code 2 (logic failure). No error log provided."

    current_error = initial_error
    prev_signal = None          # for the convergence (stuck-loop) check

    print(f"[M3] Starting correction loop — CVE {cve}, max {max_iter} iterations.")
    print(f"[M3] PoC:   {poc_path}")
    print(f"[M3] Model: {model}  (via `claude` CLI)")

    for iteration in range(1, max_iter + 1):
        print(f"\n[M3] ── Iteration {iteration}/{max_iter} ──────────────────────────────")
        poc_source = poc_path.read_text(encoding="utf-8", errors="replace")
        sha_before = _sha256(poc_path)

        # ── Ask LLM for a fix ─────────────────────────────────────────────
        print("[M3]  Querying `claude` CLI …")
        try:
            llm_text, llm_usage = _query_llm(
                _build_user_message(poc_source, current_error, iteration),
                model=model,
            )
            if usage_sink is not None:
                usage_sink.add(llm_usage)
        except Exception as exc:  # noqa: BLE001
            msg = f"claude CLI error: {exc}"
            print(f"[M3]  ERROR: {msg}", file=sys.stderr)
            _log_entry(
                cve=cve, stage="poc_correction", iteration=iteration,
                poc_path=str(poc_path),
                timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                input_state_sha=sha_before,
                command_run="[claude CLI query]",
                exit_code=3,
                output_snippet=msg[:400],
                llm_diagnosis=msg,
                change_made=None,
                result="ENV_ERROR",
            )
            return 3

        print(f"[M3]  LLM response ({len(llm_text)} chars):")
        print(textwrap.indent(llm_text[:600], "        "))

        # ── CANNOT_FIX guard ──────────────────────────────────────────────
        if llm_text.strip() == "CANNOT_FIX":
            diagnosis = "LLM declared CANNOT_FIX — no diff produced."
            print(f"[M3]  {diagnosis}")
            _log_entry(
                cve=cve, stage="poc_correction", iteration=iteration,
                poc_path=str(poc_path),
                timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                input_state_sha=sha_before,
                command_run="[claude CLI query]",
                exit_code=2,
                output_snippet=_redact(current_error[:400]),
                llm_diagnosis=diagnosis,
                change_made=None,
                result="EXHAUSTED",
                **usage_fields(llm_usage),
            )
            return 2

        # ── Whole-file rewrite: take the complete file the model returned ──
        new_source = _extract_file(llm_text)
        reasoning = ""
        fence = re.search(r"```(?:python|py)?\s*\n.*?```", llm_text, re.DOTALL)
        if fence:
            reasoning = (llm_text[:fence.start()] + " " + llm_text[fence.end():]).strip()
        llm_diagnosis_full = (
            f"[LLM reasoning]\n{reasoning}\n\n[Rewritten file head]\n{new_source[:600]}"
            if reasoning
            else f"[whole-file rewrite — no reasoning text]\n{new_source[:600]}"
        )
        if len(new_source.strip()) < 20:
            print("[M3]  model returned an empty/degenerate file — feeding back.")
            current_error = ("Your reply did not contain a complete PoC file. "
                             "Return the WHOLE corrected file in a python fence.\n\n"
                             f"Original error:\n{initial_error}")
            continue

        poc_path.write_text(new_source, encoding="utf-8")   # overwrite wholesale
        sha_after = _sha256(poc_path)
        print(f"[M3]  Wrote rewritten PoC ({len(new_source)} bytes). SHA {sha_before} → {sha_after}")

        # ── Re-run the PoC ────────────────────────────────────────────────
        print("[M3]  Re-running PoC …")
        exit_code, run_output = _run_poc(
            poc_path, target, user, password, probe_file, site
        )
        print(f"[M3]  exit_code={exit_code}")
        print(textwrap.indent(run_output[:400], "        "))

        verdict = (
            "CONFIRMED" if exit_code == 0 else
            "ENV_ERROR" if exit_code == 3 else
            "FAIL"
        )

        _log_entry(
            cve=cve, stage="poc_correction", iteration=iteration,
            poc_path=str(poc_path),
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            input_state_sha=sha_after,
            command_run=_redact(
                f"python3 {poc_path} -t {target} -u {user} -P {password} "
                f"-f {probe_file} --site {site}"
            ),
            exit_code=exit_code,
            output_snippet=_redact(run_output[:400]),
            llm_diagnosis=llm_diagnosis_full[:2000],
            change_made=new_source[:800],
            result=verdict,
            **usage_fields(llm_usage),
        )

        if exit_code == 0:
            print(f"\n[M3] ✓ CONFIRMED after {iteration} iteration(s). PoC fixed.")
            return 0

        if exit_code == 3:
            print("[M3] ENV_ERROR — stopping loop.", file=sys.stderr)
            return 3

        # ── Convergence check: a rewrite that reproduces the same exit code AND
        # the same key response signal as the previous iteration means the loop
        # is stuck — stop early rather than burn the remaining budget.
        sig = _signal(exit_code, run_output)
        if sig == prev_signal:
            print(f"\n[M3] CONVERGED (stuck) — identical signal to the previous "
                  f"iteration after {iteration} iters. Stopping early.", file=sys.stderr)
            return 2
        prev_signal = sig

        # exit_code == 2 — keep going
        current_error = run_output
        print("[M3]  Still failing — feeding output to next iteration.")

    print(
        f"\n[M3] EXHAUSTED — {max_iter} iterations used without success.",
        file=sys.stderr,
    )
    return 2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _get_openemr_password(user: str) -> str:
    """Read OpenEMR password from env (set by amender.py) or prompt interactively."""
    return (
        os.environ.get("AMENDER_PASSWORD")
        or getpass.getpass(f"[M3] OpenEMR password for '{user}': ")
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AMENDER M3 – LLM-driven PoC correction loop (claude CLI backend)"
    )
    parser.add_argument("poc_path",  help="Path to the PoC Python script to fix")
    parser.add_argument(
        "error_log",
        nargs="?",
        default=None,
        help="Path to file containing the previous run's error output (optional)",
    )
    parser.add_argument("--cve",        default="CVE-UNKNOWN",        help="CVE identifier")
    parser.add_argument("--target",     default="http://localhost:8080", help="OpenEMR base URL")
    parser.add_argument("--user",       default="admin",               help="OpenEMR username")
    parser.add_argument("--site",       default="default",             help="OpenEMR site ID")
    parser.add_argument("--probe-file", default="/etc/passwd",         help="File to read")
    parser.add_argument("--model",      default="claude-opus-5-6",     help="Claude model to use")
    parser.add_argument("--max-iter",   type=int, default=50,          help="Max correction iterations")
    args = parser.parse_args()

    # Fix: derive CVE ID from PoC filename when --cve not supplied
    if args.cve == "CVE-UNKNOWN":
        _stem = Path(args.poc_path).stem
        if _stem.startswith("synth_"):
            _stem = _stem[len("synth_"):]
        args.cve = _stem.replace("_", "-").upper()

    password  = _get_openemr_password(args.user)
    poc_path  = Path(args.poc_path).expanduser().resolve()
    error_log = Path(args.error_log).expanduser().resolve() if args.error_log else None

    if not poc_path.exists():
        print(f"[M3] ERROR: PoC not found: {poc_path}", file=sys.stderr)
        sys.exit(3)

    rc = correction_loop(
        poc_path,
        error_log,
        cve=args.cve,
        target=args.target,
        user=args.user,
        password=password,
        probe_file=args.probe_file,
        site=args.site,
        model=args.model,
        max_iter=args.max_iter,
    )
    sys.exit(rc)


if __name__ == "__main__":
    main()
