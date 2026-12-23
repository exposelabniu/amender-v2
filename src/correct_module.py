#!/usr/bin/env python3
"""
AMENDER M5 – Metasploit Module Correction Loop
================================================
Invoked when generate_module.py (M4) exits with code 2
(one or both gate checks failed).

Uses the `claude` CLI (Claude Code) as the LLM backend.

Usage:
    python3 correct_module.py <module_path> <gate_errors>
                              [--cve CVE-XXXX-XXXXX]
                              [--msftidy /path/to/msftidy.rb]
                              [--max-iter 20]
                              [--model claude-opus-5-6]

Exit codes:
    0   CONFIRMED  — both gates pass within the iteration budget
    2   EXHAUSTED  — all iterations used, still failing
    3   ENV_ERROR  — environment problem (ruby / msftidy / claude not found)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap

sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from llm_usage import query_claude, usage_fields  # noqa: E402
import time
from pathlib import Path

# ---------------------------------------------------------------------------
# Optional import: reuse the project's logger if available on sys.path
# ---------------------------------------------------------------------------
try:
    from logger import write_entry as _log_entry
except ImportError:
    def _log_entry(**kwargs):
        log_dir = Path("logs/training")
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / "amender.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(kwargs) + "\n")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except FileNotFoundError:
        return "missing"


# ---------------------------------------------------------------------------
# Gate runners (mirrors generate_module.py — kept self-contained)
# ---------------------------------------------------------------------------

def _gate_ruby_syntax(rb_path: Path) -> tuple[bool, str]:
    ruby = shutil.which("ruby")
    if not ruby:
        return False, "ruby not found in PATH"
    result = subprocess.run(
        [ruby, "-c", str(rb_path)],
        capture_output=True, text=True, timeout=30
    )
    output = (result.stdout + result.stderr).strip()
    return result.returncode == 0, output


def _gate_msftidy(rb_path: Path, msftidy_path: str | None) -> tuple[bool, str]:
    tidy = (
        msftidy_path
        or shutil.which("msftidy.rb")
        or "/usr/share/metasploit-framework/tools/dev/msftidy.rb"
    )
    if not tidy or not Path(tidy).exists():
        return False, f"msftidy.rb not found (tried: {tidy})"

    ruby = shutil.which("ruby")
    if not ruby:
        return False, "ruby not found in PATH"

    result = subprocess.run(
        [ruby, tidy, str(rb_path)],
        capture_output=True, text=True, timeout=30
    )
    output = (result.stdout + result.stderr).strip()
    # Only real [ERROR] lines from msftidy block the gate.
    # git-induced non-zero exit codes and [WARNING] lines are noise.
    has_error = "[ERROR]" in output
    return not has_error, output


def _run_gates(rb_path: Path, msftidy_path: str | None) -> tuple[bool, bool, str, str]:
    """Return (ok1, ok2, out1, out2)."""
    ok1, out1 = _gate_ruby_syntax(rb_path)
    ok2, out2 = _gate_msftidy(rb_path, msftidy_path)
    return ok1, ok2, out1, out2


# ---------------------------------------------------------------------------
# Claude CLI backend
# ---------------------------------------------------------------------------

def _check_claude_cli() -> None:
    if not shutil.which("claude"):
        print(
            "[M5] ERROR: `claude` CLI not found in PATH.\n"
            "       Make sure Claude Code is installed and `claude` is accessible.",
            file=sys.stderr,
        )
        sys.exit(3)


_SYSTEM_PROMPT = textwrap.dedent("""\
    You are AMENDER, an expert Metasploit module developer.
    Your task is to fix a Metasploit Ruby auxiliary module so that it passes
    these checks:

        χ₁  ruby -c <module.rb>          — Ruby syntax check
        χ₂  msftidy.rb <module.rb>       — Metasploit style/lint (only [ERROR] lines block)
        χ₃  live msfconsole run          — (when a live test is attached) a real run
            against the vulnerable target MUST disclose the expected evidence
            (the confirm pattern). A module that merely loads and lints but does
            not actually confirm the vulnerability is NOT fixed.

    Correction method = reflection by WHOLE-FILE REWRITE:
    1. Output the COMPLETE corrected module (.rb) file, in full, ready to save
       and load as-is. Rewrite the whole file — NEVER a unified diff or patch.
    2. Wrap the file in a single ```ruby ... ``` fence and output nothing
       outside it (no prose, no explanations).
    3. Make the smallest set of changes that fixes the reported failure.
    4. Never change the CVE, references, or the vulnerability it targets. You
       MAY change request path/params/method, auth/CSRF handling, and the
       confirmation logic when those are why a live run fails to confirm.
    5. [WARNING] lines from msftidy do NOT need to be fixed — only [ERROR] lines do.
    6. Do NOT hardcode SSL/TLS on in the module; the live harness sets the SSL
       datastore option to match the target's scheme.
    7. If you cannot determine a fix, output exactly: CANNOT_FIX
""")


def _build_user_message(rb_source: str, gate_errors: str, iteration: int,
                        context: str | None = None) -> str:
    ctx = f"\n### Ground-truth facts (the working PoC + patch/vuln details)\n```\n{context[:4000]}\n```\n" if context else ""
    return textwrap.dedent(f"""\
        ## Iteration {iteration}
        {ctx}
        ### Module source (current version)
        ```ruby
        {rb_source}
        ```

        ### Failure to fix
        ```
        {gate_errors[:3500]}
        ```

        Return the COMPLETE corrected module file (whole-file rewrite, no diff).
    """)


def _extract_file(llm_text: str) -> str:
    """Pull the full .rb body from the model's reply: the contents of a single
    fenced code block if present, else the raw text. Whole-file rewrite — no
    diff/patch parsing."""
    m = re.search(r"```(?:ruby|rb)?\s*\n(.*?)```", llm_text, re.DOTALL)
    body = m.group(1) if m else llm_text
    return body.strip("\n") + "\n"


def _query_llm(user_message: str, model: str):
    """Returns (response_text, usage_dict_or_None), capturing token usage."""
    full_prompt = f"{_SYSTEM_PROMPT}\n\n---\n\n{user_message}"
    return query_claude(full_prompt, system=None, model=model, timeout=300)


# The correction method is whole-file rewrite per SKILL.md: the model returns
# the complete .rb file, which is written wholesale. No unified-diff/patch step.


# ---------------------------------------------------------------------------
# Main correction loop
# ---------------------------------------------------------------------------

def correction_loop(
    rb_path: Path,
    initial_gate_errors: str,
    *,
    cve: str,
    msftidy_path: str | None,
    model: str,
    max_iter: int,
    usage_sink=None,
    live_test=None,
    context: str | None = None,
) -> int:
    """Correct a module until it passes the gates AND (if a live_test callable is
    attached) a real msfconsole run confirms the vulnerability.

    live_test() -> (ok, raw): ok True = confirmed, False = ran but did not confirm,
    None = cannot verify live (e.g. msfconsole absent) -> fall back to gates only.
    context: ground-truth facts (working PoC + vuln details) fed to the model."""
    _check_claude_cli()

    print(f"[M5] Starting module correction loop — CVE {cve}, max {max_iter} iterations.")
    print(f"[M5] Module: {rb_path}")
    print(f"[M5] Model:  {model}  (via `claude` CLI)")
    print(f"[M5] Live-test driven: {live_test is not None}")

    current_errors = initial_gate_errors
    prev_signal = None          # for the convergence (stuck-loop) check

    for iteration in range(1, max_iter + 1):
        print(f"\n[M5] ── Iteration {iteration}/{max_iter} ──────────────────────────────")
        rb_source = rb_path.read_text(encoding="utf-8", errors="replace")
        sha_before = _sha256(rb_path)

        # ── Ask LLM for a fix ─────────────────────────────────────────────
        print("[M5]  Querying `claude` CLI …")
        try:
            llm_text, llm_usage = _query_llm(
                _build_user_message(rb_source, current_errors, iteration, context),
                model=model,
            )
            if usage_sink is not None:
                usage_sink.add(llm_usage)
        except Exception as exc:
            msg = f"claude CLI error: {exc}"
            print(f"[M5]  ERROR: {msg}", file=sys.stderr)
            _log_entry(
                cve=cve, stage="module_correction", iteration=iteration,
                poc_path=str(rb_path),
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

        print(f"[M5]  LLM response ({len(llm_text)} chars):")
        print(textwrap.indent(llm_text[:600], "        "))

        # ── CANNOT_FIX guard ──────────────────────────────────────────────
        if llm_text.strip() == "CANNOT_FIX":
            diagnosis = "LLM declared CANNOT_FIX — no rewrite produced."
            print(f"[M5]  {diagnosis}")
            _log_entry(
                cve=cve, stage="module_correction", iteration=iteration,
                poc_path=str(rb_path),
                timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                input_state_sha=sha_before,
                command_run="[claude CLI query]",
                exit_code=2,
                output_snippet=current_errors[:400],
                llm_diagnosis=diagnosis,
                change_made=None,
                result="EXHAUSTED",
                **usage_fields(llm_usage),
            )
            return 2

        # ── Whole-file rewrite: take the complete module the model returned ──
        new_source = _extract_file(llm_text)
        reasoning = ""
        fence = re.search(r"```(?:ruby|rb)?\s*\n.*?```", llm_text, re.DOTALL)
        if fence:
            reasoning = (llm_text[:fence.start()] + " " + llm_text[fence.end():]).strip()
        llm_diagnosis_full = (
            f"[LLM reasoning]\n{reasoning}\n\n[Rewritten file head]\n{new_source[:600]}"
            if reasoning
            else f"[whole-file rewrite — no reasoning text]\n{new_source[:600]}"
        )
        if len(new_source.strip()) < 40 or "Msf::" not in new_source:
            print("[M5]  model returned an empty/degenerate module — feeding back.")
            current_errors = ("Your reply did not contain a complete Metasploit module. "
                              "Return the WHOLE corrected .rb file in a ruby fence.\n\n"
                              f"Original gate errors:\n{initial_gate_errors}")
            continue

        rb_path.write_text(new_source, encoding="utf-8")   # overwrite wholesale
        sha_after = _sha256(rb_path)
        print(f"[M5]  Wrote rewritten module ({len(new_source)} bytes). SHA {sha_before} → {sha_after}")

        # ── Re-run both gates ─────────────────────────────────────────────
        print("[M5]  Re-running gates …")
        ok1, ok2, out1, out2 = _run_gates(rb_path, msftidy_path)
        status1 = "PASS" if ok1 else "FAIL"
        status2 = "PASS" if ok2 else "FAIL"
        print(f"[M5]  χ₁={status1}: {out1[:120]}")
        print(f"[M5]  χ₂={status2}: {out2[:120]}")

        gate_output = f"χ₁ {status1}: {out1}\nχ₂ {status2}: {out2}"

        # ── χ₃: live msfconsole confirmation (only once the gates pass) ───
        live_ok = None
        live_raw = ""
        if ok1 and ok2 and live_test is not None:
            print("[M5]  Gates pass — running live msfconsole confirmation …")
            try:
                live_ok, live_raw = live_test()
            except Exception as exc:  # noqa: BLE001
                live_ok, live_raw = False, f"live test raised: {exc}"
            print(f"[M5]  χ₃ live confirm: {live_ok}")

        # Done only when gates pass AND (no live test, or live can't verify, or live confirms).
        done = ok1 and ok2 and (live_test is None or live_ok is None or live_ok)
        verdict = "CONFIRMED" if done else "FAIL"

        _log_entry(
            cve=cve, stage="module_correction", iteration=iteration,
            poc_path=str(rb_path),
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            input_state_sha=sha_after,
            command_run=f"ruby -c {rb_path} && msftidy + live msfconsole run",
            exit_code=0 if done else 2,
            output_snippet=(gate_output + ("\nχ₃ live: " + str(live_ok) if live_test else ""))[:400],
            llm_diagnosis=llm_diagnosis_full[:2000],
            change_made=new_source[:800],
            result=verdict,
            **usage_fields(llm_usage),
        )

        if done:
            print(f"\n[M5] ✓ CONFIRMED after {iteration} iteration(s). Module fixed.")
            return 0

        # ── Convergence check: a rewrite that reproduces the same gate/live
        # signal as the previous iteration means the loop is stuck — stop early.
        sig = (ok1, ok2, live_ok, out1[:160], out2[:160], (live_raw or "")[-160:])
        if sig == prev_signal:
            print(f"\n[M5] CONVERGED (stuck) — identical signal to the previous "
                  f"iteration after {iteration} iters. Stopping early.", file=sys.stderr)
            return 2
        prev_signal = sig

        if ok1 and ok2 and live_ok is False:
            # Syntactically valid + lints, but a real run did not disclose the
            # evidence. Feed the live output back so the next diff fixes the
            # actual request/confirmation logic, not the (already-clean) syntax.
            current_errors = (
                f"{gate_output}\nχ₃ FAIL: the module loads and lints cleanly but the "
                f"live msfconsole run did NOT confirm the vulnerability.\n"
                f"[live run output tail]\n{live_raw}"
            )
        else:
            current_errors = gate_output
        print("[M5]  Still failing — feeding output to next iteration.")

    print(
        f"\n[M5] EXHAUSTED — {max_iter} iterations used without success.",
        file=sys.stderr,
    )
    return 2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="AMENDER M5 – LLM-driven Metasploit module correction loop"
    )
    parser.add_argument("module_path",
                        help="Path to the generated .rb module to fix")
    parser.add_argument("gate_errors", nargs="?", default=None,
                        help="File containing the gate failure output (optional)")
    parser.add_argument("--cve",      default="CVE-UNKNOWN",    help="CVE identifier")
    parser.add_argument("--msftidy",  default=None,             help="Explicit path to msftidy.rb")
    parser.add_argument("--model",    default="claude-opus-5-6", help="Claude model to use")
    parser.add_argument("--max-iter", type=int, default=20,     help="Max correction iterations")
    args = parser.parse_args()

    rb_path = Path(args.module_path).expanduser().resolve()
    if not rb_path.exists():
        print(f"[M5] ERROR: module not found: {rb_path}", file=sys.stderr)
        sys.exit(3)

    if args.gate_errors:
        error_path = Path(args.gate_errors).expanduser().resolve()
        initial_errors = error_path.read_text(encoding="utf-8", errors="replace") \
            if error_path.exists() else "Gate errors not provided."
    else:
        initial_errors = "Gate check failed. No error file provided — re-run gates and fix."

    rc = correction_loop(
        rb_path,
        initial_errors,
        cve=args.cve,
        msftidy_path=args.msftidy,
        model=args.model,
        max_iter=args.max_iter,
    )
    sys.exit(rc)


if __name__ == "__main__":
    main()
