"""Shared helper: call the `claude` CLI and capture token usage.

The AMENDER orchestrator (M3 correct_poc, M4 generate_module, M5 correct_module) routes every
LLM call through `query_claude()` so that input/output token counts are captured per call and
can be logged per CVE per stage into logs/training/amender.jsonl.

`claude -p --output-format json` returns a JSON envelope:
  {"type":"result","result":"<text>","usage":{"input_tokens":N,"output_tokens":M,
   "cache_read_input_tokens":K,...},"total_cost_usd":F,"duration_ms":D, ...}
We parse `result` + `usage`. If the CLI ever emits plain text instead of JSON, we degrade
gracefully (return the raw text with usage=None) rather than failing the pipeline.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time

# API error statuses worth retrying (overload / rate-limit / transient 5xx).
_RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}

# Single source of truth for the model id. Overridable with AMENDER_MODEL.
# (The former default "claude-opus-5-6" now 404s on this account; the CLI answers a
# bad model with a rc=0 envelope that has is_error=true and all-zero usage, so the
# model id must be valid for real token capture.)
DEFAULT_MODEL = os.environ.get("AMENDER_MODEL", "claude-opus-5-6")


def query_claude(prompt: str, system: str | None = None,
                 model: str | None = None, timeout: int = 300,
                 retries: int = 2, backoff: float = 5.0):
    """Run the claude CLI; return (text, usage_dict_or_None).

    usage_dict keys: input_tokens, output_tokens, cache_read_input_tokens, cost_usd, model,
    duration_ms. Raises RuntimeError on CLI absence / non-zero exit (callers already catch this).

    Transient failures (a CLI timeout, a non-zero exit, or a retryable API status such as
    429/503/529) are retried up to `retries` extra times with linear backoff before giving up,
    so one slow `claude` response never abandons a whole correction loop. A non-retryable API
    error (e.g. a 404 bad-model) fails fast without burning retries."""
    model = model or DEFAULT_MODEL
    # Primary backend: the `claude` CLI (JSON envelope carries real usage).
    cli_err = None
    if shutil.which("claude"):
        cmd = ["claude", "--model", model, "--output-format", "json"]
        if system:
            cmd += ["--system-prompt", system]
        cmd += ["-p", prompt]
        for attempt in range(retries + 1):
            transient = False
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                cli_err = f"`claude` CLI timed out after {timeout}s"
                transient = True
            else:
                if result.returncode == 0:
                    # A bad/unavailable model (or other API error) comes back as rc=0 with
                    # is_error=true and zero usage. Treat that as a failure, not a 0-token
                    # success, so token accounting is never silently zeroed.
                    try:
                        env = json.loads(result.stdout.strip())
                    except (json.JSONDecodeError, ValueError):
                        env = None
                    if isinstance(env, dict) and env.get("is_error"):
                        status = env.get("api_error_status")
                        cli_err = ("`claude` CLI returned an API error "
                                   f"({status}): {str(env.get('result'))[:200]}")
                        # Overload / rate-limit / 5xx are worth retrying; a 404 bad-model is not.
                        transient = status in _RETRYABLE_STATUS
                    else:
                        return parse_envelope(result.stdout.strip(), model)
                else:
                    cli_err = f"`claude` CLI exited {result.returncode}: {result.stderr.strip()[:300]}"
                    transient = True
            if transient and attempt < retries:
                time.sleep(backoff * (attempt + 1))
                continue
            break
    else:
        cli_err = "`claude` CLI not found in PATH"

    # Fallback backend: the Anthropic SDK, when installed AND a key is configured.
    # Usage is read straight from the response object — never estimated.
    sdk_text, sdk_usage = _query_sdk(prompt, system, model, timeout)
    if sdk_text is not None:
        return sdk_text, sdk_usage

    raise RuntimeError(cli_err + " (and no Anthropic SDK+key fallback available)")


def _query_sdk(prompt, system, model, timeout):
    """Call the Anthropic Messages API if the SDK + ANTHROPIC_API_KEY are available.

    Returns (text, usage_dict) where usage comes from response.usage (real counts),
    or (None, None) when the SDK or key is missing."""
    import importlib.util
    import os
    if importlib.util.find_spec("anthropic") is None or not os.environ.get("ANTHROPIC_API_KEY"):
        return None, None
    try:
        import anthropic
        client = anthropic.Anthropic(timeout=timeout)
        kwargs = {"model": model, "max_tokens": 4096,
                  "messages": [{"role": "user", "content": prompt}]}
        if system:
            kwargs["system"] = system
        resp = client.messages.create(**kwargs)
        text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
        u = resp.usage
        usage = {
            "input_tokens": getattr(u, "input_tokens", None),
            "output_tokens": getattr(u, "output_tokens", None),
            "cache_read_input_tokens": getattr(u, "cache_read_input_tokens", None),
            "cost_usd": None,
            "model": model,
            "duration_ms": None,
        }
        return text, usage
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"Anthropic SDK backend failed: {exc}")


def parse_envelope(stdout: str, model: str = "claude-opus-5-6"):
    """Parse a claude --output-format json envelope. Returns (text, usage|None)."""
    try:
        obj = json.loads(stdout)
        if not isinstance(obj, dict):
            raise ValueError("not an object")
    except (json.JSONDecodeError, ValueError):
        return stdout, None  # CLI gave plain text; usage not recordable

    text = obj.get("result", stdout)
    u = obj.get("usage") or {}
    usage = {
        "input_tokens": u.get("input_tokens"),
        "output_tokens": u.get("output_tokens"),
        "cache_read_input_tokens": u.get("cache_read_input_tokens"),
        "cost_usd": obj.get("total_cost_usd"),
        "model": model,
        "duration_ms": obj.get("duration_ms"),
    }
    return text, usage


class UsageAccumulator:
    """Accumulate REAL token usage across many model calls in one AMENDER run.

    Only counts tokens actually reported in a model response's `usage` block. When a
    call returns usage=None (e.g. the `claude` CLI emitted plain text, or the backend
    was unavailable so no response was obtained), nothing is added — tokens are never
    estimated or fabricated. `calls` counts every model call attempted; `recorded_calls`
    counts only those that carried a real usage block.
    """

    def __init__(self):
        self.input_tokens = 0
        self.output_tokens = 0
        self.cache_read_input_tokens = 0
        self.calls = 0
        self.recorded_calls = 0

    def add(self, usage) -> None:
        self.calls += 1
        if usage and usage.get("input_tokens") is not None:
            self.input_tokens += int(usage.get("input_tokens") or 0)
            self.output_tokens += int(usage.get("output_tokens") or 0)
            self.cache_read_input_tokens += int(usage.get("cache_read_input_tokens") or 0)
            self.recorded_calls += 1

    def merge(self, other: "UsageAccumulator") -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_input_tokens += other.cache_read_input_tokens
        self.calls += other.calls
        self.recorded_calls += other.recorded_calls

    def totals(self) -> dict:
        return {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens}


def usage_fields(usage) -> dict:
    """Flatten a usage dict into log-entry kwargs (input_tokens/output_tokens/llm_model/
    llm_cost_usd). When usage is None (e.g. plain-text CLI output), the token fields are
    explicitly None so the record is marked not-recorded rather than fabricated."""
    u = usage or {}
    return {
        "input_tokens": u.get("input_tokens"),
        "output_tokens": u.get("output_tokens"),
        "cache_read_input_tokens": u.get("cache_read_input_tokens"),
        "llm_model": u.get("model"),
        "llm_cost_usd": u.get("cost_usd"),
    }
