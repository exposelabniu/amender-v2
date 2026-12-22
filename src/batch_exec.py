#!/usr/bin/env python3
"""
AMENDER v2 — per-CVE execution stage used by batch_2026.py waves.

process_cve() drives one config-present CVE through the documented pipeline via
the existing AMENDER scripts:
  Stage 0 (provision) -> M1 (run_poc) -> M3 (correct_poc, cap 8) ->
  M4 (generate_module) -> M5 (correct_module, cap 8) -> live msfconsole.

Read/confirm-only. Authz/IDOR CVEs are tested as the low-priv user. Password is
read from AMENDER_PASSWORD (env), never written to disk.
"""
from __future__ import annotations
import json, os, re, subprocess, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = "python3"
MODEL = os.environ.get("AMENDER_MODEL", "claude-opus-4-5")
MAX_M3 = int(os.environ.get("AMENDER_MAX_M3", "8"))
MAX_M5 = int(os.environ.get("AMENDER_MAX_M5", "8"))

AUTHZ_CLASSES = {"authz_bypass", "idor", "auth_bypass"}
CLIN_USER = os.environ.get("AMENDER_CLIN_USER", "clinician")
SLOW_PORTS = {8086}  # heavier builds: use 60s timeout + one retry on read-timeout


def _identity_for(cfg):
    """admin | lowpriv | clinician, explicit field wins, else derived from class/endpoint."""
    ident = (cfg.get("identity") or "").strip().lower()
    if ident in ("admin", "lowpriv", "clinician"):
        return ident
    vclass = cfg.get("vuln_class", "unknown")
    ep = (cfg.get("vuln_endpoint") or "")
    if vclass == "idor" and "pnotes" in ep:
        return "clinician"
    if vclass in AUTHZ_CLASSES:
        return "lowpriv"
    return cfg.get("default_username", "admin") or "admin"


def _is_api_surface(cfg):
    ep = (cfg.get("vuln_endpoint") or "") + (cfg.get("read_endpoint") or "")
    return ep.startswith("/apis/") or "/apis/" in ep or (cfg.get("auth_surface") == "oauth")


def _oauth_env(port):
    rec = ROOT / "logs" / f"oauth_{port}.json"
    if rec.exists():
        j = json.loads(rec.read_text())
        if j.get("client_id"):
            return {"OAUTH_CLIENT_ID": j["client_id"], "OAUTH_CLIENT_SECRET": j.get("client_secret", "")}
    return {}
# Per-port MySQL container for Stage-0 verification.
DB_FOR_PORT = {
    8080: "openemr-lab-mysql-1", 8081: "openemr-lab-704-mysql-1",
    8082: "openemr-5x-mysql", 8083: "openemr-800-lab-mysql-1",
    8084: "openemr-703-lab-mysql-1", 8085: "openemr-800src-mysql",
    8086: "openemr-820-lab-mysql-1",
}
LOWPRIV_USER = os.environ.get("AMENDER_LOWPRIV_USER", "lowpriv")


def _run(cmd, timeout, cwd=ROOT, extra_env=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    try:
        r = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True,
                           text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired as e:
        return 124, f"TIMEOUT after {timeout}s: {e}"


def _port(target: str) -> int:
    m = re.search(r":(\d+)", target or "")
    return int(m.group(1)) if m else 0


def _provision_check(port: int, need_lowpriv: bool):
    """Verify Stage-0 state exists (idempotent, read-only). Returns a short label."""
    labels = []
    if need_lowpriv:
        db = DB_FOR_PORT.get(port)
        if db:
            rc, out = _run(["docker", "exec", db, "sh", "-lc",
                            f"mysql -uroot -proot -N -e \"SELECT username FROM openemr.users "
                            f"WHERE username='{LOWPRIV_USER}';\" 2>/dev/null"], timeout=30)
            labels.append(f"lowpriv={'present' if LOWPRIV_USER in out else 'MISSING'}")
        else:
            labels.append("lowpriv=unknown-db")
    else:
        labels.append("admin")
    return ",".join(labels)


def process_cve(cve: str, row: dict, installed: dict, host: str) -> dict:
    t0 = time.time()
    slug = cve.lower().replace("-", "_")
    cfg_path = ROOT / "data" / f"{slug}.json"
    cfg = json.loads(cfg_path.read_text())
    vclass = cfg.get("vuln_class", "unknown")
    target = row["chosen_target"]
    port = _port(target)
    password = os.environ["AMENDER_PASSWORD"]

    # Resolve PoC path (config field, else conventional synth path).
    poc_path = cfg.get("poc_path") or f"data/pocs/synth_{slug}.py"
    if not (ROOT / poc_path).exists():
        row.update(outcome="no_poc", stage_reached="pre-M1", seconds=f"{time.time()-t0:.1f}",
                   fail_reason=f"PoC file not found: {poc_path}", vuln_class=vclass)
        return row

    # Stage 0: pick identity (admin|lowpriv|clinician) per updated skill §4b.
    user = _identity_for(cfg)
    non_admin = user != "admin"
    row["provisioned"] = f"identity={user}"
    row["vuln_class"] = vclass

    # Auth surface: OAuth only for API bugs (§4c). Inject registered client creds.
    api_env = _oauth_env(port) if _is_api_surface(cfg) else {}
    if _is_api_surface(cfg):
        row["provisioned"] += ",oauth" + ("=ready" if api_env else "=MISSING")

    probe = cfg.get("default_filepath") or "/etc/passwd"
    site = cfg.get("default_site", "default")

    # Slow targets (§4e): 60s request timeout + one retry on read-timeout.
    slow = port in SLOW_PORTS
    req_to = 60 if slow else 90
    sub_to = 140 if slow else 140

    def run_m1():
        env = {"AMENDER_PASSWORD": password}
        env.update(api_env)
        rc, out = _run([PY, "src/run_poc.py", "--poc", poc_path, "--cve", cve,
                        "--target", target, "--user", user, "--password", password,
                        "--site", site, "--probe-file", probe, "--timeout", str(req_to)],
                       timeout=sub_to, extra_env=env)
        if slow and (rc == 3 or "timed out" in out.lower() or "timeout" in out.lower()):
            rc, out = _run([PY, "src/run_poc.py", "--poc", poc_path, "--cve", cve,
                            "--target", target, "--user", user, "--password", password,
                            "--site", site, "--probe-file", probe, "--timeout", str(req_to)],
                           timeout=sub_to, extra_env=env)  # one retry
        return rc, out

    # ---- M1 ----
    row["stage_reached"] = "M1"
    rc, out = run_m1()
    if rc == 3:
        row.update(outcome="env_error", seconds=f"{time.time()-t0:.1f}",
                   fail_reason=f"env error (exit3): {out.strip()[-160:]}")
        return row

    # ---- M3 correction loop (cap 8, convergence inside correct_poc) ----
    m3 = 0
    if rc == 2:
        row["stage_reached"] = "M3"
        m3_env = {"AMENDER_PASSWORD": password}
        m3_env.update(api_env)
        rc, out = _run([PY, "src/correct_poc.py", poc_path, "--cve", cve,
                        "--target", target, "--user", user, "--site", site,
                        "--probe-file", probe, "--model", MODEL, "--max-iter", str(MAX_M3)],
                       timeout=MAX_M3 * 240, extra_env=m3_env)
        m3 = _count_iters(out)
        rc, out = run_m1()  # re-verify after correction
    row["m3_iters"] = str(m3)

    if rc not in (0,):
        row.update(outcome="exhausted", seconds=f"{time.time()-t0:.1f}",
                   fail_reason=f"M1/M3 did not confirm (exit {rc}): {_sig(out)}")
        return row

    # Confirmed. ---- M4 generate module ----
    row["stage_reached"] = "M4"
    rc, out = _run([PY, "src/generate_module.py", "--config", str(cfg_path),
                    "--out", "modules/auxiliary/", "--poc-path", poc_path,
                    "--model", MODEL, "--timeout", "180"], timeout=300)
    module_path = _find_module(slug)
    row["module_path"] = module_path or ""

    # ---- M5 module correction loop (cap 8) ----
    m5 = 0
    if rc == 2 or not module_path:
        row["stage_reached"] = "M5"
        if module_path:
            rc5, out5 = _run([PY, "src/correct_module.py", module_path, "--cve", cve,
                              "--model", MODEL, "--max-iter", str(MAX_M5)],
                             timeout=MAX_M5 * 240)
            m5 = _count_iters(out5)
            module_path = _find_module(slug)
            row["module_path"] = module_path or ""
    row["m5_iters"] = str(m5)
    if not module_path:
        row.update(outcome="exhausted", seconds=f"{time.time()-t0:.1f}",
                   fail_reason="module not produced by M4/M5")
        return row

    # ---- Live msfconsole test ----
    row["stage_reached"] = "live"
    _apply_known_module_fixups(module_path)  # §10 deterministic 302-auth fixup
    mod_use = "auxiliary/" + Path(module_path).stem
    live_rc, live_out = _live_test(mod_use, host, port, user, password, site)
    if not _live_pass(live_out):
        # one live-test correction pass (§11), then re-test
        _run([PY, "src/correct_module.py", module_path, "--cve", cve,
              "--model", MODEL, "--max-iter", "2"], timeout=2 * 240)
        _apply_known_module_fixups(module_path)
        live_rc, live_out = _live_test(mod_use, host, port, user, password, site)
    if _live_pass(live_out):
        row.update(outcome="live_pass", live_test="pass", seconds=f"{time.time()-t0:.1f}",
                   fail_reason="")
    else:
        row.update(outcome="module_ready", live_test="fail", seconds=f"{time.time()-t0:.1f}",
                   fail_reason=f"module built, live test not confirmed: {_sig(live_out)}")
    return row


def _live_test(mod_use, host, port, user, password, site):
    cmd = ["msfconsole", "-q", "-x",
           f"loadpath {ROOT}/modules; use {mod_use}; set RHOSTS {host}; set RPORT {port}; "
           f"set USERNAME {user}; set PASSWORD {password}; set SITE {site}; run; exit"]
    return _run(cmd, timeout=200)


def _live_pass(out: str) -> bool:
    o = out.lower()
    if any(k in o for k in ["[+]", "confirmed", "vulnerable", "disclosed", "success"]):
        return not any(k in o for k in ["failed to load", "no such", "exploit failed"])
    return False


def _apply_known_module_fixups(module_path: str):
    """Deterministic §10 fixups applied before the live test (no model call).
    The big one: OpenEMR login returns 302 on success, so an auth check written as
    `res.code != 200` wrongly reports 'Authentication failed'. Accept 3xx."""
    p = Path(module_path)
    try:
        src = p.read_text()
    except Exception:
        return
    # Strip any LLM prose preamble + markdown fences before the real module start.
    lines = src.splitlines()
    start = 0
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s.startswith("##") or s.startswith("class MetasploitModule") or \
           s.startswith("# This module requires") or s.startswith("require"):
            start = i
            break
    lines = lines[start:]
    lines = [ln for ln in lines if ln.strip() not in ("```ruby", "```", "~~~")]
    new = "\n".join(lines)
    if not new.endswith("\n"):
        new += "\n"
    new = new.replace("res.code != 200", "![200, 301, 302, 303].include?(res.code)")
    # Invalid Metasploit Notes constant the model sometimes emits:
    new = new.replace("[NO_SIDE_EFFECTS]", "[IOC_IN_LOGS]")
    if new != src:
        p.write_text(new)


def _find_module(slug: str):
    for p in (ROOT / "modules" / "auxiliary").glob(f"openemr_{slug}_*.rb"):
        return str(p)
    return None


def _count_iters(out: str) -> int:
    n = len(re.findall(r"iteration\s+\d+", out, re.I))
    return n


def _sig(out: str) -> str:
    return (out or "").strip().replace("\n", " ")[-160:]
