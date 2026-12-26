#!/usr/bin/env python3
"""AMENDER v2 orchestrator — input is ONLY a CVE number (+ the CVE catalog CSV).

Generic method (no product specifics here; those live in adapter_openemr.py and the
per-CVE config). Pipeline order enforces: M0 Stage 0 BEFORE the PoC, and the PoC
live-test BEFORE the Metasploit module is built.

  M0  resolve target(s) from the registry; plan/apply/VERIFY env changes via the
      adapter; log the change set. (loop back here if the PoC later fails for an
      environment reason)
  PoC select source (public PoC if one exists, else synthesize from patch/source);
      LIVE-test on the vuln target, and on the patched reference for the differential.
  M3  PoC correction loop (whole-file rewrite) if it fails for a NON-env reason.
  M4  build the module — ONLY after the PoC confirms live.
  M5  module correction loop.
  live msfconsole test of the module.

Correction is capped at 50 iterations total per CVE (M0+M3+M5).
One JSON record per attempt is written to logs/runs/<cve>.jsonl.
"""
from __future__ import annotations
import argparse, json, os, re, resource, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
import target_resolver as tr
import adapter_openemr as adapter
import run_logger
import correct_poc
import correct_module
from llm_usage import UsageAccumulator

PY = sys.executable
CORRECTION_CAP = 50                       # total M0+M3+M5 iterations per CVE
M0_CAP = int(os.environ.get("AMENDER_M0_CAP", "5"))
USERMAP = {"admin": "admin", "lowpriv": "lowpriv", "clinician": "clinician", "portal": "amndrA900100"}


def slug_of(cve):
    return cve.lower().replace("-", "_")


def load_cfg(cve):
    p = ROOT / "data" / f"{slug_of(cve)}.json"
    if p.exists():
        return json.loads(p.read_text())
    return {"cve": cve, "vuln_class": "unknown"}


def select_poc(cve, cfg):
    """Self-contained PoC-source rule: use a public PoC if one exists on disk,
    else a synthesized PoC (from the patch/source). Returns (path, source)."""
    s = slug_of(cve)
    pocs = ROOT / "data" / "pocs"
    for name, src in [(f"github_{s}.py", "public"), (f"edb_{s}.py", "public"),
                      (f"confirm_{s}.py", "synthesized"), (f"synth_{s}.py", "synthesized")]:
        f = pocs / name
        if f.exists():
            return str(f), src
    return None, None


def run_poc(poc_path, target, user, pw, probe, site="default", timeout=120,
            confirm_pattern=None):
    """Run a PoC against one target. Returns (confirmed, exit_code, signal)."""
    env = dict(os.environ, AMENDER_PASSWORD=pw,
               AMENDER_VULN_PORT=str(target["port"]),
               AMENDER_TARGET=target["base_url"])
    cmd = [PY, str(ROOT / "src" / "run_poc.py"), "--poc", poc_path,
           "--target", target["base_url"], "--user", user, "--password", pw,
           "--site", site, "--probe-file", probe]
    if confirm_pattern:
        cmd += ["--confirm-pattern", confirm_pattern]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return False, 3, "timeout"
    out = (r.stdout + r.stderr)
    sig = out.strip().splitlines()[-1][:160] if out.strip() else ""
    return (r.returncode == 0), r.returncode, sig


def build_module(cve):
    """Run M4 module synthesis. Returns (module_path, built, m4_usage|None).
    m4_usage is the real model usage M4 reported on its AMENDER_M4_USAGE line, so the
    orchestrator can fold M4 tokens into the per-CVE accumulator (M4 is a subprocess)."""
    cfg = ROOT / "data" / f"{slug_of(cve)}.json"
    # Outer bound must exceed M4's internal CLI retry budget (up to 3x300s + backoff)
    # so the wrapper never kills M4 mid-retry.
    r = subprocess.run([PY, str(ROOT / "src" / "generate_module.py"),
                        "--config", str(cfg), "--out", str(ROOT / "modules" / "auxiliary")],
                       capture_output=True, text=True, timeout=960)
    out = r.stdout + r.stderr
    m4_usage = None
    mu = re.search(r"AMENDER_M4_USAGE=(\{.*\})", out)
    if mu:
        try:
            m4_usage = json.loads(mu.group(1))
        except json.JSONDecodeError:
            m4_usage = None
    # Use the EXACT module M4 just wrote (never a pre-existing/committed file). If M4
    # didn't emit a path (e.g. it failed before writing), there is no module to test.
    mm = re.search(r"AMENDER_M4_MODULE=(\S+\.rb)", out)
    module_path = mm.group(1) if mm else None
    return module_path, (r.returncode == 0), m4_usage


def _patch_facts(cve, cfg, poc_path, confirm_pattern):
    """Ground-truth facts for M5 when driving a live-test correction: the vuln
    details from the config plus the working PoC source. Gives the model what a
    real run must reproduce so it fixes request/confirm logic, not just syntax."""
    keys = ("name", "description", "vuln_class", "vuln_endpoint", "vuln_method",
            "vuln_params", "csrf", "csrf_token_source", "auth_endpoint",
            "auth_method", "default_filepath", "confirm_pattern", "fail_markers")
    facts = {k: cfg[k] for k in keys if k in cfg}
    facts["cve"] = cve
    if confirm_pattern:
        facts["confirm_pattern"] = confirm_pattern
    out = [f"CVE: {cve}", "Config facts:", json.dumps(facts, indent=2)]
    try:
        src = Path(poc_path).read_text(encoding="utf-8", errors="replace")
        out += ["", f"Working PoC ({Path(poc_path).name}) — the module must reproduce this:",
                src[:3000]]
    except Exception:  # noqa: BLE001
        pass
    return "\n".join(out)


def ruby_syntax_ok(mod_path):
    if not mod_path or not Path(mod_path).exists():
        return False
    r = subprocess.run(["ruby", "-c", mod_path], capture_output=True, text=True)
    return r.returncode == 0 and "Syntax OK" in r.stdout


# Response fragments that veto a module confirmation regardless of what it prints.
_MSF_HARD_NEGATIVES = ("site id is missing", '"success":false', "login_screen.php?error=1")


def msf_live_test(mod_path, target, user, pw, site="default", timeout=240,
                  confirm_pattern=None, scheme=None):
    """Load + run the module against the vuln target; return (confirmed, raw).

    When the CVE declares a confirm_pattern, the module's output MUST contain it
    (the disclosed content), not merely a self-printed '[+] confirmed' banner. A
    hard-negative fragment (authz rejection / site error / login bounce) vetoes.

    The SSL datastore option is set to match the target's scheme (http -> SSL
    false, https -> SSL true) so the module speaks the target's protocol. SSL is
    NOT hardcoded in the generated module — the harness supplies it at run time."""
    if scheme is None:
        scheme = "https" if str(target.get("base_url", "")).startswith("https") else "http"
    ssl = "true" if scheme == "https" else "false"
    use = "auxiliary/" + Path(mod_path).stem
    cmd = ["msfconsole", "-q", "-x",
           f"loadpath {ROOT/'modules'}; use {use}; set RHOSTS {target.get('host', '127.0.0.1')}; "
           f"set RPORT {target['port']}; set SSL {ssl}; set USERNAME {user}; set PASSWORD {pw}; "
           f"set SITE {site}; run; exit"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "msf timeout"
    except FileNotFoundError:
        return None, "msfconsole not installed"
    out = r.stdout + r.stderr
    low = out.lower()
    if any(neg in low for neg in _MSF_HARD_NEGATIVES):
        ok = False
    elif confirm_pattern:
        ok = confirm_pattern.lower() in low
    else:
        ok = bool(re.search(r"\[\+\].*(confirm|CONFIRMED|vulnerable|disclosed)", out, re.I))
    return ok, out[-400:]


def _resource_metrics():
    """The pipeline's own compute for this run: CPU seconds (user+sys across THIS
    process and all its children — run_poc, generate_module, msfconsole, the
    correction CLI) and peak resident memory. getrusage is cumulative over the
    process lifetime, so reading it at the end of a single-CVE run covers the whole
    run. On Linux ru_maxrss is in KiB; RUSAGE_CHILDREN reports the largest single
    child, so peak RSS is the max of self and children, not their sum."""
    rs = resource.getrusage(resource.RUSAGE_SELF)
    rc = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = rs.ru_utime + rs.ru_stime + rc.ru_utime + rc.ru_stime
    peak_kib = max(rs.ru_maxrss, rc.ru_maxrss)   # Linux: KiB
    return round(cpu, 2), round(peak_kib / 1024.0, 1)


def _compose_fail_reason(outcome, *, poc_exit, last_sig, m3, m3_rc, m5,
                         mod_ok, msftidy_pass, patched_fail=False, has_patched=False,
                         patched_version=None, prior=""):
    """Build a clear, self-contained reason for any non-PASS outcome. A PASS is
    live_pass AND a holding vuln-vs-patched differential; a live_pass whose
    differential did not hold is still a non-PASS and gets a reason here. Prefers a
    specific reason already recorded (e.g. an env-verify message) but always appends
    the correction and last-signal context so the reason stands on its own."""
    if outcome == "live_pass":
        # live_pass is only a true PASS when the differential also holds (the PoC
        # confirmed on the vuln build and did NOT confirm on the patched reference).
        if patched_fail:
            return ""
        if has_patched:
            return ("the module reached a live PASS on the vulnerable build, but the same PoC "
                    f"also confirmed on the patched reference {patched_version}, so no "
                    "vuln-vs-patched differential holds (the behaviour is not gated by the fix)")
        return ("the module reached a live PASS on the vulnerable build, but no patched "
                "reference is installed, so the vuln-vs-patched differential could not be run")
    sig = f"exit={poc_exit}" + (f" :: {last_sig}" if last_sig else "")
    if outcome == "no_local_target":
        return prior or "no installed build matched the affected-version range"
    if outcome == "no_poc":
        return prior or "no public PoC and no synthesized PoC on disk"
    if outcome == "env_error":
        base = prior or f"PoC reported an environment error; last signal: {sig}"
        if m3:
            base += (f"; M3 correction {'aborted on an environment error' if m3_rc == 3 else 'ran'} "
                     f"after {m3} iter(s)")
        return base
    if outcome == "no_confirm":
        # Reached here without the PoC ever running to a logic verdict — almost
        # always Stage-0 env/identity provisioning never verified.
        return prior or ("environment/identity provisioning did not verify within the M0 "
                         "budget, so the PoC was never able to run")
    if outcome == "exhausted":
        base = "PoC reached the endpoint but did not confirm the vulnerability"
        if m3:
            how = {0: "confirmed", 2: "exhausted the iteration budget (or converged on a "
                      "repeated signal)", 3: "aborted on an environment error"}.get(m3_rc, f"rc={m3_rc}")
            base += f"; M3 correction {how} after {m3} iter(s)"
        base += f"; last signal: {sig}"
        return (prior + "; " + base) if prior else base
    if outcome == "confirmed":
        # PoC (and differential) confirmed, but the module never passed a live run.
        why = ("the generated module failed the ruby/msftidy syntax gate"
               if not msftidy_pass else
               ("a live msfconsole run did not confirm the vulnerability"
                if mod_ok is False else
                "msfconsole was unavailable, so the module could not be live-verified"))
        base = ("PoC confirmed the vulnerability but the Metasploit module did not reach a "
                f"live PASS: {why}")
        if m5:
            base += f"; M5 correction ran {m5} iter(s) without a live confirm"
        return base
    if outcome == "module_ready":
        return prior or "module built but not live-verified"
    return prior or f"non-PASS outcome: {outcome}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cve")
    ap.add_argument("--skip-msf", action="store_true", help="skip the slow msfconsole live test")
    a = ap.parse_args()
    cve = a.cve.upper()
    pw = os.environ.get("AMENDER_PASSWORD")
    if not pw:
        sys.exit("AMENDER_PASSWORD not set")

    t0 = time.time()
    cfg = load_cfg(cve)
    res = tr.resolve(cve)
    vuln, patched = res["vuln"], res["patched"]
    attempt = run_logger.next_attempt(cve)
    rec = run_logger.new_record(cve, attempt=attempt, poc_source="")

    if not vuln:
        rec.update(outcome="no_local_target", fail_reason=f"no installed build in range {res['affected']}",
                   wall_seconds=round(time.time() - t0, 1))
        return _finish(rec)

    rec.update(target_version=vuln["version"], target_port=vuln["port"])
    poc_path, poc_source = select_poc(cve, cfg)
    rec["poc_source"] = poc_source or "none"
    if not poc_path:
        rec.update(outcome="no_poc", fail_reason="no public PoC and no synthesized PoC on disk",
                   wall_seconds=round(time.time() - t0, 1))
        return _finish(rec)

    identity = adapter._identity(cfg)
    user = USERMAP.get(identity, "admin")
    probe = cfg.get("default_filepath") or ("/etc/passwd" if cfg.get("vuln_class") == "file_read"
                                            else "AMNDRMARKER")
    confirm_pattern = cfg.get("confirm_pattern")

    m0 = m3 = m5 = 0
    usage = UsageAccumulator()          # accumulates REAL tokens across M0/M3/M5 model calls
    vuln_pass = False
    poc_exit = None
    last_sig = ""
    print(f"[{cve}] vuln={vuln['version']}:{vuln['port']} patched="
          f"{(patched or {}).get('version')}:{(patched or {}).get('port')} identity={identity} poc={poc_path}")

    # ---- Clean-env isolation: start M0 from a pristine, per-version baseline so this
    # run's env_changes reflect ONLY this CVE's own provisioning, with no prior CVE's
    # changes leaking in. The clean snapshot is captured ONCE per version (stripping any
    # provisioning first) and restored here before every CVE's M0. The patched reference
    # is reset the same way so the differential also starts clean.
    import clean_env
    iso = {}
    for role, t in (("vuln", vuln), ("patched", patched)):
        if not t:
            continue
        if not clean_env.has_snapshot(t["port"]):
            cap_ok, cap_note = clean_env.capture(t["port"])
            print(f"[{cve}] clean-env capture ({role} {t['version']}): {cap_note}")
        restored, rnote = clean_env.restore(t["port"])
        clean_ok, markers = clean_env.assert_clean(t["port"]) if restored else (False, {})
        print(f"[{cve}] clean-env restore ({role} :{t['port']}): {rnote}; baseline_clean={clean_ok}")
        if role == "vuln":
            iso = {"restored": bool(restored), "baseline_clean": bool(clean_ok),
                   "baseline_markers": markers}
    rec["clean_env_restored"] = iso.get("restored", False)
    rec["env_isolation_ok"] = iso.get("baseline_clean", False)

    # ---- M0 + PoC-live loop (env failures loop back to M0) ----
    while (m0 + m3 + m5) < CORRECTION_CAP and m0 < M0_CAP:
        m0 += 1
        print(f"[{cve}] M0 iter {m0}: provisioning env on :{vuln['port']} ...")
        env_changes = adapter.apply(cfg, vuln, pw)
        ok, note = adapter.verify(cfg, vuln, pw)
        rec["env_changes"] = env_changes
        print(f"[{cve}] M0 verify: {note}; env_changes={len(env_changes)}")
        if patched:
            try:
                adapter.apply(cfg, patched, pw)   # provision the ref too (best-effort)
            except Exception:
                pass
        if not ok:
            rec["fail_reason"] = "env verify failed: " + note
            continue
        # ---- PoC LIVE-TEST (before any module) ----
        print(f"[{cve}] live-testing PoC on vuln :{vuln['port']} (before building module)")
        vuln_pass, poc_exit, sig = run_poc(poc_path, vuln, user, pw, probe, confirm_pattern=confirm_pattern)
        last_sig = sig
        print(f"[{cve}] PoC exit={poc_exit} confirmed={vuln_pass} :: {sig}")
        if poc_exit == 3:          # environment error -> loop back to M0
            rec["fail_reason"] = "poc env error (exit 3): " + sig
            continue
        break

    # Verify isolation held: the only provisioning artifacts now present are the ones
    # THIS run's env_changes applied (nothing from a prior CVE remains in the baseline).
    try:
        after = adapter.isolation_markers(vuln)
        acts = {c.get("action") for c in rec.get("env_changes", [])}
        allowed_users = set()
        if "ensure_lowpriv_user" in acts:
            allowed_users.add("lowpriv")
        if "ensure_clinician_user" in acts:
            allowed_users.add("clinician")
        unexpected = [u for u in after.get("extra_users", []) if u not in allowed_users]
        if after.get("faxsms_module") and "enable_required_module" not in acts:
            unexpected.append("faxsms_module")
        if after.get("oauth_clients") and "register_oauth_client" not in acts:
            unexpected.append("oauth_client")
        if after.get("seeded_records") and "seed_target_records" not in acts:
            unexpected.append("seeded_records")
        if after.get("bak_tables"):
            unexpected.append("bak_tables")
        rec["env_isolation"] = {"baseline_clean": iso.get("baseline_clean", False),
                                "after_m0": after, "only_own_setup": not unexpected,
                                "unexpected": unexpected}
        print(f"[{cve}] env isolation: baseline_clean={iso.get('baseline_clean')} "
              f"only_own_setup={not unexpected} unexpected={unexpected}")
    except Exception as e:  # noqa: BLE001
        rec["env_isolation"] = {"error": str(e)}

    # ---- M3: PoC correction (ONLY on a non-env logic failure, exit 2) ----
    # Routes every model call through llm_usage so real input/output tokens are
    # captured into `usage`; m3_iters = number of model calls actually made.
    m3_rc = None                     # correct_poc rc: 0 confirmed, 2 exhausted, 3 env-error
    if (not vuln_pass and poc_exit == 2 and (m0 + m3 + m5) < CORRECTION_CAP):
        print(f"[{cve}] PoC reached endpoint but did not confirm -> M3 correction")
        import tempfile
        errlog = Path(tempfile.mkstemp(prefix="amndr_m3_", suffix=".txt")[1])
        errlog.write_text(f"PoC exited {poc_exit}. Last signal:\n{last_sig}\n")
        before = usage.calls
        try:
            rc = correct_poc.correction_loop(
                Path(poc_path), errlog, cve=cve, target=vuln["base_url"],
                user=user, password=pw, probe_file=probe, site="default",
                max_iter=CORRECTION_CAP - m0, usage_sink=usage)
        except Exception as e:
            rc, _ = 3, print(f"[{cve}] M3 backend error: {e}")
        m3 = usage.calls - before
        m3_rc = rc
        rec.update(input_tokens=usage.input_tokens, output_tokens=usage.output_tokens)
        print(f"[{cve}] M3 done: rc={rc} model_calls={m3} "
              f"tokens_in={usage.input_tokens} tokens_out={usage.output_tokens} "
              f"recorded_calls={usage.recorded_calls}")
        if rc == 0:
            vuln_pass = True
        elif usage.calls > before and usage.recorded_calls == 0:
            rec["fail_reason"] = "M3 model backend returned no usage (no model response obtained)"

    refused = False
    patched_fail = False
    msftidy_pass = False
    module_path = None
    mod_ok = None                    # live msfconsole verdict (None = not run/unavailable)
    raw = ""                         # tail of the last live msfconsole output

    if vuln_pass:
        # differential: the PoC should NOT confirm on the patched reference
        if patched:
            pv, pe, psig = run_poc(poc_path, patched, user, pw, probe, confirm_pattern=confirm_pattern)
            patched_fail = not pv
            print(f"[{cve}] patched-ref :{patched['port']} confirmed={pv} -> patched_fail={patched_fail}")
        # ---- M4: build the module ONLY NOW ----
        print(f"[{cve}] PoC confirmed live -> building module (M4)")
        module_path, built, m4_usage = build_module(cve)
        # Fold M4's real model usage into the per-CVE accumulator so the per-run token
        # total covers M4 synthesis, not just M3/M5 correction. (M0 is deterministic
        # provisioning and makes no model call, so it contributes no tokens.)
        usage.add(m4_usage)
        rec.update(input_tokens=usage.input_tokens, output_tokens=usage.output_tokens)
        msftidy_pass = ruby_syntax_ok(module_path)
        print(f"[{cve}] module={module_path} ruby_syntax_ok={msftidy_pass} "
              f"m4_tokens_in={(m4_usage or {}).get('input_tokens')} "
              f"m4_tokens_out={(m4_usage or {}).get('output_tokens')}")

        # The live test speaks the target's scheme (SSL set to match), and is
        # re-usable as the χ₃ check that drives M5 below. msf_live_test returns
        # None for mod_ok when msfconsole is absent (cannot verify live).
        vuln_scheme = "https" if str(vuln.get("base_url", "")).startswith("https") else "http"

        def _live():
            return msf_live_test(module_path, vuln, user, pw, scheme=vuln_scheme,
                                 confirm_pattern=confirm_pattern)

        # Whether a live msfconsole run can verify this module at all. This is a
        # property of the environment (is msfconsole installed?), NOT of the
        # initial M4 module's syntax — so M5 stays live-driven even when M4 emits
        # a syntactically broken module that must be corrected before it can run.
        msf_available = (not a.skip_msf) and (shutil.which("msfconsole") is not None)

        # Only run the initial live test on a module that at least parses; a
        # syntax-broken M4 module can't load, so its live result is uninformative.
        if module_path and msftidy_pass and msf_available:
            mod_ok, raw = _live()
            print(f"[{cve}] msfconsole live test: {mod_ok}")

        # ---- M5: module correction when the syntax/msftidy gate fails OR the
        # module loads+lints but a real msfconsole run does not confirm. A
        # live-failing (but syntactically valid) module is corrected, not left
        # at outcome=confirmed. When msfconsole is available, M5 is ALWAYS live-
        # driven (even if the M4 module failed syntax), so a module is never
        # declared fixed on the syntax gate alone while a live run can disprove it.
        live_failed = (mod_ok is False)
        if module_path and (not msftidy_pass or live_failed) and (m0 + m3 + m5) < CORRECTION_CAP:
            if not msftidy_pass:
                trigger = "ruby -c / msftidy gate failed"
                print(f"[{cve}] module gate failed -> M5 correction")
            else:
                trigger = ("Module loads and lints cleanly (ruby -c OK) but the live "
                           "msfconsole run did NOT confirm the vulnerability.\n"
                           f"[live msfconsole output tail]\n{raw}")
                print(f"[{cve}] live test failed -> M5 correction (confirm logic)")
            live_cb = _live if msf_available else None   # live-drive M5 whenever msfconsole exists
            before = usage.calls
            try:
                correct_module.correction_loop(
                    Path(module_path), trigger, cve=cve, msftidy_path=None,
                    model="claude-opus-5-6", max_iter=CORRECTION_CAP - m0 - m3,
                    usage_sink=usage, live_test=live_cb,
                    context=_patch_facts(cve, cfg, poc_path, confirm_pattern))
            except Exception as e:
                print(f"[{cve}] M5 backend error: {e}")
            m5 = usage.calls - before
            msftidy_pass = ruby_syntax_ok(module_path)
            rec.update(input_tokens=usage.input_tokens, output_tokens=usage.output_tokens)
            # Final live verdict after correction (the loop may have fixed it).
            if module_path and msftidy_pass and msf_available:
                mod_ok, raw = _live()
            print(f"[{cve}] M5 done: model_calls={m5} tokens_in={usage.input_tokens} "
                  f"tokens_out={usage.output_tokens} ruby_syntax_ok={msftidy_pass} live={mod_ok}")
        outcome = "live_pass" if mod_ok else ("confirmed" if vuln_pass else "module_ready")
    else:
        outcome = "env_error" if poc_exit == 3 else ("exhausted" if poc_exit == 2 else "no_confirm")

    # ---- Self-contained failure reason: never leave fail_reason empty on a
    # non-PASS (PASS == live_pass). This lands in both run.jsonl and metrics.json
    # so a reviewer sees WHY in the CVE's own folder, not only the global log.
    fail_reason = _compose_fail_reason(
        outcome, poc_exit=poc_exit, last_sig=last_sig, m3=m3, m3_rc=m3_rc,
        m5=m5, mod_ok=mod_ok, msftidy_pass=msftidy_pass,
        patched_fail=patched_fail, has_patched=bool(patched),
        patched_version=(patched or {}).get("version"),
        prior=rec.get("fail_reason", ""))

    rec.update(outcome=outcome, m0_iters=m0, m3_iters=m3, m5_iters=m5,
               total_iters=m0 + m3 + m5, vuln_pass=vuln_pass, patched_fail=patched_fail,
               msftidy_pass=msftidy_pass, module_path=module_path, refused=refused,
               input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
               wall_seconds=round(time.time() - t0, 1),
               fail_reason=fail_reason)
    return _finish(rec, patched_version=(patched or {}).get("version"))


def _finish(rec, patched_version=None):
    # Resource accounting for the whole run (every exit path lands here).
    cpu_seconds, peak_memory_mb = _resource_metrics()
    rec["cpu_seconds"] = cpu_seconds
    rec["peak_memory_mb"] = peak_memory_mb
    print(f"[{rec['cve']}] resources: cpu_seconds={cpu_seconds} peak_memory_mb={peak_memory_mb}")
    path = run_logger.write(rec)
    print(f"[{rec['cve']}] outcome={rec['outcome']} -> {path}")
    # Package a per-CVE evidence bundle (never let packaging break a run). The
    # patched reference version is passed through for the bundle only -- it is not
    # part of the run_logger JSONL schema.
    try:
        import package_cve
        out = package_cve.package(rec, patched_version=patched_version)
        if out:
            print(f"[{rec['cve']}] packaged -> {out}")
    except Exception as e:  # noqa: BLE001
        print(f"[{rec['cve']}] packaging skipped: {e}")
    print(json.dumps(rec, indent=2))
    return rec


if __name__ == "__main__":
    main()
