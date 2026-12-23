#!/usr/bin/env python3
"""OpenEMR environment adapter for AMENDER v2.

This is the ONLY place OpenEMR specifics live (identities, optional modules,
portal users, OAuth clients, login mechanics). SKILL.md and the orchestrator call
this adapter abstractly; they never name an OpenEMR table, module, or port.

Stage 0 (M0) uses three entry points:
    plan(cfg, target)        -> list of planned env-change descriptors
    apply(cfg, target, pw)   -> apply them, return env_changes with verify status
    verify(cfg, target, pw)  -> re-check the applied state, return (ok, notes)

An env-change descriptor is: {"action","detail","status"} where status is one of
"planned" | "applied" | "verified" | "failed" | "noop".

Requirements come from cfg["env_requirements"] (a list, kept in per-CVE config so
SKILL.md stays generic). If absent, they are derived from the generic fields
(vuln_class / auth surface / identity).
"""
from __future__ import annotations
import os, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
import stage0            # ensure_user_password / ensure_user / ensure_faxsms / ensure_oauth / login_302
import stage0_portal     # provision_patient / portal_login

GROUPS = {"lowpriv": ("lowpriv", stage0.GROUP_FRONT, "Low", "Priv"),
          "clinician": ("clinician", stage0.GROUP_CLINICIANS, "Clin", "Ician")}


def _derive(cfg):
    """Fallback requirement derivation from generic config fields.

    The identity the live test authenticates as (see _identity) MUST be
    provisioned here, or M0 verify checks a login for a user that was never
    created and loops to no_confirm. So the derived requirements always include
    the provisioning step for the resolved identity, not merely one keyed off
    vuln_class."""
    reqs = ["ensure_admin"]
    ep = (cfg.get("vuln_endpoint") or "") + (cfg.get("read_endpoint") or "")
    surface = cfg.get("auth_surface") or ""
    if surface == "oauth" or "/apis/" in ep:
        reqs.append("oauth_client")
    ident = _identity(cfg)
    if ident == "lowpriv":
        reqs.append("ensure_lowpriv")
    elif ident == "clinician":
        reqs.append("ensure_clinician")
    elif ident == "portal":
        # seed_target_records provisions the portal patient (amndrA900100) the
        # portal live test logs in as, plus a second cross-record patient.
        reqs.append("seed_target_records")
    return reqs


def plan(cfg, target):
    reqs = cfg.get("env_requirements") or _derive(cfg)
    out = []
    for r in reqs:
        kind = r if isinstance(r, str) else r.get("kind")
        detail = "" if isinstance(r, str) else {k: v for k, v in r.items() if k != "kind"}
        out.append({"action": kind, "detail": detail, "status": "planned"})
    return out


def _identity(cfg):
    """Which identity the live test authenticates as (adapter-internal)."""
    ident = (cfg.get("identity") or "").lower()
    if ident in ("admin", "lowpriv", "clinician", "portal"):
        return ident
    vclass = (cfg.get("vuln_class") or "").lower()
    if "portal" in (cfg.get("vuln_endpoint") or ""):
        return "portal"
    if vclass in ("authz_bypass", "idor", "auth_bypass"):
        return "lowpriv"
    return "admin"


def apply(cfg, target, pw):
    """Apply the planned env changes on `target`; return env_changes list."""
    port = target["port"]
    app = target["app_container"]
    dbhost = target["db_host"]
    reqs = cfg.get("env_requirements") or _derive(cfg)
    changes = []

    def add(action, status, detail="", description=""):
        # action = machine key the isolation checks match on (keep stable);
        # description = plain-English summary for a human reviewer.
        changes.append({"action": action, "description": description,
                        "detail": detail, "status": status})

    for r in reqs:
        kind = r if isinstance(r, str) else r.get("kind")
        arg = {} if isinstance(r, str) else r
        try:
            if kind == "ensure_admin":
                stage0.ensure_user_password(port, app, dbhost, "admin", pw)
                ok = stage0.login_302(port, "admin", pw)
                add("ensure_admin_credential", "verified" if ok else "failed",
                    "admin login 302=%s" % ok,
                    "Set a known password on the built-in 'admin' account and "
                    + ("verified it can log in" if ok else "COULD NOT verify its login"))
            elif kind in ("ensure_lowpriv", "ensure_clinician"):
                role = "lowpriv" if kind == "ensure_lowpriv" else "clinician"
                u, grp, fn, ln = GROUPS[role]
                stage0.ensure_user(port, app, dbhost, u, grp, fn, ln, pw)
                ok = stage0.login_302(port, u, pw)
                rolephrase = ("non-admin Front-Office" if role == "lowpriv"
                              else "non-admin Clinician")
                add("ensure_%s_user" % role, "verified" if ok else "failed",
                    "%s login 302=%s" % (role, ok),
                    f"Created and {'verified' if ok else 'COULD NOT verify'} a {rolephrase} "
                    f"'{u}' user (the low-privilege identity the exploit authenticates as)")
            elif kind == "enable_optional_module":
                res = stage0.ensure_faxsms(port, app, dbhost)
                add("enable_required_module", "applied", str(res),
                    "Enabled the optional Fax/SMS module the vulnerable endpoint needs")
            elif kind == "oauth_client":
                oc = stage0.ensure_oauth(port)
                ok = bool(oc and oc.get("client_id"))
                add("register_oauth_client", "verified" if ok else "failed",
                    "client registered=%s" % ok,
                    "Registered an OAuth2/API client for the REST/FHIR surface and "
                    + ("obtained a token" if ok else "FAILED to obtain a token"))
            elif kind == "seed_target_records":
                # seed N cross-user portal records so a cross-record access is observable
                n = int(arg.get("count", 2))
                base = f"http://{target.get('host','127.0.0.1')}:{port}"
                seeded = []
                for i in range(n):
                    pid = 900100 + i
                    uname = "amndr%s%d" % (chr(65 + i), pid)
                    lname = "AMNDRREC%d" % pid
                    stage0_portal.provision_patient(port, pid, uname, pw,
                                                    "%s@example.com" % uname, lname=lname)
                    seeded.append({"record_id": pid, "login": uname, "marker": lname})
                add("seed_target_records", "applied", {"count": n, "records": seeded},
                    f"Seeded {n} patient-portal account(s) (pid>=900100) so a cross-record "
                    "access can be observed; the live test logs in as the first one")
            else:
                add(str(kind), "noop", "unknown requirement",
                    f"Unrecognized requirement '{kind}' — nothing applied")
        except Exception as e:
            add(str(kind), "failed", "exception: %s" % e,
                f"Provisioning step '{kind}' raised an error and did not complete")
    return changes


def reset_clean(target):
    """Strip all per-CVE provisioning from `target`, back to the installed baseline.
    Product specifics live in stage0; Stage-0/M0 and the orchestrator stay generic."""
    return stage0.reset_clean(target["port"])


def isolation_markers(target):
    """Counts of provisioning artifacts present (all zero == clean baseline)."""
    return stage0.isolation_markers(target["port"])


def verify(cfg, target, pw):
    """Re-check the key invariant: the test identity can authenticate."""
    port = target["port"]
    ident = _identity(cfg)
    if ident == "admin":
        ok = stage0.login_302(port, "admin", pw)
        return ok, "admin login 302=%s" % ok
    if ident in ("lowpriv", "clinician"):
        ok = stage0.login_302(port, ident, pw)
        return ok, "%s login 302=%s" % (ident, ok)
    if ident == "portal":
        base = f"http://{target.get('host','127.0.0.1')}:{port}"
        s = stage0_portal.portal_login(base, "amndrA900100", pw, "amndrA900100@example.com")
        return bool(s), "portal login ok=%s" % bool(s)
    return True, "no identity check"
