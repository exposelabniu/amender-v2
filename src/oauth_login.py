#!/usr/bin/env python3
"""
AMENDER OAuth2 authorization_code bearer helper (STEP 4).

OpenEMR's REST/FHIR resource server REJECTS password-grant tokens: they are validly signed but
lack the custom `oauth_user_id` claim that only the authorization_code flow adds (checked by
BearerTokenAuthorizationStrategy::isTrustedUser). The authorize->login->consent flow is also
JS-rendered and keeps its state in the OAuth session, so it must be driven in a real browser.

This helper: (1) dynamically registers a confidential client, (2) drives the authorize +
provider-login + consent screens in headless Chromium, capturing the redirect ?code=, (3)
exchanges the code for an access_token at /oauth2/default/token. Returns the bearer string.

No credentials are written to disk; the password comes from AMENDER_PASSWORD/--password.
"""
from __future__ import annotations
import json, os, sys, urllib.parse as up
import requests
requests.packages.urllib3.disable_warnings()

CHROMIUM = os.environ.get("AMENDER_CHROMIUM", "/usr/bin/chromium")
DEFAULT_SCOPE = ("openid offline_access api:oemr api:fhir "
                 "user/encounter.read user/encounter.write user/patient.read user/patient.write "
                 "user/vital.read user/vital.write "
                 "user/insurance_company.read user/insurance_company.write")


def _enable_client(base, cid):
    """Admin enables the freshly-registered OAuth app (Stage-0 provisioning). OpenEMR registers
    confidential clients with is_enabled=0; this flips it so the token endpoint will authenticate."""
    import subprocess
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from db_snapshot import DB_CONTAINER
        port = int(base.rsplit(":", 1)[1].split("/")[0])
        c = DB_CONTAINER[port]
        subprocess.run(["docker", "exec", "-i", c, "sh", "-lc",
                        "mysql -uroot -proot openemr -e \"UPDATE oauth_clients SET is_enabled=1 "
                        f"WHERE client_id='{cid}'\""], capture_output=True, text=True, timeout=30)
        return True
    except Exception:
        return False


def register_client(base, scope=DEFAULT_SCOPE, redirect="http://localhost/callback", enable=True):
    reg = {"application_type": "private", "redirect_uris": [redirect],
           "post_logout_redirect_uris": [redirect], "client_name": "AMNDR-oauth",
           "token_endpoint_auth_method": "client_secret_post",
           "contacts": ["amndr@example.com"], "scope": scope}
    r = requests.post(base + "/oauth2/default/registration", json=reg, verify=False, timeout=30)
    d = r.json()
    if enable:
        _enable_client(base, d["client_id"])
    return d["client_id"], d["client_secret"]


def get_bearer(base, user, password, scope=DEFAULT_SCOPE, redirect="http://localhost/callback",
               client=None, debug=False, login_as="user", portal_email=None):
    """base must use the host that matches site_addr_oath (e.g. http://localhost:8085).

    login_as="patient" drives the OAuth "Patient Login" button (user_role=portal-api), which mints
    a PATIENT-bound token (the token carries the patient launch context) - required to exercise FHIR
    patient-compartment behavior (e.g. CVE-2026-24487). `user`/`password` are then the portal
    patient's credentials, and portal_email is filled if the login form has an email field
    (enforce_signin_email). For a patient token, scope should include launch/patient + patient/*.read."""
    from playwright.sync_api import sync_playwright
    if client is None:
        client = register_client(base, scope, redirect)
    cid, csecret = client
    au = (base + "/oauth2/default/authorize?response_type=code&client_id=" + cid +
          "&scope=" + up.quote(scope) + "&redirect_uri=" + up.quote(redirect) +
          "&state=amndr123&nonce=amndrnonce")
    if login_as == "patient":
        au += "&aud=" + up.quote(base + "/apis/default/fhir")
    code = {}
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROMIUM, args=["--no-sandbox", "--disable-dev-shm-usage"])
        ctx = b.new_context(ignore_https_errors=True)

        def on_route(route):
            u = route.request.url
            if u.startswith(redirect):
                q = up.parse_qs(up.urlsplit(u).query)
                code["code"] = (q.get("code") or [None])[0]
                code["err"] = (q.get("error") or [None])[0]
                route.fulfill(status=200, content_type="text/html", body="ok")
            else:
                route.continue_()
        ctx.route("**/*", on_route)
        pg = ctx.new_page()
        pg.goto(au, wait_until="networkidle", timeout=30000)
        # login
        if pg.query_selector("input[name=username]"):
            pg.fill("input[name=username]", user)
            pg.fill("input[name=password]", password)
            if pg.query_selector("input[name=email]"):
                try: pg.fill("input[name=email]", portal_email or "")
                except Exception: pass
            if login_as == "patient":
                btn = (pg.query_selector("button[value=portal-api]") or
                       pg.query_selector("button:has-text('Patient Login')") or
                       pg.query_selector("button[type=submit]"))
            else:
                btn = pg.query_selector("button:has-text('OpenEMR Login')") or pg.query_selector("button[type=submit]")
            btn.click()
            pg.wait_for_load_state("networkidle", timeout=30000)
        if debug:
            print("[dbg] after login url:", pg.url[:90])
        # consent: click an authorize/allow/continue submit if present and not yet redirected
        for _ in range(4):
            if code.get("code") or code.get("err"):
                break
            try:
                btns = pg.query_selector_all("button[type=submit], input[type=submit], button")
                label = None
                for bt in btns:
                    try:
                        t = (bt.inner_text() or "")
                    except Exception:
                        t = ""
                    if any(k in t.lower() for k in ("authorize", "allow", "consent", "continue", "confirm", "trust")):
                        label = t; bt.click(); break
                else:
                    if btns:
                        label = "(first)"; btns[0].click()
                if debug:
                    print("[dbg] consent click:", label, "url:", pg.url[:90])
            except Exception as e:
                if debug:
                    print("[dbg] consent nav/err:", str(e)[:80], "url:", pg.url[:90])
            try:
                pg.wait_for_load_state("networkidle", timeout=12000)
            except Exception:
                pass
            pg.wait_for_timeout(600)
        b.close()
    if not code.get("code"):
        return {"ok": False, "reason": "no_code", "err": code.get("err")}
    data = {"grant_type": "authorization_code", "code": code["code"], "redirect_uri": redirect}
    # try HTTP Basic client auth first (OpenEMR confidential-client default), then client_secret_post
    tok = requests.post(base + "/oauth2/default/token", verify=False, timeout=30,
                        data={**data, "client_id": cid}, auth=(cid, csecret))
    td = tok.json()
    if "access_token" not in td:
        tok = requests.post(base + "/oauth2/default/token", verify=False, timeout=30,
                            data={**data, "client_id": cid, "client_secret": csecret})
        td = tok.json()
    if "access_token" not in td:
        return {"ok": False, "reason": "token_exchange", "detail": td}
    return {"ok": True, "access_token": td["access_token"], "scope": td.get("scope"),
            "client_id": cid}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="http://localhost:8085")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default=os.environ.get("AMENDER_PASSWORD", "pass"))
    ap.add_argument("--scope", default=DEFAULT_SCOPE,
                    help="OAuth scope string to request")
    ap.add_argument("--patient", action="store_true",
                    help="mint a PATIENT-bound token via the OAuth 'Patient Login' (user_role=portal-api); "
                         "--user/--password are then the portal patient credentials")
    ap.add_argument("--portal-email", default=None, help="portal patient email (enforce_signin_email)")
    ap.add_argument("--emit-token", action="store_true",
                    help="print ONLY the access_token to stdout (for shell-out from a module); "
                         "exit 0 on success, 2 on failure")
    a, _ = ap.parse_known_args()
    _login_as = "patient" if a.patient else "user"
    if a.emit_token:
        # Machine-readable mode: nothing but the bearer on stdout.
        r = get_bearer(a.target, a.user, a.password, scope=a.scope, debug=False,
                       login_as=_login_as, portal_email=a.portal_email)
        if not r.get("ok"):
            sys.stderr.write("oauth_login: bearer failed: %r\n" % {k: v for k, v in r.items()
                                                                    if k != "access_token"})
            sys.exit(2)
        sys.stdout.write(r["access_token"])
        sys.exit(0)
    r = get_bearer(a.target, a.user, a.password, scope=a.scope, debug=True,
                   login_as=_login_as, portal_email=a.portal_email)
    if not r["ok"]:
        print("[-] bearer failed:", r); sys.exit(2)
    print("[+] bearer ok, scope:", r.get("scope"))
    # smoke test a REST route
    h = {"Authorization": "Bearer " + r["access_token"]}
    t = requests.get(a.target + "/apis/default/api/facility", headers=h, verify=False, timeout=30)
    print("[+] GET /api/facility ->", t.status_code, t.text[:160])
