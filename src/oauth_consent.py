#!/usr/bin/env python3
"""
AMENDER OAuth2 scope-consent helper.

OpenEMR's REST/FHIR resource server rejects password-grant tokens that never went
through user consent. This helper drives the full authorization_code + consent flow
and returns a bearer the API accepts:
  1. GET /oauth2/default/authorize       -> 307 to provider/login
  2. GET provider/login                  -> csrf_token_form
  3. POST /oauth2/default/login          -> establishes oauth-flow session
  4. follow back to authorize            -> scope-authorization (consent) form
  5. POST the consent form (grant all)   -> redirect to redirect_uri?code=...
  6. POST /oauth2/default/token (code)   -> access_token

get_consented_bearer(base, client_id, client_secret, username, password, scope,
                     redirect_uri) -> access_token str | None
"""
import re
from urllib.parse import urlparse, parse_qs

import requests
from urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

_CSRF = re.compile(r'name=["\']csrf_token_form["\'][^>]*value=["\']([^"\']+)["\']', re.I | re.S)


def _csrf(html):
    m = _CSRF.search(html)
    if not m:
        m = re.search(r'value=["\']([^"\']+)["\'][^>]*name=["\']csrf_token_form["\']', html, re.I | re.S)
    return m.group(1) if m else ""


def _all_hidden(html):
    """Collect every hidden/standard input name=value for form replay."""
    fields = {}
    for m in re.finditer(r'<input[^>]*name=["\']([^"\']+)["\'][^>]*?(?:value=["\']([^"\']*)["\'])?[^>]*>', html, re.I):
        fields[m.group(1)] = m.group(2) or ""
    return fields


def get_consented_bearer(base, client_id, client_secret, username, password,
                         scope="openid offline_access api:oemr",
                         redirect_uri="http://localhost/callback", timeout=20):
    base = base.rstrip("/")
    s = requests.Session()
    s.headers.update({"User-Agent": "AMENDER"})
    authz = (f"{base}/oauth2/default/authorize?response_type=code&client_id={client_id}"
             f"&scope={scope.replace(' ', '+')}&redirect_uri={redirect_uri}&state=amndr")
    try:
        # 1-2: authorize -> provider/login page (follow redirects, keep cookies)
        r = s.get(authz, timeout=timeout, verify=False, allow_redirects=True)
        tok = _csrf(r.text)
        if not tok:
            return None
        # 3: submit provider login
        r = s.post(f"{base}/oauth2/default/login", timeout=timeout, verify=False,
                   allow_redirects=True,
                   data={"csrf_token_form": tok, "username": username, "email": "",
                         "password": password, "user_role": "users", "persist_login": "0",
                         "userLogin": "Log+In", "viewport": "1"})
        # 4: we should now be at the consent/scope-authorization form (or already have code)
        code = _extract_code(r.url)
        if not code:
            # the body is the consent form; replay it granting scopes
            fields = _all_hidden(r.text)
            ctok = _csrf(r.text) or fields.get("csrf_token_form", "")
            fields["csrf_token_form"] = ctok
            # OpenEMR consent form submit button is 'proceed'=1 (authorize)
            fields.setdefault("proceed", "1")
            # mark all scope checkboxes as granted
            for m in re.finditer(r'name=["\'](scope_[^"\']+)["\']', r.text, re.I):
                fields[m.group(1)] = "1"
            r = s.post(f"{base}/oauth2/default/device/code" if "device" in r.url
                       else f"{base}/oauth2/default/authorize",
                       data=fields, timeout=timeout, verify=False, allow_redirects=False)
            loc = r.headers.get("Location", "") or r.url
            code = _extract_code(loc)
        if not code:
            return None
        # 6: exchange code
        r = s.post(f"{base}/oauth2/default/token", timeout=timeout, verify=False,
                   data={"grant_type": "authorization_code", "code": code,
                         "redirect_uri": redirect_uri, "client_id": client_id,
                         "client_secret": client_secret})
        return r.json().get("access_token")
    except (requests.RequestException, ValueError):
        return None


def _extract_code(url):
    if not url or "code=" not in url:
        return None
    q = parse_qs(urlparse(url).query)
    v = q.get("code")
    return v[0] if v else None


if __name__ == "__main__":
    import json, sys
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8081"
    cfg = json.load(open("logs/oauth_8081.json"))
    at = get_consented_bearer(base, cfg["client_id"], cfg["client_secret"], "admin", "pass")
    print("bearer:", (at[:40] + "...") if at else None)
