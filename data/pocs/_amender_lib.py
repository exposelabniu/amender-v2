"""AMENDER shared PoC helpers (read/confirm-only).

Importable from any synth PoC with:
    import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from _amender_lib import session_login, get_csrf

Provides:
  session_login(base, site, user, password) -> requests.Session | None
      Performs OpenEMR's two-phase login: GET login.php (seed), POST main_screen.php,
      then FOLLOW the main.php?token_main=... redirect to finalize the session (required
      on 7.0.3+). Returns an authenticated Session, or None on auth failure.
  get_csrf(sess, base, site, form_path=None) -> str
      Returns a valid csrf_token_form for the session. Tries the given form_path first,
      then falls back to a known token-bearing page. Handles both attribute orderings.
"""
import re

import requests
from urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

_CSRF_RE = [
    re.compile(r'name=["\']csrf_token_form["\'][^>]*value=["\']([^"\']+)["\']', re.I | re.S),
    re.compile(r'value=["\']([^"\']+)["\'][^>]*name=["\']csrf_token_form["\']', re.I | re.S),
]
# Known session-wide (default-key) token source, reliable across builds.
_TOKEN_FALLBACK = "/interface/main/finder/dynamic_finder.php"


def session_login(base, site, user, password, timeout=20):
    base = base.rstrip("/")
    s = requests.Session()
    s.headers.update({"User-Agent": "AMENDER"})
    try:
        s.get(base + "/interface/login/login.php", params={"site": site},
              timeout=timeout, verify=False)
        r = s.post(base + "/interface/main/main_screen.php",
                   params={"auth": "login", "site": site},
                   data={"new_login_session_management": "1", "authProvider": "Default",
                         "authUser": user, "clearPass": password, "languageChoice": "1"},
                   timeout=timeout, verify=False, allow_redirects=False)
        loc = r.headers.get("Location", "")
        if "token_main" not in loc:
            return None
        if loc.startswith("/"):
            loc = base + loc
        s.get(loc, timeout=timeout, verify=False)  # finalize
        return s
    except requests.RequestException:
        return None


def get_csrf(sess, base, site, form_path=None, timeout=20):
    base = base.rstrip("/")
    paths = [p for p in (form_path, _TOKEN_FALLBACK) if p]
    for p in paths:
        try:
            body = sess.get(base + p, params={"site": site}, timeout=timeout, verify=False).text
        except requests.RequestException:
            continue
        for rx in _CSRF_RE:
            m = rx.search(body)
            if m:
                return m.group(1)
    return ""
