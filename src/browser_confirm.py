#!/usr/bin/env python3
"""
AMENDER headless-browser confirm helper (read/confirm-only).

Used for the DOM-based XSS cluster, where the PHP side is attr-escaped but a client-side
sink (innerHTML / jQuery .html() / eval of a URL param) executes attacker markup. A pure
HTTP fetch cannot prove execution; this loads the page in headless Chromium, lets the
client JS run, and reports whether OUR benign marker actually executed.

Marker mechanism (benign, no payload beyond proving code-exec in the victim origin):
  - an init script hooks window.alert/confirm/prompt and document sink events, so a
    classic `alert(MARKER)` / `<script>window.__AMNDR=MARKER</script>` sets window.__AMNDR.
  - after load (and an optional trigger click), we read window.__AMNDR and any dialog text.

Auth: reuses the proven requests-based two-phase login (_amender_lib.session_login) to get a
finalized session cookie, then injects that cookie into the browser context. No credentials
are typed into the browser and the password never touches disk.

CLI:
  AMENDER_PASSWORD=pass python3 src/browser_confirm.py \
     --target http://127.0.0.1:8085 --user lowpriv \
     --url "/interface/.../page.php?param=<marker>" [--trigger "#selector"] [--marker AMNDRxxx]
Exit: 0 marker executed (CONFIRMED), 2 not executed, 3 env/login error.
"""
from __future__ import annotations
import argparse, os, sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "pocs"))

CHROMIUM = os.environ.get("AMENDER_CHROMIUM", "/usr/bin/chromium")


def _requests_cookies(base, site, user, password):
    """Finalized-session cookies via the proven two-phase login, as Playwright cookie dicts."""
    from _amender_lib import session_login
    sess = session_login(base, site, user, password)
    if sess is None:
        return None
    host = urlsplit(base).hostname
    out = []
    for c in sess.cookies:
        out.append({"name": c.name, "value": c.value,
                    "domain": c.domain or host, "path": c.path or "/"})
    # requests may store cookies with a leading-dot domain; Playwright wants the bare host too
    if not out:
        return None
    return out


INIT = r"""
window.__AMNDR = null;
(function(){
  function fire(v){ try{ window.__AMNDR = String(v); }catch(e){} }
  var _a=window.alert, _c=window.confirm, _p=window.prompt;
  window.alert   = function(x){ fire(x); return undefined; };
  window.confirm = function(x){ fire(x); return true; };
  window.prompt  = function(x){ fire(x); return ''; };
})();
"""


def confirm_xss(base, site, user, password, url_path, marker, trigger=None,
                wait_ms=2500, exec_only=True, cookies=None, js_trigger=None,
                extra_init=None):
    """Return dict: {ok, reason, marker_global, dialog, console}.

    cookies:   pre-built Playwright cookie dicts (skip the built-in login, e.g. when the page is
               rendered through a session set up elsewhere such as stage0_encounter).
    js_trigger: JS source evaluated after load (and after any `trigger` click) to fire a
               client-side sink that is not a simple click - e.g. a report's own search function.
    extra_init: extra JS evaluated as an init script BEFORE any page script runs - used to
               pre-define a global the page expects from a parent frame (e.g. webRoot) when the
               vulnerable page is loaded standalone rather than inside the OpenEMR frameset.
    """
    from playwright.sync_api import sync_playwright
    if cookies is None:
        cookies = _requests_cookies(base, site, user, password)
    if cookies is None:
        return {"ok": None, "reason": "login_failed"}
    full = base.rstrip("/") + url_path
    dialogs, console = [], []
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROMIUM,
                              args=["--no-sandbox", "--disable-dev-shm-usage"])
        ctx = b.new_context(ignore_https_errors=True)
        try:
            ctx.add_cookies(cookies)
        except Exception as e:
            b.close(); return {"ok": None, "reason": f"cookie_inject:{e}"}
        ctx.add_init_script(INIT)
        if extra_init:
            ctx.add_init_script(extra_init)
        pg = ctx.new_page()
        pg.on("dialog", lambda d: (dialogs.append(d.message), d.accept()))
        pg.on("console", lambda m: console.append(m.text))
        try:
            pg.goto(full, wait_until="load", timeout=30000)
        except Exception as e:
            # a load timeout can still have executed the sink; continue to read marker
            console.append(f"goto:{e}")
        if trigger:
            try:
                pg.click(trigger, timeout=4000)
            except Exception as e:
                console.append(f"trigger:{e}")
        if js_trigger:
            try:
                pg.evaluate(js_trigger)
            except Exception as e:
                console.append(f"js_trigger:{e}")
        pg.wait_for_timeout(wait_ms)
        mg = None
        try:
            mg = pg.evaluate("window.__AMNDR")
        except Exception as e:
            console.append(f"eval:{e}")
        b.close()
    fired = (mg is not None and marker in str(mg)) or any(marker in str(d) for d in dialogs)
    return {"ok": bool(fired), "reason": "marker_executed" if fired else "no_exec",
            "marker_global": mg, "dialog": dialogs, "console": console[-5:]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--user", default="lowpriv")
    ap.add_argument("--password", default=os.environ.get("AMENDER_PASSWORD", "pass"))
    ap.add_argument("--site", default="default")
    ap.add_argument("--url", required=True, help="path (may already contain the marker payload)")
    ap.add_argument("--trigger", default=None, help="optional CSS selector to click to fire the sink")
    ap.add_argument("--marker", default="AMNDRXSS")
    ap.add_argument("--wait", type=int, default=2500)
    a, _ = ap.parse_known_args()
    r = confirm_xss(a.target, a.site, a.user, a.password, a.url, a.marker,
                    trigger=a.trigger, wait_ms=a.wait)
    print(r)
    if r["ok"] is None:
        return 3
    return 0 if r["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
