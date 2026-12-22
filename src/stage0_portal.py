#!/usr/bin/env python3
"""Stage0 helper: provision OpenEMR patient-portal accounts for AMENDER confirms.

Reusable, read/confirm-safe (callers wrap in db_snapshot snapshot/restore). The portal must be
enabled (globals.portal_onsite_two_enable=1); it is on 8085. Password hashing uses stock bcrypt
(AuthHash has no site pepper), so `php -r password_hash(...)` inside the app container produces a
valid portal_pwd.

Functions:
  app_container(port)                 -> app container name for a port
  bcrypt(port, plain)                 -> a valid bcrypt hash via the container's PHP
  provision_patient(port, pid, uname, password, email, portal=True) -> seeds patient_data (+ a
      patient_access_onsite row when portal=True). Caller must snapshot those tables first.
  portal_login(base, uname, password, email, site='default') -> a requests.Session with an
      authenticated portal session (pid + patient_portal_onsite_two set), or None on failure.

Typical use (see synth_cve_2026_33931.py):
  dbs.snapshot(port, ["patient_data","patient_access_onsite", ...])
  provision_patient(port, 900100, "amndrA", "pass", "amndrA@example.com")
  sess = portal_login(base, "amndrA", "pass", "amndrA@example.com")
  ... confirm ...
  dbs.restore(port, [...])
"""
import os, sys, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import db_snapshot as dbs
import requests
requests.packages.urllib3.disable_warnings()

# No hardcoded ports: populated from logs/lab_targets.json by _merge_lab_targets().
APP = {}


def _merge_lab_targets():
    """Auto-register installer-built targets (logs/lab_targets.json)."""
    import json
    from pathlib import Path as _P
    f = _P(__file__).resolve().parent.parent / "logs" / "lab_targets.json"
    if not f.exists():
        return
    try:
        for e in json.loads(f.read_text()):
            p, app = e.get("port"), e.get("app_container")
            if p and app:
                APP.setdefault(int(p), app)
    except Exception:
        pass


_merge_lab_targets()


def app_container(port):
    return APP[port]


def bcrypt(port, plain):
    r = subprocess.run(["docker", "exec", APP[port], "php", "-r",
                        "echo password_hash($argv[1],PASSWORD_BCRYPT);", plain],
                       capture_output=True, text=True, timeout=60)
    h = r.stdout.strip()
    if not h.startswith("$2"):
        # older php -r arg passing: fall back to a literal
        r = subprocess.run(["docker", "exec", APP[port], "php", "-r",
                            "echo password_hash('%s',PASSWORD_BCRYPT);" % plain.replace("'", "")],
                           capture_output=True, text=True, timeout=60)
        h = r.stdout.strip()
    return h


def _sql(port, sql):
    dbs._sh(dbs.DB_CONTAINER[port], "mysql -uroot -proot openemr -e " + dbs._q(sql))


def provision_patient(port, pid, uname, password, email, portal=True,
                      fname="Amndr", lname="Ptest"):
    """Seed a patient; when portal=True also a portal login. Caller snapshots the tables first."""
    _sql(port, f"INSERT INTO patient_data (pid,pubpid,fname,lname,DOB,email,allow_patient_portal,date) "
               f"VALUES ({pid},'{pid}','{fname}','{lname}','1980-01-01','{email}','YES',NOW())")
    if portal:
        h = bcrypt(port, password)
        _sql(port, f"INSERT INTO patient_access_onsite "
                   f"(pid,portal_username,portal_login_username,portal_pwd,portal_pwd_status,date_created) "
                   f"VALUES ({pid},'{uname}','{uname}','{h}',1,NOW())")
    return pid


def portal_login(base, uname, password, email, site="default", timeout=30):
    base = base.rstrip("/")
    s = requests.Session()
    s.verify = False
    s.headers.update({"User-Agent": "AMENDER"})
    try:
        s.get(base + "/portal/index.php", params={"site": site}, timeout=timeout)  # sets itsme + cookies
        r = s.post(base + "/portal/get_patient_info.php",
                   data={"uname": uname, "pass": password, "passaddon": email, "languageChoice": "1"},
                   timeout=timeout, allow_redirects=False)
        loc = r.headers.get("Location", "")
        if "&w" in loc:            # &w / &w&c / &w&p / &w&u = failure
            return None
        return s
    except requests.RequestException:
        return None


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8085)
    ap.add_argument("--base", default="http://127.0.0.1:8085")
    a = ap.parse_args()
    dbs.snapshot(a.port, ["patient_data", "patient_access_onsite"])
    s = None
    try:
        provision_patient(a.port, 900100, "amndrA", "pass", "amndrA@example.com")
        s = portal_login(a.base, "amndrA", "pass", "amndrA@example.com")
        print("[+] portal login:", "OK" if s else "FAILED")
    finally:
        dbs.restore(a.port, ["patient_data", "patient_access_onsite"])
    # Non-zero exit on failure so the installer marks the build not-provisioned.
    sys.exit(0 if s else 5)
