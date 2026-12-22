#!/usr/bin/env python3
"""
AMENDER v2 Stage-0 provisioner (updated skill §4). Idempotent; run once per target.
Logs each step to logs/prep_<port>.log.

Provisions, on a target:
  4a credentials: admin + a Front-Office low-priv user + a Clinician user, each with
     password == AMENDER_PASSWORD, reset INSIDE the container (correct bcrypt), and a
     302 login verification for every identity.
  4b role+data: a clinical-role user (Clinicians group) and a seeded patient + note
     owned by admin (a different user than the clinician), for cross-user IDOR.
  4c OAuth: register + enable one API client (used only by API-surface CVEs).

Usage: AMENDER_PASSWORD=... python3 src/stage0.py --port 8085
"""
from __future__ import annotations
import argparse, json, os, subprocess, sys, time
from pathlib import Path
import urllib.request, urllib.parse

ROOT = Path(__file__).resolve().parent.parent
# port -> (app container, db container, db host as seen from the app).
# No hardcoded ports: the registry (logs/lab_targets.json) is the single source of
# truth; _merge_lab_targets() populates this from it at import.
TARGETS = {}


def _merge_lab_targets():
    """Auto-register builds stood up by the openemr-version-installer skill
    (logs/lab_targets.json) so stage0 provisioning works on them with no edit here."""
    f = ROOT / "logs" / "lab_targets.json"
    if not f.exists():
        return
    try:
        for e in json.loads(f.read_text()):
            p = e.get("port")
            app, db, host = e.get("app_container"), e.get("db_container"), e.get("db_host")
            if p and app and db and host:
                TARGETS.setdefault(int(p), (app, db, host))
    except Exception:
        pass


_merge_lab_targets()
CLIN_USER = "clinician"
LOW_USER = "lowpriv"
GROUP_CLINICIANS = 12  # gacl_aro_groups: Clinicians
GROUP_FRONT = 14       # gacl_aro_groups: Front Office


def log(port, msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line)
    (ROOT / "logs").mkdir(exist_ok=True)
    with open(ROOT / "logs" / f"prep_{port}.log", "a") as f:
        f.write(line + "\n")


def dexec(container, argv, stdin=None):
    return subprocess.run(["docker", "exec", "-i", container] + argv,
                          input=stdin, capture_output=True, text=True, timeout=60)


def php(app, code):
    return dexec(app, ["php"], stdin=code)


def login_302(port, user, pw) -> bool:
    data = urllib.parse.urlencode({
        "new_login_session_management": "1", "authProvider": "Default",
        "authUser": user, "clearPass": pw, "languageChoice": "1"}).encode()
    url = f"http://127.0.0.1:{port}/interface/main/main_screen.php?auth=login&site=default"
    req = urllib.request.Request(url, data=data)
    try:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a): return None
        op = urllib.request.build_opener(NoRedirect)
        op.open(req, timeout=30)
        return False
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location", "")
        return e.code == 302 and "main.php" in loc and "token_main" in loc
    except Exception:
        return False


def ensure_user_password(port, app, dbhost, user, pw):
    """Reset a user's password INSIDE the container (correct bcrypt)."""
    code = f"""<?php
$h = password_hash({pw!r}, PASSWORD_DEFAULT);
$m = @new mysqli({dbhost!r}, 'root', 'root', 'openemr');
if ($m->connect_errno) {{ fwrite(STDERR, 'dbfail'); exit(1); }}
$s = $m->prepare("UPDATE users_secure SET password=?, last_update_password=NOW() WHERE username=?");
$u = {user!r}; $s->bind_param('ss', $h, $u); $s->execute();
echo $s->affected_rows;
"""
    r = php(app, code)
    return r.stdout.strip()


def ensure_user(port, app, dbhost, user, group_id, fname, lname, pw):
    """Create a non-admin user in the given gacl group if absent, else repair it.
    Idempotent; sets every field the 7.0.4 / 8.0.0.3 login path requires:
      - users: uuid (non-null), facility_id, cal_ui, standard menu roles, active/authorized
      - users_secure: bcrypt password + non-null counters/last_update
      - gacl_aro: section_value='users' (NOT 'user'), explicit id (phpGACL ids aren't AI)
      - gacl_groups_aro_map: link aro -> group (phpGACL login check)
      - legacy `groups`: 'Default' row (legacy login check on older builds)
    """
    code = f"""<?php
$m = @new mysqli({dbhost!r}, 'root', 'root', 'openemr');
if ($m->connect_errno) {{ fwrite(STDERR,'dbfail:'.{dbhost!r}); exit(1); }}
$u = {user!r}; $gid = {group_id};
$h = password_hash({pw!r}, PASSWORD_DEFAULT);
$r = $m->query("SELECT id FROM users WHERE username='$u'");
if ($r->num_rows == 0) {{
  $m->query("INSERT INTO users
      (uuid, username, password, fname, lname, authorized, active, see_auth, calendar,
       cal_ui, facility_id, main_menu_role, patient_menu_role, portal_user)
      VALUES (UNHEX(REPLACE(UUID(),'-','')), '$u', 'no_longer_used', {fname!r}, {lname!r},
              1, 1, 1, 1, 3, 3, 'standard', 'standard', 0)");
  $uid = $m->insert_id;
  $s = $m->prepare("INSERT INTO users_secure
      (id, username, password, last_update_password, last_update,
       total_login_fail_counter, login_fail_counter) VALUES (?,?,?,NOW(),NOW(),0,0)");
  $s->bind_param('iss', $uid, $u, $h); $s->execute();
  $created = "created uid=$uid";
}} else {{
  $m->query("UPDATE users SET uuid=COALESCE(uuid,UNHEX(REPLACE(UUID(),'-',''))),
             authorized=1, active=1, facility_id=IF(facility_id=0,3,facility_id),
             cal_ui=IF(cal_ui=0,3,cal_ui) WHERE username='$u'");
  $s = $m->prepare("UPDATE users_secure SET password=?, last_update_password=NOW(),
             last_update=COALESCE(last_update,NOW()),
             total_login_fail_counter=COALESCE(total_login_fail_counter,0),
             login_fail_counter=COALESCE(login_fail_counter,0) WHERE username='$u'");
  $s->bind_param('s', $h); $s->execute();
  $created = "repaired";
}}
// gacl aro — MUST be section_value='users' (plural) for phpGACL login lookup
$r = $m->query("SELECT id FROM gacl_aro WHERE value='$u'");
if ($r->num_rows == 0) {{
  $mx = $m->query("SELECT COALESCE(MAX(id),12)+1 AS n FROM gacl_aro")->fetch_assoc()['n'];
  $m->query("INSERT INTO gacl_aro (id, section_value, value, order_value, name, hidden)
             VALUES ($mx, 'users', '$u', 10, {lname!r}, 0)");
  $aro = $mx;
}} else {{
  $aro = $r->fetch_assoc()['id'];
  $m->query("UPDATE gacl_aro SET section_value='users' WHERE id=$aro");
}}
$m->query("DELETE FROM gacl_groups_aro_map WHERE aro_id=$aro");
$m->query("INSERT INTO gacl_groups_aro_map (group_id, aro_id) VALUES ($gid, $aro)");
$m->query("INSERT INTO `groups` (name, user) SELECT 'Default','$u' FROM dual
           WHERE NOT EXISTS (SELECT 1 FROM `groups` WHERE name='Default' AND user='$u')");
echo "$created aro=$aro grp=$gid";
"""
    r = php(app, code)
    return (r.stdout + r.stderr).strip()


def ensure_seed(port, app, dbhost):
    """Seed one patient + one note owned by admin (cross-user target for IDOR)."""
    code = f"""<?php
$m = @new mysqli({dbhost!r}, 'root', 'root', 'openemr');
if ($m->connect_errno) {{ fwrite(STDERR,'dbfail'); exit(1); }}
$r = $m->query("SELECT pid FROM patient_data WHERE pid=1001");
if ($r->num_rows == 0) {{
  $m->query("INSERT INTO patient_data (pid,pubpid,title,fname,lname,DOB,sex,date)
             VALUES (1001,'AMNDR-1001','Mr','Seed','Patient','1980-01-01','Male',NOW())");
}}
$r = $m->query("SELECT id FROM pnotes WHERE pid=1001 AND user='admin' LIMIT 1");
if ($r->num_rows == 0) {{
  $m->query("INSERT INTO pnotes (date,body,pid,user,groupname,activity,authorized,title,assigned_to,deleted,message_status)
             VALUES (NOW(),'CONFIDENTIAL SEED NOTE for IDOR confirm',1001,'admin','Default',1,1,'Message','admin',0,'New')");
  $note=$m->insert_id;
}} else {{ $row=$r->fetch_row(); $note=$row[0]; }}
// Cross-user Message Center message (admin-owned, unique title) for authz/disclosure
// confirms such as CVE-2026-25220 (messages.php?show_all=yes). A different owner than
// the low-priv test user, so reading it proves the cross-user boundary bypass.
$r = $m->query("SELECT id FROM pnotes WHERE title='AMNDRLEAKx7' LIMIT 1");
if ($r->num_rows == 0) {{
  $m->query("INSERT INTO pnotes (date,body,pid,user,groupname,activity,authorized,title,assigned_to,deleted,message_status)
             VALUES (NOW(),'AMNDR cross-user private message',0,'admin','Default',1,1,'AMNDRLEAKx7','admin',0,'New')");
  $msg=$m->insert_id;
}} else {{ $row=$r->fetch_row(); $msg=$row[0]; }}
// Dated reminder from admin (CVE-2026-33304 sentBy[]/sentTo[] IDOR). pid 1001.
$aid = (int)($m->query("SELECT id FROM users WHERE username='admin' LIMIT 1")->fetch_assoc()['id'] ?? 1);
$r = $m->query("SELECT dr_id FROM dated_reminders WHERE dr_message_text LIKE 'AMNDRREMx7%' LIMIT 1");
if ($r && $r->num_rows == 0) {{
  $m->query("INSERT INTO dated_reminders
     (dr_from_ID,dr_message_text,dr_message_sent_date,dr_message_due_date,pid,message_priority,
      message_processed,processed_date,dr_processed_by)
     VALUES ($aid,'AMNDRREMx7 confidential reminder',NOW(),'2027-01-01',1001,1,0,'0000-00-00 00:00:00',0)");
  $drid=$m->insert_id;
  $m->query("INSERT INTO dated_reminders_link (dr_id,to_id) VALUES ($drid,$aid)");
}}
echo "note=$note msg=$msg";
"""
    r = php(app, code)
    return (r.stdout + r.stderr).strip()


def ensure_faxsms(port, app, dbhost):
    """Provision the Fax/SMS (oe-module-faxsms) module so disposeDocument file-read
    (CVE-2026-24849 class) is reachable from a clean DB. Idempotent. A real faxing
    deployment has all three of these; none is a security toggle that fakes the bug:
      - globals.oefax_enable_fax = 3 (EtherFax vendor) so AppDispatch instantiates a
        fax controller (else getServiceInstance returns null -> no handler).
      - a `modules` registration row (mod_active=1, type=0) so ModulesApplication
        allows access to the custom module dir (else globals.php returns 401).
      - the `module_faxsms_credentials` table (the module's install SQL) so
        getSetup() does not fatal (else 500 on a missing table).
    """
    code = f"""<?php
$m = @new mysqli({dbhost!r}, 'root', 'root', 'openemr');
if ($m->connect_errno) {{ fwrite(STDERR,'dbfail:'.{dbhost!r}); exit(1); }}
// 1) fax vendor global (EtherFax=3) + sms vendor (Twilio=2, for getNotificationLog)
$m->query("INSERT INTO globals (gl_name,gl_index,gl_value) VALUES ('oefax_enable_fax',0,'3')
           ON DUPLICATE KEY UPDATE gl_value='3'");
$m->query("INSERT INTO globals (gl_name,gl_index,gl_value) VALUES ('oefax_enable_sms',0,'2')
           ON DUPLICATE KEY UPDATE gl_value='2'");
// notification_log PHI row (CVE-2026-33305 getNotificationLog authz disclosure)
$r = $m->query("SELECT iLogId FROM notification_log WHERE patient_info LIKE 'AMNDRPHIx7%' LIMIT 1");
if ($r && $r->num_rows == 0) {{
  $m->query("INSERT INTO notification_log
     (pid,pc_eid,sms_gateway_type,smsgateway_info,message,email_sender,email_subject,type,
      patient_info,pc_eventDate,pc_endDate,pc_startTime,pc_endTime,dSentDateTime)
     VALUES (1001,1,'SMS','','reminder msg','','','SMS','AMNDRPHIx7 Seed Patient 555-0100',
      '2026-01-01','2026-01-01','09:00:00','09:30:00',NOW())");
}}
// 2) module registration row
$r = $m->query("SELECT mod_id FROM modules WHERE mod_directory='oe-module-faxsms'");
if ($r->num_rows == 0) {{
  $m->query("INSERT INTO modules
      (mod_name,mod_directory,mod_parent,mod_type,mod_active,mod_ui_name,mod_relative_link,
       mod_ui_order,mod_ui_active,mod_description,mod_nick_name,mod_enc_menu,directory,date,
       sql_run,type,sql_version,acl_version)
      VALUES ('Fax SMS Email Voice Module','oe-module-faxsms','','',1,'Oe-module-faxsms',
              'oe-module-faxsms/index.php',0,0,'','','','',NOW(),1,0,'6.0.0','')");
  $mod = 'registered';
}} else {{
  $m->query("UPDATE modules SET mod_active=1 WHERE mod_directory='oe-module-faxsms'");
  $mod = 'active';
}}
// 3) credentials table (module install SQL)
$m->query("CREATE TABLE IF NOT EXISTS module_faxsms_credentials (
   id int(11) unsigned NOT NULL AUTO_INCREMENT,
   auth_user int(11) unsigned DEFAULT 0, vendor varchar(63) DEFAULT NULL,
   credentials mediumblob NOT NULL, updated datetime DEFAULT current_timestamp(),
   setup_persist tinytext DEFAULT NULL, PRIMARY KEY (id),
   UNIQUE KEY vendor (auth_user,vendor))
   ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci");
$tbl = ($m->query("SHOW TABLES LIKE 'module_faxsms_credentials'")->num_rows) ? 'table' : 'NOTABLE';
echo "faxsms: fax_global=3 mod=$mod $tbl";
"""
    r = php(app, code)
    return (r.stdout + r.stderr).strip()


def ensure_api_globals(port, app, dbhost):
    """Turn on the REST/FHIR/Portal APIs, the OAuth password grant, and the patient
    portal in globals, and point site_addr_oath / portal addresses at this build.
    Without these, /oauth2/.../registration 404s or returns 'API is disabled' and the
    portal login fails. Each global is its own statement (a single multi-row INSERT
    rolls ALL rows back if any one is rejected, which silently left the APIs off)."""
    base = f"http://localhost:{port}"
    pairs = [
        ("rest_api", "1"), ("rest_fhir_api", "1"), ("rest_portal_api", "1"),
        ("oauth_password_grant", "1"),
        ("portal_onsite_two_enable", "1"), ("portal_onsite_enable", "1"),
        ("site_addr_oath", base),
        ("portal_onsite_two_address", base + "/portal"),
    ]
    sql = "".join(
        f"INSERT INTO globals (gl_name,gl_index,gl_value) VALUES ('{n}',0,'{v}') "
        f"ON DUPLICATE KEY UPDATE gl_value='{v}';\n" for n, v in pairs)
    r = dexec(dbhost_to_db(port), ["sh", "-lc",
              "mysql -uroot -proot openemr <<'SQL'\n" + sql + "SQL"])
    # Globals are cached per worker; restart the app so the new values take effect.
    subprocess.run(["docker", "restart", app], capture_output=True, text=True, timeout=120)
    _wait_http(port, 180)
    return "api+portal globals set; app restarted" if r.returncode == 0 else f"globals err: {r.stderr[:120]}"


def dbhost_to_db(port):
    """DB container name for a port (globals writes go to the DB container)."""
    return TARGETS[port][1]


def _wait_http(port, timeout=180):
    url = f"http://127.0.0.1:{port}/interface/login/login.php?site=default"
    end = time.time() + timeout
    while time.time() < end:
        try:
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a): return None
            urllib.request.build_opener(NoRedirect).open(url, timeout=10)
            return True
        except urllib.error.HTTPError:
            return True          # a 302/200 both mean the web root is answering
        except Exception:
            time.sleep(3)
    return False


def ensure_oauth(port, pw) -> dict | None:
    """Register + enable one OAuth client, then VERIFY it by fetching a password-grant
    access token. Returns a dict with client_id/client_secret and token_ok=True only
    when a real access_token came back."""
    body = json.dumps({
        "application_type": "private", "client_name": "AMENDER",
        "token_endpoint_auth_method": "client_secret_post",
        "scope": "openid offline_access api:oemr api:port user/patient.read user/patient.write",
        "redirect_uris": ["http://localhost/callback"],
        "grant_types": ["password", "refresh_token"]}).encode()
    reg_url = f"http://127.0.0.1:{port}/oauth2/default/registration"
    req = urllib.request.Request(reg_url, data=body, headers={"Content-Type": "application/json"})
    try:
        j = json.loads(urllib.request.urlopen(req, timeout=20).read())
    except Exception as e:
        return {"error": str(e), "token_ok": False}
    cid, csec = j.get("client_id"), j.get("client_secret")
    if not cid:
        return {"error": "no client_id", "token_ok": False}
    # enable it in the DB
    app, db, dbhost = TARGETS[port]
    dexec(db, ["sh", "-lc",
               f"mysql -uroot -proot openemr -e \"UPDATE oauth_clients SET is_enabled=1 WHERE client_id='{cid}'\""])
    # verify: password-grant token
    tok_data = urllib.parse.urlencode({
        "grant_type": "password", "client_id": cid, "client_secret": csec,
        "scope": "openid offline_access api:oemr user/patient.read",
        "user_role": "users", "username": "admin", "password": pw}).encode()
    tok_url = f"http://127.0.0.1:{port}/oauth2/default/token"
    treq = urllib.request.Request(tok_url, data=tok_data,
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})
    token_ok = False
    try:
        tj = json.loads(urllib.request.urlopen(treq, timeout=20).read())
        token_ok = bool(tj.get("access_token"))
    except Exception as e:
        j["token_error"] = str(e)
    return {"client_id": cid, "client_secret": csec, "token_ok": token_ok}


def provision(port, pw):
    app, db, dbhost = TARGETS[port]
    log(port, f"=== Stage 0 provisioning port {port} ({app}) ===")
    # 4a admin credential + 302 verify
    n = ensure_user_password(port, app, dbhost, "admin", pw)
    log(port, f"4a admin: pw_rows={n} login_302={'OK' if login_302(port,'admin',pw) else 'FAIL'}")
    # 4b non-admin roles (created/repaired idempotently) + 302 verify
    r1 = ensure_user(port, app, dbhost, LOW_USER, GROUP_FRONT, "Low", "Priv", pw)
    log(port, f"4b lowpriv(FrontOffice): {r1} login_302={'OK' if login_302(port,LOW_USER,pw) else 'FAIL'}")
    r2 = ensure_user(port, app, dbhost, CLIN_USER, GROUP_CLINICIANS, "Clin", "Ician", pw)
    log(port, f"4b clinician(Clinicians): {r2} login_302={'OK' if login_302(port,CLIN_USER,pw) else 'FAIL'}")
    seed = ensure_seed(port, app, dbhost)
    log(port, f"4b seed: {seed}")
    # 4d optional modules: Fax/SMS (disposeDocument file-read class)
    fax = ensure_faxsms(port, app, dbhost)
    log(port, f"4d faxsms: {fax}")
    # 4e enable REST/FHIR/Portal APIs + OAuth password grant + portal (needed by 4c/portal)
    gl = ensure_api_globals(port, app, dbhost)
    log(port, f"4e api/portal globals: {gl}")
    # 4c OAuth client + token verification (API bugs only)
    oc = ensure_oauth(port, pw)
    oauth_ok = bool(oc and oc.get("client_id") and oc.get("token_ok"))
    if oc and oc.get("client_id"):
        log(port, f"4c oauth: client_id={oc['client_id']} token_ok={oc.get('token_ok')}")
        # persist to a provisioning record (NOT a password file)
        rec = ROOT / "logs" / f"oauth_{port}.json"
        rec.write_text(json.dumps(oc, indent=2))
    else:
        log(port, f"4c oauth: {oc}")
    log(port, f"=== done port {port} (oauth_ok={oauth_ok}) ===")
    return oauth_ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    a = ap.parse_args()
    pw = os.environ.get("AMENDER_PASSWORD")
    if not pw:
        sys.exit("AMENDER_PASSWORD not set")
    if a.port not in TARGETS:
        sys.exit(f"unknown port {a.port}")
    oauth_ok = provision(a.port, pw)
    # Non-zero exit when OAuth/API did not truly work, so the installer records
    # provisioned:false rather than claiming success.
    sys.exit(0 if oauth_ok else 4)


if __name__ == "__main__":
    main()
