#!/usr/bin/env python3
"""Stage0 helper: encounter-summary / custom_report.php render harness (REUSABLE).

Many OpenEMR display-XSS / PDF-SSRF / PDF-file-read CVEs live in a form's report.php, which is a
FUNCTION LIBRARY (no top-level call). It renders ONLY through the session-bound encounter summary
interface/patient_file/report/custom_report.php. custom_report iterates POST/GET vars whose name is
`<formdir>_<form_id>` with value `<encounter>` (preg_match '/^(.*)_(\\d+)$/'), then calls
FormReportRenderer->renderReport(formdir, ..., $pid, $encounter, ...), which include_once's the
form's report.php and calls `<formdir>_report($pid,$encounter,$cols,$form_id)`. `$pid` comes from
the SESSION (globals.php: $pid = session('pid')), so the session must be bound to the patient first
(set_pid). The form's narrative() INNER-JOINs many per-section tables all on
`forms.form_id = <section>.id`, so EVERY joined table needs a row with that id or the report is blank
(this was the historical blocker: under-seeding).

This module provides, generically (parameters = form type + field + payload, no per-CVE logic):
  staff_login(base, user, password, site)          -> authenticated requests.Session (or None)
  set_pid(sess, base, pid, site)                   -> bind the session to a patient
  seed_form(port, formdir, pid, encounter, form_id, fields)
                                                   -> seed forms + form_encounter + every joined
                                                      per-section table; set `fields` columns on the
                                                      section table that owns them. Caller snapshots
                                                      the tables first (tables_for(formdir)).
  render(sess, base, pid, form_key, pdf=False, site) -> custom_report.php response text
  tables_for(formdir)                              -> the exact table list to snapshot/restore

The join-table list per form is read live from the form's report.php `from ...` clause, so the
harness stays correct across versions and extends to new form-render CVEs by name alone.
"""
import os, re, sys, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import db_snapshot as dbs
import requests
requests.packages.urllib3.disable_warnings()

APP = {8085: "openemr-800src-app", 8081: "openemr-lab-704-openemr-1",
       8083: "openemr-800-lab-openemr-1", 8084: "openemr-703-lab-openemr-1"}

# Per-section table that owns each known sink column (so `fields` can be addressed by column name).
# The harness still seeds the FULL join set; this only routes a field to the right INSERT.
_COL_TABLE = {
    "eye_mag": {
        "HPI1": "form_eye_hpi", "HPI2": "form_eye_hpi", "HPI3": "form_eye_hpi",
        "CC1": "form_eye_hpi", "CC2": "form_eye_hpi", "CC3": "form_eye_hpi",
        "CHRONIC1": "form_eye_hpi", "CHRONIC2": "form_eye_hpi", "CHRONIC3": "form_eye_hpi",
    },
}


def app_container(port):
    return APP[port]


def _q(sql):
    return "'" + sql.replace("'", "'\\''") + "'"


def _mysql(port, sql):
    c = dbs.DB_CONTAINER[port]
    return subprocess.run(["docker", "exec", "-i", c, "mysql", "-uroot", "-proot", "-N", dbs.DB,
                           "-e", sql], capture_output=True, text=True, timeout=120)


_COLCACHE = {}


def _columns(port, table):
    key = (port, table)
    if key not in _COLCACHE:
        r = _mysql(port, f"SELECT column_name FROM information_schema.columns "
                         f"WHERE table_schema='{dbs.DB}' AND table_name='{table}';")
        _COLCACHE[key] = [c for c in r.stdout.split() if c]
    return _COLCACHE[key]


def _report_path(port, formdir):
    c = APP[port]
    for base in ("/var/www/html", "/var/www/localhost/htdocs/openemr"):
        r = subprocess.run(["docker", "exec", c, "sh", "-lc",
                            f"test -f {base}/interface/forms/{formdir}/report.php && echo {base}"],
                           capture_output=True, text=True, timeout=30)
        if r.stdout.strip():
            return f"{r.stdout.strip()}/interface/forms/{formdir}/report.php"
    return None


def join_tables(port, formdir):
    """Parse the form's report.php narrative query `from a,b,c where ...` to get the joined
    per-section tables (everything that must carry a row with id = forms.form_id)."""
    p = _report_path(port, formdir)
    if not p:
        return []
    c = APP[port]
    src = subprocess.run(["docker", "exec", c, "cat", p],
                         capture_output=True, text=True, timeout=30).stdout
    tabs = set()
    # section tables are referenced as  forms.form_id=<table>.id
    for m in re.finditer(r"forms\.form_id\s*=\s*([a-z0-9_]+)\.id", src):
        tabs.add(m.group(1))
    return sorted(tabs)


def tables_for(port, formdir):
    """Full snapshot/restore set: forms + form_encounter + every joined section table."""
    return ["forms", "form_encounter"] + join_tables(port, formdir)


def seed_form(port, formdir, pid, encounter, form_id, fields=None, form_name="Eye Exam"):
    """Seed a complete, renderable form fixture. Caller must snapshot tables_for() first."""
    fields = fields or {}
    # relax STRICT mode for THIS seed session only: many eye-exam section tables declare NOT NULL
    # columns with no default; the app itself writes them via a full form post. For a fixture we
    # only need the joined id + the sink field, so allow the engine to default-fill the rest.
    stmts = ["SET SESSION sql_mode='';", "SET FOREIGN_KEY_CHECKS=0;"]
    # 1) encounter
    stmts.append(
        f"INSERT INTO form_encounter (pid,encounter,date,reason) "
        f"VALUES ({pid},{encounter},NOW(),'amender fixture');")
    # 2) the forms registration row
    stmts.append(
        f"INSERT INTO forms (date,encounter,form_name,form_id,pid,user,authorized,deleted,formdir) "
        f"VALUES (NOW(),{encounter},{_sqlstr(form_name)},{form_id},{pid},'admin',1,0,{_sqlstr(formdir)});")
    # 3) a row (id=form_id) in every joined section table
    coltab = _COL_TABLE.get(formdir, {})
    section_fields = {}  # table -> {col: val}
    for col, val in fields.items():
        t = coltab.get(col)
        if t:
            section_fields.setdefault(t, {})[col] = val
    for t in join_tables(port, formdir):
        extra = dict(section_fields.get(t, {}))
        # Every section row is fetched by the form's `select *` join and @extract()'d into the
        # report scope. A section table's own `pid`/`encounter` column therefore CLOBBERS the
        # report's $pid/$encounter if left NULL -> the inner narrative() re-query returns empty and
        # extract(false) fatals. So bind pid/encounter on every section table that has them.
        tcols = {c.lower() for c in _columns(port, t)}
        if "pid" in tcols and not any(k.lower() == "pid" for k in extra):
            extra["pid"] = pid
        if "encounter" in tcols and not any(k.lower() == "encounter" for k in extra):
            extra["encounter"] = encounter
        cols = ["id"] + list(extra.keys())
        vals = [str(form_id)] + [_sqlstr(v) for v in extra.values()]
        stmts.append(f"INSERT INTO {t} ({','.join(cols)}) VALUES ({','.join(vals)});")
    sql = " ".join(stmts)
    r = _mysql(port, sql)
    if r.returncode != 0:
        raise RuntimeError(f"seed_form failed: {r.stderr[:300]}")
    return {"form_key": f"{formdir}_{form_id}", "encounter": str(encounter)}


def _sqlstr(v):
    return "'" + str(v).replace("\\", "\\\\").replace("'", "\\'") + "'"


def staff_login(base, user, password, site="default"):
    s = requests.Session()
    s.verify = False
    s.get(f"{base}/interface/login/login.php", params={"site": site}, timeout=30)
    r = s.post(f"{base}/interface/main/main_screen.php",
               params={"auth": "login", "site": site},
               data={"new_login_session_management": "1", "authProvider": "Default",
                     "authUser": user, "clearPass": password, "languageChoice": "1"},
               allow_redirects=False, timeout=30)
    loc = r.headers.get("Location", "")
    if "token_main" not in loc:
        return None
    # finalize
    fin = loc if loc.startswith("http") else f"{base}{loc if loc.startswith('/') else '/'+loc}"
    s.get(fin, timeout=30)
    return s


def set_pid(sess, base, pid, site="default"):
    # demographics.php?set_pid=N calls setpid() -> session('pid')=N
    sess.get(f"{base}/interface/patient_file/summary/demographics.php",
             params={"set_pid": str(pid), "site": site}, timeout=30)


def render(sess, base, pid, form_key, encounter, pdf=False, site="default"):
    set_pid(sess, base, pid, site)
    data = {form_key: str(encounter)}
    if pdf:
        data["pdf"] = "1"
    r = sess.post(f"{base}/interface/patient_file/report/custom_report.php", data=data, timeout=90)
    return r


if __name__ == "__main__":
    # self-test: seed an eye_mag fixture with a benign marker in HPI1, render, confirm reflection.
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8085
    base = f"http://127.0.0.1:{port}"
    pid, enc, fid = 1001, 90090001, 990001
    marker = "<script>AMNDRSELFTEST()</script>"
    tabs = tables_for(port, "eye_mag")
    print("join tables:", tabs)
    dbs.snapshot(port, tabs)
    try:
        info = seed_form(port, "eye_mag", pid, enc, fid, {"HPI1": marker})
        print("seeded:", info)
        s = staff_login(base, "admin", os.environ.get("AMENDER_PASSWORD", ""))
        print("login:", "ok" if s else "FAIL")
        r = render(s, base, pid, info["form_key"], info["encounter"])
        print("render:", r.status_code, "len", len(r.text), "marker_raw", marker in r.text)
    finally:
        dbs.restore(port, tabs)
        print("restored")
