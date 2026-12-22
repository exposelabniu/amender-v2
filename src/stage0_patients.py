#!/usr/bin/env python3
"""
AMENDER Stage-0 CROSS-PATIENT fixture helper (reusable).

Purpose: give the cross-patient IDOR cluster (CVE-2026-25929 patient_picture,
25930 LBF printable, 27943 eye_mag view-by-form_id, 25927 DICOM-by-doc_id) a real
authorization baseline so the bypass is observable.

IMPORTANT — what the real baseline is (source-grounded):
  OpenEMR core does NOT enforce a per-patient / per-provider / squad authorization on
  direct object access. `squads` are "sports team use only" (src/Common/Acl/AclMain.php:65)
  and gate the CALENDAR, not patient data. There is no product mechanism to restrict a
  user to a subset of patients for these endpoints. So a squad/provider-restriction
  baseline cannot be the differential.
  The control the fix commits ACTUALLY add is SESSION-ACTIVE-PATIENT BINDING:
    - 25929 (controllers/C_Document.class.php retrieve_action, fix fc4d00e): for the
      patient_picture context, require request patient_id === session $GLOBALS['pid'] else 403.
    - 25930 (interface/forms/LBF/printable.php, fix 8c76acd): force $patientid = session pid
      and verify forms.pid of the requested formid === session pid else 404.
    - 27943 (interface/forms/eye_mag/view.php, fixed in 8.0.0): verify forms.pid/encounter of
      the requested form_id === session pid/encounter else die('Form not found').
  So the authorization baseline IS the session's active patient (always present). The IDOR is:
  bind the session to patient A (set_pid=A), then request patient B's object by id. On a VULN
  build you get B's data; on a FIXED build you get 403/404. This helper seeds patient B's object
  with a distinctive marker so a cross-patient read is unambiguous.

All seeds are snapshot/restore friendly: callers snapshot the named tables BEFORE seeding and
restore AFTER. Picture/eye files on disk are removed explicitly.

Container map + login/set_pid are shared with stage0_encounter / db_snapshot.
"""
from __future__ import annotations
import os, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import db_snapshot as dbs  # DB_CONTAINER, snapshot, restore, row_count
from stage0_encounter import staff_login, set_pid, seed_form, tables_for  # reuse

# port -> (app container, webroot)
APP = {
    8085: ("openemr-800src-app", "/var/www/html"),
    8081: ("openemr-lab-704-openemr-1", "/var/www/localhost/htdocs/openemr"),
    8083: ("openemr-800-lab-openemr-1", "/var/www/html"),
    8084: ("openemr-703-lab-openemr-1", "/var/www/localhost/htdocs/openemr"),
    8086: ("openemr-820-lab-openemr-1", "/var/www/html"),
}
PHOTO_CATEGORY_ID = 10  # "Patient Photograph" (verified on 8081/8085)


def _mysql(port, sql):
    c = dbs.DB_CONTAINER[port]
    return subprocess.run(["docker", "exec", "-i", c, "sh", "-lc",
                           f"mysql -uroot -proot openemr -N -e {dbs._q(sql)}"],
                          capture_output=True, text=True, timeout=120)


def _dexec(port, argv, inp=None):
    app = APP[port][0]
    return subprocess.run(["docker", "exec", "-i", app] + argv,
                          input=inp, capture_output=True, text=True, timeout=120)


def ensure_two_patients(port, provA=1, provB=1):
    """Ensure pid 1001 (A) and 1002 (B) exist with distinct, marker-bearing names.
    providerID is set for realism / CareTeam derivation but is NOT the authz baseline."""
    sql = f"""
INSERT INTO patient_data (pid,pubpid,title,fname,lname,DOB,sex,date,providerID)
 VALUES (1001,'AMNDR-1001','Mr','Seed','PatientA','1980-01-01','Male',NOW(),{provA})
 ON DUPLICATE KEY UPDATE providerID={provA};
INSERT INTO patient_data (pid,pubpid,title,fname,lname,DOB,sex,date,providerID)
 VALUES (1002,'AMNDRPTB-x7','Mr','Bravo','PatientB','1981-02-02','Male',NOW(),{provB})
 ON DUPLICATE KEY UPDATE providerID={provB};
"""
    r = _mysql(port, sql)
    return r.returncode == 0


# ---------- 25929 patient picture ----------
def picture_tables():
    return ["documents", "categories_to_documents"]


def seed_patient_picture(port, pid, marker):
    """Seed a Patient-Photograph document for `pid` whose file bytes carry `marker`.
    Caller must snapshot picture_tables() first. Returns {doc_id, path, marker}.
    The file is a minimal valid PNG with the marker appended as a trailing tEXt-ish blob
    (retrieve_action serves the raw file bytes, so the marker is observable in the response)."""
    app, wr = APP[port]
    site_docs = f"{wr}/sites/default/documents"
    fname = f"amndr_pic_{pid}.png"
    rel = f"{pid}/{fname}"
    # minimal 1x1 PNG + appended marker (served verbatim)
    png = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
           b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc`\x00\x00\x00"
           b"\x04\x00\x01\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82") + b"AMNDRPIC:" + marker.encode()
    # write the file inside the container (apache-owned documents dir; use the app container)
    import base64
    b64 = base64.b64encode(png).decode()
    sh = (f"mkdir -p {site_docs}/{pid} && "
          f"echo {b64} | base64 -d > {site_docs}/{rel} && "
          f"chown -R apache {site_docs}/{pid} 2>/dev/null; "
          f"ls -l {site_docs}/{rel}")
    w = _dexec(port, ["sh", "-lc", sh])
    # insert the documents row + category link (id is NOT auto-increment; revision NOT NULL)
    ins = f"""
SET SESSION sql_mode='';
SET @nid := (SELECT COALESCE(MAX(id),0)+1 FROM documents);
INSERT INTO documents (id,type,size,date,url,mimetype,foreign_id,docdate,name,storagemethod,path_depth,encrypted,deleted,hash,revision,list_id,encounter_id,encounter_check,audit_master_approval_status)
 VALUES (@nid,'file_url',{len(png)},NOW(),'file://{rel}','image/png',{pid},CURDATE(),'{fname}',0,1,0,0,'',NOW(),0,0,0,1);
"""
    r1 = _mysql(port, ins)
    did = _mysql(port, f"SELECT id FROM documents WHERE foreign_id={pid} AND name='{fname}' ORDER BY id DESC LIMIT 1;").stdout.strip()
    if did:
        _mysql(port, f"INSERT INTO categories_to_documents (category_id,document_id) VALUES ({PHOTO_CATEGORY_ID},{did});")
    return {"doc_id": did, "path": f"{site_docs}/{rel}", "marker": marker, "write": w.stdout.strip(), "ins_rc": r1.returncode}


def cleanup_picture_file(port, pid):
    app, wr = APP[port]
    fpath = f"{wr}/sites/default/documents/{pid}/amndr_pic_{pid}.png"
    _dexec(port, ["rm", "-f", fpath])


# ---------- 25927 DICOM viewer-state (document_data by doc_id) ----------
def dicom_tables():
    return ["documents"]


def seed_dicom_state_doc(port, pid, marker):
    """Seed a document for `pid` whose document_data holds a DICOM viewer-state marker.
    library/ajax/upload.php action=fetch does `SELECT document_data FROM documents WHERE id=?`
    and base64_decodes it (save base64_encodes), so we store base64(marker). Returns the doc id.
    Caller snapshots dicom_tables() first."""
    import base64 as _b64
    stored = _b64.b64encode(marker.encode()).decode()
    sql = f"""
SET SESSION sql_mode='';
SET @nid := (SELECT COALESCE(MAX(id),0)+1 FROM documents);
INSERT INTO documents (id,type,size,date,url,mimetype,foreign_id,docdate,name,storagemethod,path_depth,encrypted,deleted,hash,revision,list_id,encounter_id,encounter_check,audit_master_approval_status,document_data)
 VALUES (@nid,'file_url',10,NOW(),'file://{pid}/dcm.dcm','application/dicom',{pid},CURDATE(),'amndr_dicom_{pid}.dcm',0,1,0,0,'',NOW(),0,0,0,1,'{stored}');
SELECT @nid;"""
    r = _mysql(port, sql)
    return r.stdout.strip().splitlines()[-1] if r.returncode == 0 else None


# ---------- 25930 LBF printable ----------
def lbf_tables():
    return ["forms", "form_encounter", "lbf_data", "layout_options", "layout_group_properties"]


def seed_lbf_form(port, pid, encounter, form_id, formname, field_id, value):
    """Seed a minimal LBF (layout-based form) layout + a form instance for `pid` carrying a
    marker field value, so printable.php?formname=<formname>&formid=<form_id> renders `value`.
    The field uses source='F' (normal field) -> lbf_current_value reads lbf_data by form_id only
    (no pid binding), which is the cross-patient vector. Caller snapshots lbf_tables() first."""
    sql = f"""
SET SESSION sql_mode='';
SET FOREIGN_KEY_CHECKS=0;
INSERT INTO layout_group_properties (grp_form_id,grp_group_id,grp_title,grp_seq,grp_columns)
 VALUES ('{formname}','','AMNDR Test LBF',1,1) ON DUPLICATE KEY UPDATE grp_title=grp_title;
INSERT INTO layout_group_properties (grp_form_id,grp_group_id,grp_title,grp_seq,grp_columns)
 VALUES ('{formname}','1','Main',1,1) ON DUPLICATE KEY UPDATE grp_title=grp_title;
INSERT INTO layout_options
 (form_id,field_id,group_id,title,seq,data_type,uor,fld_length,max_length,list_id,titlecols,datacols,default_value,edit_options,fld_rows,list_backup_id,source,codes)
 VALUES ('{formname}','{field_id}','1','AMNDR Marker',1,2,1,30,0,'',1,1,'','',0,'','F','')
 ON DUPLICATE KEY UPDATE title='AMNDR Marker';
INSERT INTO form_encounter (pid,encounter,date,reason) VALUES ({pid},{encounter},NOW(),'amender lbf fixture');
INSERT INTO forms (date,encounter,form_name,form_id,pid,user,authorized,deleted,formdir)
 VALUES (NOW(),{encounter},'AMNDR Test LBF',{form_id},{pid},'admin',1,0,'{formname}');
INSERT INTO lbf_data (form_id,field_id,field_value) VALUES ({form_id},'{field_id}','{value}');
"""
    r = _mysql(port, sql)
    return {"form_id": form_id, "formname": formname, "ok": r.returncode == 0, "err": r.stderr[:200]}


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    print("ensure_two_patients:", ensure_two_patients(port))
