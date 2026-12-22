# AMENDER v2 – Automated CVE Exploitation Pipeline (decomposed synthesis)

**Slash command:** `/amender`
**Install path:** `<project-root>/.claude/commands/amender.md`

Run `/amender` from inside any clone of the AMENDER project. The only lab-specific
inputs are the **target URL** and **credentials** for your local OpenEMR container.
Everything else (target selection, precondition provisioning, PoC synthesis,
module generation, correction loops, logging) is handled automatically.

**What changed from v1 (why this version exists):**
1. **Stage 0 precondition provisioning** – each CVE's required lab state (low-priv
   user, optional module, API, seeded data) is set up before M1, so bugs are not
   blocked by missing setup.
2. **Decomposed, patch-grounded synthesis** – PoCs are built from the exact
   endpoint/params/confirm condition extracted from the advisory's **patch commit**,
   not guessed. This kills wrong-endpoint flailing and false positives.
3. **Reflection by full-file rewrite** – the M3/M5 correction loops REWRITE the whole
   file each iteration. No unified diffs / `patch`. This removes the `PATCH_FAIL`
   failure mode that wasted entire correction budgets in v1.
4. **Convergence check** – a loop stops early when an iteration does not change the
   outcome signal, instead of burning all iterations.
5. **Real patch-level targeting** – version selection uses the true `version.php`
   patch level (e.g. the `openemr/openemr:8.0.0` tag is really 8.0.0.3).

---

## 1. Detect the project root

The project root contains `src/`, `data/`, `modules/`, and `logs/`. Walk up from the
cwd until you find all four. If not found, tell the user to `cd` into their
openemr-lab clone and re-run. All paths below are relative to this root.

---

## 2. Parse inputs

Invoked as:
- `/amender CVE-2026-24849`
- `/amender CVE-2026-24849 --target http://localhost:8085`
- `/amender --batch 2026` (run all CVEs whose ID year is >= 2026)

Extract: `CVE_ID` (or batch filter), `TARGET`/`PORT` (see Step 3), `USER` (default
`admin`), `SITE` (default `default`), `MAX_ITER_M3` (default 8), `MAX_ITER_M5`
(default 8), `PASSWORD` (from `AMENDER_PASSWORD` env, never written to a file).

**Local-target rule:** `TARGET` must resolve to `localhost`, `127.0.0.1`, or a
private RFC-1918 range. Refuse any public IP.

---

## 3. Select the target version and port

Read the version-to-port map in the batch runner (`INSTALLED` dict). Labels are the
REAL `version.php` level (`major.minor.patch.realpatch`), e.g. `8.0.0.3` for the
Docker tag and `8.0.0` for the unpatched source build.

For a CVE, parse its affected range from `data/openemr_cves.csv` (`Affected_Versions`)
and pick the installed version that is **inside** the range AND highest (so the most
code is present). For `< X` use the highest installed build strictly below `X`; for
`<= X` / exact `X` use `X`. If no installed version matches, log `no_local_target`
and stop for that CVE. Never send a `< X.Y.Z.P` CVE to a build at or above its fix.

---

## 4. Stage 0 — Precondition provisioning (run before M1)

Read the CVE advisory and its patch commit, then set up ONLY what that CVE documents
as required, on the target, and log it to `logs/prep_<port>.log`:

- **Low-privilege user needed** (any access-control / authz / IDOR bug): ensure a
  non-admin user exists (e.g. `lowpriv`, Front Office ACL only) and use its creds for
  M1. Admin masks authz bugs, so authz CVEs MUST be tested as the low-priv user.
- **Optional module needed** (FaxSMS, Patient Portal, etc.): enable and install it.
- **REST/FHIR or OAuth flow needed:** enable the API and the relevant grant.
- **Seeded data needed** (IDOR reads of a note/patient/signature): create the minimal
  record the read targets (e.g. one patient, one note, one staff signature), and use
  its real id as the probe. A missing record makes a genuine bug look like a fail.

Provision only what the advisory calls for. Do NOT flip unrelated switches to force a
pass. If a CVE would confirm only under a configuration no real deployment runs, log
`needs_unrealistic_config` and skip, rather than manufacturing a confirmation.

---

## 5. Resolve the config by decomposition (patch-grounded)

Compute `cve_slug` = lowercased CVE with `-`→`_`. If `data/<cve_slug>.json` exists and
is complete, use it. Otherwise build it via these subtasks, in order. Prefer a cheap
model for the extraction subtasks; use the strong model only where noted.

**5a. Fetch sources.** Try Exploit-DB, GitHub, Packet Storm for a public PoC
(`poc_source`). In all cases also fetch the NVD advisory, the GHSA advisory, and
**the patch commit(s)** linked from them (`All_GitHub_PoC_Links` in the CSV plus the
advisory references). The patch diff is the source of truth.

**5b. Extract the mechanism from the patch commit (subtask):** from the diff, read
what the patch ADDED (an ACL check, an escaping call, a parameterized query). The
vulnerable endpoint is the file the patch changed; the vulnerable parameter is the one
the patch newly validates; the confirm condition is the behavior the patch removed.
Record `vuln_endpoint`, `vuln_method`, `vuln_params`, `confirm_pattern`, `fail_markers`.

**5c. Classify `vuln_class`** from the diff: `file_read`, `rce_upload`, `sqli`,
`ssrf`, `xxe`, `xss`, `idor`, `authz_bypass`, `auth_bypass`. If unsure, set `unknown`.

**5d. Write `data/<cve_slug>.json`** with the generic schema only (no module-specific
field names). Include `cve`, `module_type` (`auxiliary`), `author`
("AMENDER / Rezwanul Haque"), `references`, `poc_source`, `poc_url` (the patch commit),
and `_notes`. msftidy: no `<` in `name` (use "prior to X.Y.Z"); EDB refs as
`["EDB","<id>"]`.

---

## 6. Synthesize the PoC (read/confirm only)

If a valid public Python PoC was fetched, use it. Otherwise assemble
`data/pocs/synth_<cve_slug>.py` mechanically from the Step-5 fields:

- `argparse` interface matching `run_poc.py` exactly: `--target --user --password
  --site --probe-file`.
- Authenticate against the login endpoint (follow redirects; OpenEMR login returns a
  302 to `main.php?token_main=...` on success and back to `login_screen.php` on fail).
- Send exactly the documented request to `vuln_endpoint` with `vuln_method` and
  `vuln_params`, substituting `{{probe_file}}`.
- Carry the `site` through as needed (`globals.php` reads `$_GET['site']`).
- Confirm ONLY via `confirm_pattern`; exit 0 on confirm, 2 otherwise, 3 on env error.
- **Read/confirm only.** Never write, delete, upload, or execute, even when the
  advisory documents those paths. For a delete/write bug, confirm the handler is
  reachable by the unauthorized role (e.g. it reaches the CSRF/ACL check) without
  performing the destructive action.
- **No endpoint-spraying.** Target the one documented endpoint. If it does not
  confirm, that is M3's job to diagnose, not a reason to try unrelated URLs. A
  confirmation on any endpoint other than the documented one is a false positive and
  must not be accepted.

---

## 7. M1 — Run the PoC

```bash
AMENDER_PASSWORD=<PASSWORD> python3 src/run_poc.py --poc <poc_path> \
  --target <TARGET> --user <USER> --password <PASSWORD> --site <SITE> \
  --probe-file <PROBE_FILE>
```
Exit 0 → CONFIRMED, go to M4. Exit 2 → go to M3. Exit 3 → stop (env). Exit 1 → fix args.

For an authz/IDOR CVE, run M1 as the **low-priv** user from Stage 0. If it confirms as
admin but the point is a privilege boundary, that is a false positive; re-test as
low-priv and trust that result.

---

## 8. M3 — PoC correction loop (reflection by rewrite)

Only if M1 exits 2. Each iteration (up to `MAX_ITER_M3`):
1. Give the model the current PoC file, the M1 error output, and the Step-5 patch
   facts. Ask it to return the **COMPLETE corrected PoC file**, not a diff.
2. Write that file wholesale (overwrite). Never use `patch`/unified diffs.
3. Re-run M1. If exit 0 → M4.
4. **Convergence check:** if the exit code AND the key response signal (status, length,
   confirm/fail marker) are identical to the previous iteration, the loop is stuck.
   Stop early and log `exhausted` with the reason, rather than spending more iterations.

If `MAX_ITER_M3` is reached, log `exhausted`.

---

## 9. M4 — Generate the Metasploit module

```bash
python3 src/generate_module.py --config data/<cve_slug>.json --out modules/
```
Output: `modules/auxiliary/openemr_<cve_slug>_<vuln_class>.rb` (keep modules under
`modules/auxiliary/` so msfconsole can load them). Exit 0 → live test. Exit 2 → M5.

**Known generator fixups (apply directly, step 7c style):** strip any stray markdown
code fences (```ruby ... ```) the model left in the `.rb`; ensure `class
MetasploitModule < Msf::Auxiliary` and the HttpClient mixin; ensure the file lives
under `modules/auxiliary/`.

---

## 10. M5 — Module correction loop (reflection by rewrite)

Only if M4 exits 2. Same discipline as M3: hand the model the whole `.rb`, the gate
error (`ruby -c` / msftidy) or live-test error, and the patch facts; get back the
**complete rewritten `.rb`**; overwrite; re-check. Convergence check as in M3. Cap at
`MAX_ITER_M5`.

**Known Metasploit runtime fixups** (common, apply directly):
- `target_uri.path` returns a String in current Metasploit → use `datastore['TARGETURI']`.
- OpenEMR login returns HTTP 302 on success → accept `[200,301,302,303]`, detect
  failure by `login_screen.php` / `error=1` in the Location header or body, not by
  `code != 200`.
- Handler returns "Site ID is missing from session data!" → send `site` as
  `vars_get` on the request.

---

## 11. Live msfconsole test (always, after M4 or M5 passes)

```bash
msfconsole -q -x "loadpath $(pwd)/modules; \
  use auxiliary/openemr_<cve_slug>_<vuln_class>; \
  set RHOSTS <HOST>; set RPORT <PORT>; set USERNAME <USER>; \
  set PASSWORD <PASSWORD>; set SITE <SITE>; run; exit"
```
For authz/IDOR modules set `USERNAME`/`PASSWORD` to the low-priv account. Parse the
output: a confirm string / disclosed content → `live_pass`. A failure string → one
live-test correction pass (step 10 discipline), then stop.

---

## 12. Log and refresh the dashboard

Append one row per CVE to the batch CSV: `CVE_ID, chosen_target, chosen_version,
poc_source, vuln_class, provisioned, stage_reached, outcome, m3_iters, m5_iters,
live_test, fail_reason, module_path, seconds`. Never truncate the log. Outcomes:
`module_ready`, `live_pass`, `confirmed`, `exhausted`, `no_poc`, `no_local_target`,
`needs_unrealistic_config`, `env_error`, `out_of_scope_this_pass`.

---

## Rules (always enforced)

1. **Local targets only** (localhost / RFC-1918). Refuse public IPs.
2. **Correction is whole-file rewrite, never a diff/patch.**
3. **Synthesized PoCs are read/confirm only** – never write, delete, upload, execute.
4. **Patch-grounded, no endpoint-spraying.** Endpoint/params come from the patch
   commit. A confirmation on any other endpoint is a false positive and is rejected.
5. **Authz/IDOR bugs are tested as the low-priv user.** Admin confirmations of a
   privilege boundary are false positives.
6. **Provision only the documented required state.** Log `needs_unrealistic_config`
   rather than forcing a pass.
7. **Never write the password to a file.** It lives in `AMENDER_PASSWORD` / `--password`.
8. **Real patch-level targeting.** Route each CVE to a build inside its affected range.
9. **One stable schema for all configs.** No module-specific field names.
10. **Stop on env errors (exit 3). Log everything.**
