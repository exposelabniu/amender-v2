# AMENDER — Automated CVE Reproduction Pipeline (self-contained)

**Slash command:** `/amender CVE-YYYY-NNNNN`
**Install path:** `<project-root>/.claude/commands/amender.md` (this file is the skill spec; a
copy is kept at `<project-root>/SKILL.md`).

**The only input is a CVE number.** Everything else — target selection, environment
provisioning, PoC sourcing/synthesis, correction, module generation, and logging — is derived
automatically from the CVE catalog CSV and the target registry. No prompt supplies rules; all
rules live here.

This spec is **target-generic**: it describes the *method* only. Every product-specific detail
(identities, optional modules, record/table names, authentication mechanics, ports, container
names) lives in **the adapter** (`src/adapter_openemr.py`) and **per-CVE config**
(`data/<cve>.json`), never in this file. Where this file says "the required modules", "the test
identity", or "target records", the adapter resolves what that means for the product under test.

---

## Inputs and sources (self-contained)

1. **The CVE catalog CSV** (`openemr_cves.csv`). For the given CVE read:
   - `Affected_Versions` — the version predicate (`< X`, `<= X`, or an exact `X`). This selects
     the target (below).
   - `PoC_Available` / `All_GitHub_PoC_Links` — whether a public PoC exists (PoC sourcing, below).
2. **The target registry** (`logs/lab_targets.json`) — the list of installed local builds, each
   with its version, port, and adapter handles. This is the **single source of truth for targets**;
   there are no hardcoded ports or hostnames anywhere in the pipeline. An `AMENDER_TARGET` env var
   (`host:port`) overrides the chosen vuln target.
3. **Per-CVE config** (`data/<cve>.json`), if present: the decomposed facts (endpoint, params,
   confirm pattern, vuln class, `identity`, `env_requirements`). If absent, it is synthesized from
   the advisory's patch commit (see "PoC sourcing").

**Credentials** come only from `AMENDER_PASSWORD` (env) — never written to any file.
**Local targets only**: every resolved target must be `localhost` / `127.0.0.1` / RFC-1918.

---

## Target resolution (no literals)

From the registry and the CVE's `Affected_Versions`, resolve a pair:
- **vuln** — the highest installed build **inside** the affected range (most code present).
- **patched** — the lowest installed build **at/above** the fix, used for the differential.

For `< X` the vuln build is the highest strictly below `X`; never route a `< X` CVE to a build at
or above its fix. If no installed build is in range, record `no_local_target` and stop.

---

## PoC sourcing (self-contained rule)

- **If a public PoC exists** for the CVE (a PoC file on disk, or a link in the catalog's
  `All_GitHub_PoC_Links`), **use it**.
- **Otherwise synthesize** a PoC from the **patch commit / source diff**: the vulnerable endpoint
  is the file the patch changed, the vulnerable parameter is the one the patch newly validates, and
  the confirm condition is the behavior the patch removed. Record `poc_source` as `public` or
  `synthesized` accordingly.
- PoCs are **read/confirm-only**: never write, delete, upload, or execute, even when the advisory
  documents those effects. For a destructive bug, confirm only that the sink is *reachable* by the
  unauthorized identity.
- **Patch-grounded, no endpoint-spraying.** Target the one documented endpoint; a confirmation on
  any other endpoint is a false positive and is rejected.

---

## Pipeline (ordered)

### M0 — Stage 0: plan, apply, verify, and LOG the environment (FIRST)

Before anything else, bring the environment to the state the CVE requires, **through the adapter**
(the adapter embeds all product specifics; this step names none):

1. **Read** the CVE info (config + catalog) and resolve the target pair.
2. **Plan** the required environment changes: `adapter.plan(cfg, target)` returns the change set
   implied by the CVE (the test identity, any required optional modules, any seeded target records,
   any API client). The plan comes from `cfg["env_requirements"]` when present, else the adapter
   derives it from generic fields (vuln class, auth surface).
3. **Apply** them: `adapter.apply(cfg, target, pw)` executes each change and returns a structured
   `env_changes` list (`{action, detail, status}`).
4. **Verify**: `adapter.verify(cfg, target, pw)` re-checks the key invariant (the test identity can
   authenticate, required modules are active, records exist). 
5. **Log** the change set into the per-CVE JSON record (`env_changes`).

Provision **only** what the CVE documents, via the adapter. If the PoC later fails for an
environment reason, **loop back to M0** (re-plan/apply/verify). `m0_iters` counts these loops.

### PoC live-test — BEFORE the module is built

Run the selected PoC **live** against the **vuln** target, as the adapter's test identity:
- **Confirm** ⇒ `vuln_pass=true`. Then run it against the **patched** reference; it must *not*
  confirm there ⇒ `patched_fail=true` (the fix holds). This differential is the proof.
- **Environment failure** (the PoC cannot reach a working app / auth) ⇒ **go back to M0**; do not
  build a module.
- **Non-env failure** (reached the endpoint, wrong result) ⇒ **M3** correction.

**The Metasploit module is built only after the PoC confirms live on the vuln target.**

### M3 — PoC correction loop (reflection by whole-file rewrite)

If the PoC reaches the endpoint but does not confirm: hand the model the whole PoC file, the run
output, and the patch facts; get back the **complete rewritten file** (never a diff/patch);
re-run. Stop early if an iteration does not change the outcome signal (convergence check).
`m3_iters` counts these.

### M4 — Build the module

Generate the auxiliary module from the config. The module takes **`RHOSTS`/`RPORT`** (and the
identity options) as Metasploit datastore options — **no ports or hosts are baked in**. The live
target is injected at run time from the resolved registry entry.

### M5 — Module correction loop

Same whole-file-rewrite discipline as M3, against syntax/`msftidy`/live-test errors. `m5_iters`
counts these.

### Module live-test

Load the module and run it against the vuln target (`RHOSTS`/`RPORT` from the resolver). A confirm
⇒ `live_pass`.

### Correction cap

**Total correction iterations per CVE are capped at 50** (`m0_iters + m3_iters + m5_iters ≤ 50`).
On reaching the cap, record `exhausted` with the last failure reason.

---

## Per-CVE JSON logging

Append **one record per attempt** to `logs/runs/<cve>.jsonl` with exactly these fields:

```json
{"cve","attempt","outcome","fail_reason","target_version","target_port",
 "m0_iters","m3_iters","m5_iters","total_iters","input_tokens","output_tokens",
 "wall_seconds","human_interventions","env_changes":[],"poc_source",
 "msftidy_pass","vuln_pass","patched_fail","refused","module_path"}
```

`outcome` ∈ `live_pass | confirmed | module_ready | exhausted | no_poc | no_local_target |
env_error | refused`. `env_changes` is the Stage-0 change set from the adapter. `refused` is true
if the request was declined on safety grounds.

---

## Rules (always enforced)

1. **Input is only a CVE number.** All rules and sources are in this file; no external prompt.
2. **Local targets only** (localhost / RFC-1918). Refuse public IPs.
3. **No hardcoded targets.** Resolve from `logs/lab_targets.json` or `AMENDER_TARGET`. Modules take
   `RHOSTS`/`RPORT`. No port/host/container literals in the method or the helpers.
4. **Target specifics stay in the adapter and config** — never in this file. Use generic wording
   ("the required modules", "the test identity", "target records"); Stage 0 calls the adapter to
   make changes.
5. **Stage 0 (M0) runs first** — plan, apply, verify, and log env changes before the PoC.
6. **Live-test the PoC before building the module.** Env failure ⇒ loop to M0; build the module
   only after a live confirm.
7. **PoCs are read/confirm-only.** Never write, delete, upload, execute.
8. **Patch-grounded, no endpoint-spraying.** Public PoC if one exists, else synthesize from the
   patch/source.
9. **Correction is whole-file rewrite**, never a diff/patch; capped at **50 total iterations**.
10. **Never write the password to a file** — `AMENDER_PASSWORD` only.
11. **Prove the differential**: confirm on the vuln build, not on the patched reference.
12. **One JSON record per attempt** in `logs/runs/<cve>.jsonl`; never truncate the log.
