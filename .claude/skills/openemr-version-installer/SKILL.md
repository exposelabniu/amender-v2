---
name: openemr-version-installer
description: Stand up any OpenEMR version on demand as a local, provisioned, testable lab target. Use when a CVE needs a build (vulnerable or patched) that is not already running — e.g. "install 8.0.0.3", "bring up 7.0.3.4 to diff against", "I need a patched ref for CVE-2026-XXXXX". Resolves a version to either the official Docker image or a git source-build of the matching release tag, allocates the next free port from 8087, provisions it with stage0 (admin, low-priv clinician, OAuth client, portal), and records it in logs/lab_targets.json. Local lab only; benign provisioning only.
---

# OpenEMR version installer

Installs a specific OpenEMR version into the local lab, fully provisioned, so a CVE can be
confirmed on it immediately (as the vulnerable build or as a patched reference to diff against).

## When to use

- A CVE's affected range needs a build that isn't already up (`docker ps` shows none at that
  patch level), or you need a **patched reference** one patch above the fix to prove a differential.
- You want a clean-room pair built the same way, differing only by git tag (ideal for patch-diff
  confirmation of a fix).

Pre-existing lab builds (8080–8086) are managed outside this skill; it owns only the targets it
records in `logs/lab_targets.json` and allocates ports from **8087** up.

## Usage

```bash
AMENDER_PASSWORD=<pass> .claude/skills/openemr-version-installer/scripts/install_oe_version.sh <version>
# e.g.
AMENDER_PASSWORD=pass .claude/skills/openemr-version-installer/scripts/install_oe_version.sh 8.0.0.3
```

The last stdout line is `PORT=<n>`. The password is read only from `AMENDER_PASSWORD` and is
never written to any file. Set `OE_FORCE_BUILD=1` to force the git source-build even when an
official Docker tag exists — useful for a clean-room build made the same way as a sibling (an
ideal patch-diff pair), or when the official image's slow first-boot auto-install is undesirable. Run from anywhere inside the openemr-lab clone (the script locates the
project root by walking up to the dir containing `src/`, `logs/`, `modules/`).

## What it does

1. **Idempotency.** If `<version>` is already in `logs/lab_targets.json` and its port answers,
   it prints that port and exits — no rebuild.
2. **Resolve source.**
   - Tries `docker pull openemr/openemr:<version>`. If the tag exists, uses the official image
     (its entrypoint auto-installs the DB).
   - Otherwise **git source-builds** the release tag `v<version_with_underscores>` (e.g.
     `v8_0_0_3`) using the same `php:8.2-apache` Dockerfile + bind-mount path as the 8.0.0.0
     source build on 8085. For a **patch release of an already-installed minor** it warm-clones
     that sibling: `git clone --local` (hardlinked objects → ~0 extra disk), `git checkout` the
     tag, hardlink-copy the sibling's `vendor/` + `node_modules/` (valid because
     `composer.lock`/`package-lock.json` are unchanged across a patch line), and **seed the new
     DB from the sibling** (schema is identical across a patch line — only `version.php` changes).
     This avoids a multi-minute composer/npm rebuild and a fresh web-setup.
     If `composer.lock` differs from the tag, it runs `composer install` as a fallback.
3. **Allocate** the next free TCP port from 8087 (skips busy ports and ports already in
   `lab_targets.json`).
4. **Bring up** MariaDB 10.11 + the app container, wait for the login page to return 200/302.
5. **Provision** via the repo's existing stage0 (`src/stage0.py` → admin + low-priv clinician +
   OAuth client; `src/stage0_portal.py` → portal patient). Requires `AMENDER_PASSWORD`; without
   it the build still comes up but is marked `provisioned:false`.
6. **Record** `{version, port, source, provisioned, app_container, db_container, db_host, webroot}`
   to `logs/lab_targets.json`, and log the run to `logs/training/amender.jsonl`. Prints `PORT=<n>`.

`src/db_snapshot.py`, `src/stage0.py`, and `src/stage0_portal.py` each merge `logs/lab_targets.json`
at import, so any installed target is usable by snapshot/restore and provisioning with no code edit.

## Constraints

- **Local lab only** (binds to 127.0.0.1 ports; refuse anything else).
- **Benign provisioning only** — the stage0 fixtures (admin/clinician/portal/patient) only.
- The DB-seed and warm-clone shortcuts are valid **only across a patch line** (same major.minor),
  where schema and dependency locks are unchanged. A brand-new minor with no installed sibling and
  no official Docker tag must be built cold (composer install + npm build + web setup) — out of
  scope for the fast path; use the official Docker tag for those.
- Does not touch the pre-existing 8080–8086 builds.

## Example (8.0.0.3)

`openemr/openemr:8.0.0.3` is not a Docker Hub tag, so the script git source-builds `v8_0_0_3`,
warm-cloning the 8.0.0.0 sibling on 8085 (identical locks + schema), and brings a provisioned
8.0.0.3 up on the next free port. The resulting `8085 (8.0.0.0)` vs the new `8.0.0.3` is a
clean-room pair for patch-diff confirmation.
