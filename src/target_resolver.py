#!/usr/bin/env python3
"""Generic target resolution for AMENDER v2.

No hardcoded ports/containers anywhere. Targets come from logs/lab_targets.json
(the lab registry) or the AMENDER_TARGET env var. Given a CVE's affected-version
range (from the CVE catalog CSV), pick:
  - vuln   : the highest installed build INSIDE the affected range (most code present)
  - patched: the lowest installed build at/above the fix (for the differential check)

This module is target-generic: it knows nothing about OpenEMR internals, only
version strings + the registry. All product specifics live in the adapter.
"""
from __future__ import annotations
import csv, json, os, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "logs" / "lab_targets.json"
CSV_CANDIDATES = [ROOT / "openemr_cves.csv", ROOT / "data" / "openemr_cves.csv"]


def _ver(s):
    """'7.0.4' -> (7,0,4,0); pads/truncates to 4 ints."""
    parts = re.findall(r"\d+", s or "")
    t = tuple(int(x) for x in parts[:4])
    return t + (0,) * (4 - len(t))


def load_registry():
    if not REGISTRY.exists():
        raise SystemExit(f"no target registry at {REGISTRY}; populate it first")
    return json.loads(REGISTRY.read_text())


def _csv_path():
    for p in CSV_CANDIDATES:
        if p.exists():
            return p
    raise SystemExit("CVE catalog CSV not found")


def affected_range(cve_id):
    """Return (op, version_tuple) parsed from the catalog's Affected_Versions, e.g.
    ('<', (8,0,0,0)). Operators: '<', '<=', '==' (bare version)."""
    with open(_csv_path(), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r.get("CVE_ID", "").upper() == cve_id.upper():
                raw = (r.get("Affected_Versions") or "").strip()
                m = re.match(r"(<=|<|==|=)?\s*v?([\d.]+)", raw)
                if not m:
                    return None
                op = m.group(1) or "=="
                return (op, _ver(m.group(2)), raw)
    return None


def _in_range(vt, op, fix):
    if op == "<":
        return vt < fix
    if op == "<=":
        return vt <= fix
    return vt[:len(fix)] == fix[:len(vt)] or vt == fix


def resolve(cve_id):
    """-> {'vuln': target|None, 'patched': target|None, 'affected': raw}.
    AMENDER_TARGET (host:port or http URL) overrides the vuln target."""
    reg = load_registry()
    ar = affected_range(cve_id)
    result = {"vuln": None, "patched": None, "affected": ar[2] if ar else None}

    override = os.environ.get("AMENDER_TARGET")
    if override:
        port = int(re.search(r":(\d+)", override).group(1))
        for t in reg:
            if t["port"] == port:
                result["vuln"] = _enrich(t)
                return result

    if not ar:
        # unknown range: cannot choose safely
        return result
    op, fix, _ = ar

    vuln_candidates = [t for t in reg if _in_range(_ver(t["version"]), op, fix)]
    patched_candidates = [t for t in reg if not _in_range(_ver(t["version"]), op, fix)
                          and _ver(t["version"]) >= fix]
    if vuln_candidates:
        result["vuln"] = _enrich(max(vuln_candidates, key=lambda t: _ver(t["version"])))
    if patched_candidates:
        result["patched"] = _enrich(min(patched_candidates, key=lambda t: _ver(t["version"])))
    return result


def _enrich(t):
    t = dict(t)
    t["base_url"] = f"http://{t.get('host','127.0.0.1')}:{t['port']}"
    return t


if __name__ == "__main__":
    import sys
    r = resolve(sys.argv[1])
    print(json.dumps(r, indent=2))
