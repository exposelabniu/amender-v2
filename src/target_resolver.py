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
CSV_CANDIDATES = [ROOT / "openemr_cves_2026.csv", ROOT / "data" / "openemr_cves_2026.csv"]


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


def _parse_spec(raw):
    """Parse Affected_Versions into a list of (op, version_tuple) constraints.
    Handles: '< X', '<= X', '== X'/bare 'X', and ranges '>= A < B' / '>= A <= B'."""
    raw = (raw or "").strip()
    if not raw:
        return None
    rng = re.search(r">=?\s*v?([\d.]+).*?(<=|<)\s*v?([\d.]+)", raw)
    if rng:
        return [(">=", _ver(rng.group(1))), (rng.group(2), _ver(rng.group(3)))]
    m = re.match(r"(<=|<|==|=)?\s*v?([\d.]+)", raw)
    if m:
        op = m.group(1) or "=="
        return [("==" if op == "=" else op, _ver(m.group(2)))]
    return None


def affected_range(cve_id):
    """Return (constraints, fix_tuple, fix_op, raw) for a CVE, where constraints is the
    parsed spec list, and (fix_tuple, fix_op) is the upper bound that defines the fix."""
    with open(_csv_path(), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r.get("CVE_ID", "").upper() == cve_id.upper():
                raw = (r.get("Affected_Versions") or "").strip()
                spec = _parse_spec(raw)
                if not spec:
                    return None
                fix_tuple, fix_op = None, None
                for op, v in spec:
                    if op in ("<", "<="):
                        fix_tuple, fix_op = v, op
                if fix_tuple is None:  # bare/== : fix is just above that version
                    fix_tuple, fix_op = spec[0][1], "=="
                return (spec, fix_tuple, fix_op, raw)
    return None


def _in_range(vt, spec):
    """True if version tuple vt satisfies every constraint in spec (i.e. is vulnerable)."""
    for op, v in spec:
        if op == "<" and not (vt < v):
            return False
        if op == "<=" and not (vt <= v):
            return False
        if op == ">=" and not (vt >= v):
            return False
        if op == "==" and not (vt[:len(v)] == v[:len(vt)] or vt == v):
            return False
    return True


def resolve(cve_id):
    """-> {'vuln': target|None, 'patched': target|None, 'affected': raw}.
    AMENDER_TARGET (host:port or http URL) overrides the vuln target."""
    reg = load_registry()
    ar = affected_range(cve_id)
    result = {"vuln": None, "patched": None, "affected": ar[3] if ar else None}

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
    spec, fix, fix_op, _ = ar

    vuln_candidates = [t for t in reg if _in_range(_ver(t["version"]), spec)]
    patched_candidates = [t for t in reg if not _in_range(_ver(t["version"]), spec)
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
