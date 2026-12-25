#!/usr/bin/env python3
"""Source-reuse metric for AMENDER v2.

Quantifies how much of the FINAL artifact came from provided external sources vs
was model-synthesized, so a reviewer can see what AMENDER contributed.

Two things happen here:
  collect_sources() saves the real external inputs into results/cve/<CVE>/sources/
     - public_poc.py : the public PoC, ONLY when the run actually used one
     - advisory.txt  : the vendor/GHSA advisory text, if on disk
     - patch.diff    : the upstream fix commit diff, if cached under data/patches/
     - patch_facts.txt : the patch-derived facts the synthesis was grounded on
                         (endpoint/params/confirm/notes distilled from the config)
  compute() measures text overlap between the final poc.py and those sources.

FORMULAS (stated so they are defensible) — all on the FINAL poc.py text:

  tokens(T)            = set of lowercased [A-Za-z0-9_] runs of length >= 3 in T
  seq(A,B)             = difflib.SequenceMatcher(None, A, B).ratio()   # 0..1 structural
  tok_cover(A, B)      = |tokens(A) & tokens(B)| / |tokens(A)|         # 0..1, how much of A
                         is attested in B

  poc_reuse_pct        = 100 * (seq(final, public) + tok_cover(final, public)) / 2
                         = 0 when no public PoC was used (synthesized from the patch).
                         Mean of a structural-overlap and a token-coverage measure.

  patch_grounding_pct  = 100 * (# of the PoC's vuln-signal items that appear verbatim
                         in the patch source) / (# vuln-signal items). The vuln-signal
                         items are the exploit-defining facts: the vuln endpoint (full
                         path and its basename), each request parameter name, and the
                         confirm pattern. "patch source" = patch.diff (+ advisory.txt)
                         when either is present, else patch_facts.txt (flagged in
                         grounding_source). This is the endpoint/params/confirm
                         grounding the task asks for.

  external_reliance_pct= 100 * max( (seq+tok_cover)/2 vs public ,
                                    tok_cover(final, patch_source) )
                         i.e. the strongest token/structural attestation of the final
                         PoC by ANY external source — the public PoC if one was used,
                         otherwise the shared identifiers (endpoint, params, function
                         and field names) carried over from the PHP patch/advisory into
                         the Python PoC. A code-level, byte-grounded measure, so a
                         synthesized Python PoC grounded only by shared identifiers in a
                         PHP diff scores honestly low.

  synthesized_pct      = 100 - external_reliance_pct

  module: no upstream Metasploit module existed for any of these CVEs, so the .rb module
  is recorded as fully model-generated: module_origin="fully_model_generated",
  module_reuse_pct=0.0. (The overlap method above applies only to the PoC, since the
  module is Ruby and the PoCs/patches are Python/PHP.)
"""
from __future__ import annotations
import difflib
import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _slug(cve):
    return cve.lower().replace("-", "_")


def _tokens(text, minlen=3):
    return set(re.findall(r"[A-Za-z0-9_]{%d,}" % minlen, (text or "").lower()))


def _param_names(vuln_params):
    """Request-parameter names from a config's vuln_params, which may be a dict
    ({name: value}), a list of names, or a free-text string like
    'pid / hidden_patient_code'. Returns a list of identifier-like names."""
    if not vuln_params:
        return []
    if isinstance(vuln_params, dict):
        return [str(k) for k in vuln_params.keys()]
    if isinstance(vuln_params, (list, tuple)):
        return [str(x) for x in vuln_params]
    # string: pull identifier-like tokens (param names), drop separators/prose
    return re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", str(vuln_params))


def _patch_facts_text(cve, cfg):
    """The patch-derived facts the synthesis was grounded on, distilled from the
    per-CVE config (which encodes what the fix commit / advisory disclosed)."""
    keys = ("name", "description", "vuln_class", "vuln_endpoint", "vuln_method",
            "vuln_params", "csrf", "csrf_token_source", "auth_endpoint",
            "confirm_pattern", "fail_markers", "default_filepath", "poc_url", "_notes")
    d = {k: cfg[k] for k in keys if k in cfg}
    d["cve"] = cve
    return json.dumps(d, indent=2)


def collect_sources(cve, cfg, rec, outdir: Path) -> dict:
    """Write outdir/sources/* from the real external inputs. Returns a dict of the
    source files that exist (absolute paths or None), plus the always-present
    patch_facts.txt."""
    s = _slug(cve)
    sdir = outdir / "sources"
    sdir.mkdir(parents=True, exist_ok=True)
    pocs = ROOT / "data" / "pocs"
    out = {"public_poc": None, "advisory": None, "patch_diff": None, "patch_facts": None}

    # Public PoC — ONLY when the run actually used a public source.
    if (rec.get("poc_source") or "") == "public":
        for n in (f"github_{s}.py", f"edb_{s}.py"):
            p = pocs / n
            if p.exists():
                dest = sdir / "public_poc.py"
                shutil.copy2(p, dest)
                out["public_poc"] = str(dest)
                break

    # Vendor/GHSA advisory text, if we have it on disk.
    adv = pocs / f"{s}.advisory.txt"
    if adv.exists():
        dest = sdir / "advisory.txt"
        shutil.copy2(adv, dest)
        out["advisory"] = str(dest)

    # Upstream fix commit diff, if cached.
    pd = ROOT / "data" / "patches" / f"{s}.diff"
    if pd.exists():
        dest = sdir / "patch.diff"
        shutil.copy2(pd, dest)
        out["patch_diff"] = str(dest)

    # Patch-derived facts (always written).
    facts = sdir / "patch_facts.txt"
    facts.write_text(_patch_facts_text(cve, cfg))
    out["patch_facts"] = str(facts)
    return out


def compute(cve, cfg, rec, final_poc_text: str, sources: dict) -> dict:
    """Compute the source-reuse metrics (see module docstring for the formulas)."""
    pub = ""
    if sources.get("public_poc"):
        pub = Path(sources["public_poc"]).read_text(encoding="utf-8", errors="replace")

    # Patch source for grounding: real diff (+ advisory) if present, else patch_facts.
    patch_parts, grounding_bits = [], []
    for key in ("patch_diff", "advisory"):
        if sources.get(key):
            patch_parts.append(Path(sources[key]).read_text(encoding="utf-8", errors="replace"))
            grounding_bits.append(key)
    if not patch_parts:
        patch_parts.append(Path(sources["patch_facts"]).read_text(encoding="utf-8", errors="replace"))
        grounding_bits.append("config_patch_facts")
    patch_src = "\n".join(patch_parts)
    grounding_source = "+".join(grounding_bits)

    Tf = _tokens(final_poc_text)

    # poc_reuse vs public PoC
    if pub:
        seq = difflib.SequenceMatcher(None, final_poc_text, pub).ratio()
        Tp = _tokens(pub)
        tok = (len(Tf & Tp) / len(Tf)) if Tf else 0.0
        pub_combined = (seq + tok) / 2
        poc_reuse = 100 * pub_combined
    else:
        seq = tok = pub_combined = poc_reuse = 0.0

    # patch grounding: endpoint/params/confirm present in the patch source
    items = []
    ep = cfg.get("vuln_endpoint") or ""
    if ep:
        items.append(ep)
        base = ep.rsplit("/", 1)[-1]
        if base and base != ep:
            items.append(base)
    items += _param_names(cfg.get("vuln_params"))
    cp = cfg.get("confirm_pattern") or ""
    if cp:
        items.append(cp)
    items = [str(i) for i in items if i]
    low = patch_src.lower()
    matched = [i for i in items if i.lower() in low]
    patch_grounding = (100 * len(matched) / len(items)) if items else 0.0

    # token overlap of the final PoC with the patch source (code-level grounding)
    Tpatch = _tokens(patch_src)
    patch_tok = (len(Tf & Tpatch) / len(Tf)) if Tf else 0.0

    external_reliance = 100 * max(pub_combined, patch_tok)
    synthesized = 100 - external_reliance

    return {
        "poc_reuse_pct": round(poc_reuse, 1),
        "patch_grounding_pct": round(patch_grounding, 1),
        "external_reliance_pct": round(external_reliance, 1),
        "synthesized_pct": round(synthesized, 1),
        "module_origin": "fully_model_generated",
        "module_reuse_pct": 0.0,
        "reuse_detail": {
            "public_poc_used": bool(pub),
            "poc_seq_ratio": round(seq, 3),
            "poc_token_cover": round(tok, 3),
            "patch_token_overlap": round(patch_tok, 3),
            "grounding_source": grounding_source,
            "grounding_items": items,
            "grounding_items_matched": matched,
        },
    }
