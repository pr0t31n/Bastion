#!/usr/bin/env python3
"""Verify findings_catalogue.json stays a faithful projection of the engine rules.

Bastion's finding library is GENERATED FROM the audit rules (engine/audit_rules*.yaml)
plus the threat-intel findings emitted directly by bastion.py. Per the pr0t31n-validation
decision (2026-12-10), the rules are the single source of truth: the catalogue id and title
MUST equal the rule id (FW-###) and the rule's raw title, so that emitted findings
(which carry audit_rule_id == FW-### and the raw rule title) match the catalogue 1:1.

Run from the repo root:  python3 scripts/verify_catalogue_sync.py
Exit 0 = in sync; exit 1 = drift (prints what diverged).
"""
import json
import re
import sys
import glob
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_rules():
    rules = {}
    try:
        import yaml
    except Exception as exc:  # pragma: no cover
        print(f"PyYAML required: {exc}")
        sys.exit(2)
    for rf in glob.glob(str(ROOT / "engine" / "audit_rules*.yaml")):
        doc = yaml.safe_load(open(rf))
        rl = doc if isinstance(doc, list) else (doc or {}).get("rules", [])
        for r in rl or []:
            if isinstance(r, dict) and r.get("id"):
                rules[r["id"]] = r
    return rules


def load_code_catalogue_ids():
    """cat_id values that bastion.py attaches to its own (non-rule) findings."""
    src = (ROOT / "bastion.py").read_text(encoding="utf-8", errors="replace")
    pairs = re.findall(r'cat_id = "([^"]+)".*?title = f"([^"]+)"', src, re.S)
    return {cid: title for cid, title in pairs}


def main() -> int:
    rules = load_rules()
    cat = json.load(open(ROOT / "findings_catalogue.json"))
    findings = cat.get("findings", [])
    by_id = {e["id"]: e for e in findings}
    problems = []

    # 1. every rule has a catalogue entry with matching id + title + severity
    for rid, r in rules.items():
        e = by_id.get(rid)
        if not e:
            problems.append(f"rule {rid} has NO catalogue entry")
            continue
        if e.get("title") != r.get("title"):
            problems.append(f"{rid} title drift: catalogue={e.get('title')!r} rule={r.get('title')!r}")
        rs = str(r.get("severity", "")).strip().upper()
        cs = str(e.get("risk", "")).strip().upper()
        if rs and cs and rs != cs and not (rs.startswith("INFO") and cs.startswith("INFO")):
            problems.append(f"{rid} severity drift: catalogue risk={cs} rule severity={rs}")

    # 2. every code-emitted cat_id (threat-intel) exists in the catalogue
    for cid, title in load_code_catalogue_ids().items():
        if cid not in by_id:
            problems.append(f"bastion.py emits cat_id {cid} but it is NOT in the catalogue")

    # 3. schema validation via the shared catalogue validator, if available
    try:
        sys.path.insert(0, "/opt/pr0t31n/shared")
        import pr0t31n_catalogue as pc
        res = pc.validate_catalogue(str(ROOT / "findings_catalogue.json"))
        if not res.get("ok"):
            for err in res.get("errors", [])[:10]:
                problems.append(f"schema: {err}")
    except Exception as exc:
        print(f"(schema validation skipped: {exc})")

    if problems:
        print(f"CATALOGUE OUT OF SYNC — {len(problems)} problem(s):")
        for p in problems:
            print("  -", p)
        return 1
    print(f"OK — {len(rules)} rules + {len(findings) - len(rules)} non-rule entries, catalogue in sync")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
