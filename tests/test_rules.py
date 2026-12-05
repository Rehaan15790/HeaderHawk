import re
from pathlib import Path

from headerhawk.findings import SEVERITIES, finding
from headerhawk.rules import AREAS, DOCS_URL, RULES, rules_markdown

ROOT = Path(__file__).resolve().parent.parent


def test_rule_ids_are_well_formed_and_grouped_by_area():
    areas = {}
    for rule_id, rule in RULES.items():
        assert re.fullmatch(r"HH-[A-Z]+-\d{3}", rule_id) and rule.id == rule_id
        assert rule.check in AREAS and rule.severity in SEVERITIES
        areas.setdefault(rule_id.split("-")[1], set()).add(rule.check)
    assert all(len(checks) == 1 for checks in areas.values())
    assert set(AREAS) == {r.check for r in RULES.values()}


def test_every_problem_has_fix_advice():
    for rule in RULES.values():
        if rule.severity != "info":
            assert rule.fix, rule.id
        if rule.fix:
            assert rule.fix.strip().endswith((".", "`")), rule.id


def test_finding_is_built_from_its_rule():
    assert finding("HH-CSP-001") == {
        "id": "HH-CSP-001", "severity": "medium", "check": "csp", "message": "Missing Content-Security-Policy",
        "fix": RULES["HH-CSP-001"].fix, "docs": f"{DOCS_URL}#hh-csp-001", "cwe": 693, "fingerprint": "HH-CSP-001", "urls": [],
    }
    custom = finding("HH-COOKIE-003", "Cookie 'sid' missing httponly", "Do this.", key="sid", url="https://a.example/")
    assert (custom["message"], custom["fix"], custom["fingerprint"], custom["urls"]) == (
        "Cookie 'sid' missing httponly", "Do this.", "HH-COOKIE-003:sid", ["https://a.example/"])


def test_rules_doc_is_up_to_date():
    doc = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    assert doc == rules_markdown(), "run: python -m headerhawk.rules > docs/rules.md"
    assert all(f"### {rule_id}\n" in doc for rule_id in RULES)
