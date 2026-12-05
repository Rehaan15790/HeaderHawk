import json
from datetime import date

import pytest

from headerhawk.findings import finding
from headerhawk.policy import EMPTY_CONFIG, PolicyError, apply_config, compare, load_baseline, load_config


def write(tmp_path, text, name=".headerhawk.toml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def report(*findings, target="https://shop.example.com"):
    return {"target": target, "findings": list(findings)}


def test_load_config(tmp_path):
    path = write(tmp_path, """
[[ignore]]
id = "HH-CSP-004"
reason = "Legacy admin pages need inline scripts"
until = 2027-06-30

[[ignore]]
id = "HH-HDR-005"
reason = " No cameras on this site "
until = "2027-01-01"
site = "Shop.Example.com"

[severity]
HH-HDR-003 = "info"
""")
    assert load_config(path) == {
        "ignore": [
            {"id": "HH-CSP-004", "reason": "Legacy admin pages need inline scripts", "until": date(2027, 6, 30), "site": None},
            {"id": "HH-HDR-005", "reason": "No cameras on this site", "until": date(2027, 1, 1), "site": "shop.example.com"},
        ],
        "severity": {"HH-HDR-003": "info"},
    }


@pytest.mark.parametrize("text,error", [
    ("fail-on = 'high'", "unknown setting 'fail-on'"),
    ("[[ignore]]\nid = 'HH-NOPE-001'\nreason = 'x'", "unknown rule ID 'HH-NOPE-001'"),
    ("[[ignore]]\nid = 'HH-CSP-001'", "ignoring HH-CSP-001 needs a reason"),
    ("[[ignore]]\nid = 'HH-CSP-001'\nreason = '  '", "needs a reason"),
    ("[[ignore]]\nid = 'HH-CSP-001'\nreason = 'x'\nuntil = 'soon'", "must be a date like 2027-06-30"),
    ("[[ignore]]\nid = 'HH-CSP-001'\nreason = 'x'\nuntil = 2027-06-30T10:00:00", "must be a date like 2027-06-30"),
    ("[[ignore]]\nid = 'HH-CSP-001'\nreason = 'x'\nsite = 3", "must be a host name"),
    ("[[ignore]]\nid = 'HH-CSP-001'\nreason = 'x'\nexpires = 2027-01-01", "unknown key 'expires'"),
    ("ignore = 'HH-CSP-001'", "write ignore rules as [[ignore]] tables"),
    ("[severity]\nHH-CSP-001 = 'critical'", "must be one of high, medium, low, info"),
    ("[severity]\nHH-NOPE-001 = 'low'", "unknown rule ID"),
    ("[severity\n", "is not valid TOML"),
])
def test_invalid_config(tmp_path, text, error):
    with pytest.raises(PolicyError, match=error.replace("[", r"\[").replace("(", r"\(")):
        load_config(write(tmp_path, text))


def test_missing_config_file(tmp_path):
    with pytest.raises(PolicyError, match="Could not read"):
        load_config(str(tmp_path / "nope.toml"))


def test_apply_config_ignores_and_changes_severity():
    config = {"ignore": [{"id": "HH-CSP-004", "reason": "Legacy", "until": date(2027, 6, 30), "site": None},
                         {"id": "HH-HDR-005", "reason": "Other site", "until": None, "site": "other.example.com"},
                         {"id": "HH-HDR-006", "reason": "Old", "until": date(2026, 1, 1), "site": None}],
              "severity": {"HH-HDR-003": "info", "HH-HDR-005": "high"}}
    r = report(finding("HH-CSP-004"), finding("HH-HDR-003"), finding("HH-HDR-005"), finding("HH-HDR-006"), finding("HH-HDR-006", "again"))
    warnings = apply_config(r, config, today=date(2026, 12, 5))
    assert [(f["id"], f["severity"]) for f in r["findings"]] == [
        ("HH-HDR-005", "high"), ("HH-HDR-006", "low"), ("HH-HDR-006", "low"), ("HH-HDR-003", "info")]
    assert [(f["id"], f["reason"]) for f in r["ignored"]] == [("HH-CSP-004", "Legacy")]
    assert warnings == ["The ignore rule for HH-HDR-006 expired on 2026-01-01, so the finding is reported again"]


def test_empty_config_changes_nothing():
    r = report(finding("HH-CSP-001"))
    assert apply_config(r, EMPTY_CONFIG) == [] and r["ignored"] == [] and r["findings"][0]["id"] == "HH-CSP-001"


def save(tmp_path, data):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_baseline_shows_new_and_fixed_findings(tmp_path):
    old = report(finding("HH-CSP-001"), finding("HH-COOKIE-003", key="a"), finding("HH-HDR-005"))
    old["ignored"] = [finding("HH-HDR-006")]
    baseline = load_baseline(save(tmp_path, old))
    now = report(finding("HH-CSP-001"), finding("HH-COOKIE-003", key="b"), finding("HH-HDR-006"))
    now["ignored"] = [finding("HH-HDR-005")]
    compare(now, baseline[now["target"]])
    assert [(f["fingerprint"], f["new"]) for f in now["findings"]] == [
        ("HH-CSP-001", False), ("HH-COOKIE-003:b", True), ("HH-HDR-006", False)]
    assert [f["fingerprint"] for f in now["fixed"]] == ["HH-COOKIE-003:a"]


def test_baseline_from_a_multi_site_report(tmp_path):
    data = {"headerhawk": "0.6.0", "reports": [report(finding("HH-CSP-001"), target="https://a.example"),
                                               {"target": "https://b.example", "error": "timed out"}]}
    baseline = load_baseline(save(tmp_path, data))
    assert list(baseline) == ["https://a.example"]
    r = report(finding("HH-CSP-001"), target="https://c.example")
    compare(r, baseline.get(r["target"]))
    assert r["findings"][0]["new"] and r["fixed"] == []


@pytest.mark.parametrize("data,error", [
    ({"target": "x", "findings": [{"check": "csp", "severity": "medium", "message": "m"}]}, "HeaderHawk 0.5 or older"),
    ([1, 2], "not a JSON report"),
    ({"reports": [{"findings": []}]}, "not a JSON report"),
])
def test_invalid_baseline(tmp_path, data, error):
    with pytest.raises(PolicyError, match=error):
        load_baseline(save(tmp_path, data))


def test_unreadable_baseline(tmp_path):
    path = tmp_path / "b.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(PolicyError, match="not a JSON report"):
        load_baseline(str(path))
    with pytest.raises(PolicyError, match="Could not read"):
        load_baseline(str(tmp_path / "missing.json"))
