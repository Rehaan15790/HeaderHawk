import pytest

from headerhawk.findings import count_severities, finding, grade, merge, sort_findings


def f(check, severity):
    return {"check": check, "severity": severity}


@pytest.mark.parametrize("findings,expected", [
    ([], (100, "A")),
    ([f("tls", "info"), f("https", "info")], (100, "A")),
    ([f("headers", "low")] * 3, (91, "A")),
    ([f("csp", "medium"), f("hsts", "medium")], (80, "B")),
    ([f("https", "high")], (75, "C")),
    ([f("https", "high"), f("csp", "medium"), f("headers", "low")], (62, "D")),
    ([f("https", "high"), f("csp", "medium"), f("headers", "medium")], (55, "F")),
    ([f("cookies", "medium")] * 10, (70, "C")),
    ([f(check, "high") for check in "abcde"], (0, "F")),
])
def test_grade(findings, expected):
    assert grade(findings) == expected


def test_sort_and_count():
    found = [f("a", "low"), f("b", "info"), f("c", "high"), f("d", "low")]
    assert [x["severity"] for x in sort_findings(found)] == ["high", "low", "low", "info"]
    assert count_severities(found) == {"high": 1, "medium": 0, "low": 2, "info": 1}


def test_merge_joins_the_same_finding_from_several_pages():
    merged = merge([finding("HH-CSP-001", url="https://a/"), finding("HH-CSP-001", url="https://a/b"),
                    finding("HH-CSP-001", url="https://a/"), finding("HH-CSP-004", url="https://a/b"),
                    finding("HH-COOKIE-003", "Cookie 'x'", url="https://a/"), finding("HH-COOKIE-003", "Cookie 'y'", url="https://a/")])
    assert [(m["id"], m["urls"]) for m in merged] == [
        ("HH-CSP-001", ["https://a/", "https://a/b"]), ("HH-CSP-004", ["https://a/b"]),
        ("HH-COOKIE-003", ["https://a/"]), ("HH-COOKIE-003", ["https://a/"])]
