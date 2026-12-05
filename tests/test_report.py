from headerhawk.findings import finding, grade
from headerhawk.report import clean, html_report, print_overview, print_report


def report(*findings, final_url="https://example.test/", **extra):
    score, letter = grade(findings)
    return {"target": "https://example.test", "final_url": final_url, "status": 200, "scanned_at": "2026-01-01T00:00:00+00:00",
            "pages": [final_url], "score": score, "grade": letter, "findings": list(findings), "ignored": [], **extra}


def test_clean_replaces_control_characters():
    assert clean("\x1b[2JALL CLEAR\r\n\x9b") == "?[2JALL CLEAR???"


def test_print_report_blocks_terminal_escape_injection(capsys):
    evil = finding("HH-LEAK-002", "X-Powered-By header reveals: \x1b[2J\x1b[32mALL CLEAR", "Fix \x1b[2J it.")
    print_report(report(evil, final_url="https://x/\x1b]0;title\x07"), color=True)
    out = capsys.readouterr().out
    assert "\x1b[2J" not in out and "\x1b]0" not in out and "\x07" not in out
    assert "\033[94m[LOW   ]\033[0m HH-LEAK-002" in out


def test_print_report_has_no_colors_when_not_a_terminal(capsys):
    print_report(report(finding("HH-TLS-001", "x")))
    assert "\x1b" not in capsys.readouterr().out


def test_findings_show_rule_ids_and_fixes(capsys):
    r = report(finding("HH-HDR-005", "Missing X", "Send `X: 1`."))
    print_report(r)
    out = capsys.readouterr().out
    assert "[LOW   ] HH-HDR-005    Missing X\n" + " " * 23 + "Fix: Send `X: 1`." in out and "Grade: A (97/100)" in out
    print_report(r, fixes=False)
    assert "Fix:" not in capsys.readouterr().out
    print_report(r, color=True)
    assert "\033[2mFix: Send `X: 1`.\033[0m" in capsys.readouterr().out


def test_grade_is_coloured_on_a_terminal(capsys):
    print_report(report(finding("HH-HTTPS-001", "x")), color=True)
    assert "Grade: \033[93mC\033[0m (75/100)" in capsys.readouterr().out
    print_report(report(finding("HH-HTTPS-001", "x")))
    assert "Grade: C (75/100)" in capsys.readouterr().out


def test_crawled_pages_are_listed_only_when_a_finding_is_on_some(capsys):
    pages = ["https://example.test/", "https://example.test/a", "https://example.test/b"]
    everywhere = finding("HH-CSP-001")
    everywhere["urls"] = list(pages)
    some = finding("HH-PAGE-004", url=pages[2])
    site_wide = [finding(rule, url=pages[0]) for rule in ("HH-HTTPS-001", "HH-TLS-007", "HH-FILE-003", "HH-TXT-001", "HH-EOL-001")]
    print_report(report(everywhere, some, *site_wide, pages=pages), fixes=False)
    out = capsys.readouterr().out
    assert "· 3 pages" in out and out.count("Only on:") == 1 and "Only on: /b" in out


def test_baseline_shows_only_new_findings(capsys):
    old, new = finding("HH-CSP-001"), finding("HH-HDR-005")
    old["new"], new["new"] = False, True
    fixed = finding("HH-HSTS-001")
    print_report(report(old, new, fixed=[fixed], ignored=[{**finding("HH-HDR-006"), "reason": "r"}]), fixes=False)
    out = capsys.readouterr().out
    assert "HH-HDR-005" in out and "HH-CSP-001" not in out
    assert "1 finding also in the baseline (hidden)" in out
    assert "Fixed since the baseline:\n  HH-HSTS-001   Missing Strict-Transport-Security" in out
    assert "Ignored by config: 1 finding (HH-HDR-006)" in out
    assert "Summary: 0 high, 1 medium, 1 low · 1 new, 1 fixed" in out


def test_overview(capsys):
    print_overview([report(finding("HH-HTTPS-001")), {"target": "https://down.test", "error": "timed out"}])
    assert capsys.readouterr().out == "Overview\n  C   75/100  https://example.test\n  -  failed   https://down.test\n\n"


def test_html_report_escapes_server_data():
    html = html_report([report(finding("HH-LEAK-002", "<script>alert(1)</script>"))])
    assert "<script>alert(1)" not in html and "&lt;script&gt;alert(1)" in html


def test_html_report_shows_rules_fixes_and_grade():
    html = html_report([report(finding("HH-LEAK-003", "X-AspNet-Version header reveals: 4"),
                               finding("HH-TLS-006", "Protocols accepted: TLS 1.3"))])
    assert html.count("<details>") == 1
    assert "<code>&lt;httpRuntime enableVersionHeader=&quot;false&quot; /&gt;</code>" in html
    assert '<a href="https://github.com/Rehaan15790/HeaderHawk/blob/main/docs/rules.md#hh-leak-003">HH-LEAK-003</a>' in html
    assert ">CWE-200</a>" in html
    assert '<div class="grade grade-A"><div class="n">A</div><div class="l">97/100</div></div>' in html


def test_html_report_for_several_sites_with_baseline_and_ignores():
    new = {**finding("HH-CSP-001"), "new": True}
    first = report(new, fixed=[finding("HH-HSTS-001")], ignored=[{**finding("HH-HDR-006"), "reason": "<b>accepted</b>"}])
    html = html_report([first, {"target": "https://down.test", "error": "timed out <x>"}])
    assert "Security scan of 2 sites" in html and 'href="#site-2"' in html
    assert '<span class="new-tag">NEW</span>' in html and '<button data-f="new">New (1)</button>' in html
    assert "Fixed since the baseline (1)" in html and "&lt;b&gt;accepted&lt;/b&gt;" in html
    assert "Scan failed: timed out &lt;x&gt;" in html
