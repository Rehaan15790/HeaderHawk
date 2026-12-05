from headerhawk.checks.headers import LEAK_FIXES
from headerhawk.findings import finding, grade
from headerhawk.report import clean, html_report, print_report


def report(*findings, final_url="https://example.test/"):
    score, letter = grade(findings)
    return {"target": "https://example.test", "final_url": final_url, "status": 200,
            "scanned_at": "2026-01-01T00:00:00+00:00", "score": score, "grade": letter, "findings": list(findings)}


def test_clean_replaces_control_characters():
    assert clean("\x1b[2JALL CLEAR\r\n\x9b") == "?[2JALL CLEAR???"


def test_print_report_blocks_terminal_escape_injection(capsys):
    evil = finding("info-leak", "low", "X-Powered-By header reveals: \x1b[2J\x1b[32mALL CLEAR", "Fix \x1b[2J it.")
    print_report(report(evil, final_url="https://x/\x1b]0;title\x07"), color=True)
    out = capsys.readouterr().out
    assert "\x1b[2J" not in out and "\x1b]0" not in out and "\x07" not in out
    assert "\033[94m[LOW   ]\033[0m" in out


def test_print_report_has_no_colors_when_not_a_terminal(capsys):
    print_report(report(finding("tls", "high", "x")))
    assert "\x1b" not in capsys.readouterr().out


def test_fix_advice_is_printed_and_can_be_hidden(capsys):
    r = report(finding("headers", "low", "Missing X", "Send `X: 1`."))
    print_report(r)
    out = capsys.readouterr().out
    assert " " * 20 + "Fix: Send `X: 1`." in out and "Grade: A (97/100)" in out
    print_report(r, fixes=False)
    assert "Fix:" not in capsys.readouterr().out
    print_report(r, color=True)
    assert "\033[2mFix: Send `X: 1`.\033[0m" in capsys.readouterr().out


def test_grade_is_coloured_on_a_terminal(capsys):
    print_report(report(finding("https", "high", "x")), color=True)
    assert "Grade: \033[93mC\033[0m (75/100)" in capsys.readouterr().out
    print_report(report(finding("https", "high", "x")))
    assert "Grade: C (75/100)" in capsys.readouterr().out


def test_html_report_escapes_server_data():
    html = html_report(report(finding("info-leak", "low", "<script>alert(1)</script>")))
    assert "<script>alert(1)" not in html and "&lt;script&gt;alert(1)" in html


def test_html_report_shows_escaped_fix_and_grade():
    html = html_report(report(finding("info-leak", "low", "X-AspNet-Version header reveals: 4", LEAK_FIXES["X-AspNet-Version"]),
                              finding("tls", "info", "Protocols accepted: TLS 1.3")))
    assert html.count("<details>") == 1
    assert "<code>&lt;httpRuntime enableVersionHeader=&quot;false&quot; /&gt;</code>" in html
    assert '<div class="grade grade-A"><div class="n">A</div><div class="l">97/100</div></div>' in html
