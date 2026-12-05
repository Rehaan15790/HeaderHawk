from conftest import site_handler

from headerhawk import demo
from headerhawk.findings import ORDER, count_severities
from headerhawk.scanner import scan

GOOD = [("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"), ("Permissions-Policy", "camera=()"), ("Cross-Origin-Opener-Policy", "same-origin")]


def ids(report):
    return [f["id"] for f in report["findings"]]


def test_scan_of_the_demo_server(serve):
    port = serve(demo.Handler)
    report = scan(f"http://127.0.0.1:{port}/")
    found = [f["message"] for f in report["findings"]]
    assert report["final_url"] == f"http://127.0.0.1:{port}/home" and report["pages"] == [report["final_url"]]
    assert count_severities(report["findings"]) == {"high": 5, "medium": 9, "low": 9, "info": 1}
    assert (report["score"], report["grade"]) == (0, "F")
    assert "Cookie 'session' missing: secure, samesite" in found
    assert "PHP 5.6.40 is end-of-life: no security fixes since 2018-12-31" in found
    assert {"HH-PAGE-003", "HH-PAGE-004", "HH-LEAK-006", "HH-HDR-008", "HH-TXT-001"} <= set(ids(report))
    assert [m for m in found if m.startswith(("Git", "Environment"))] == [
        "Git repository exposed: the source code and its history can be downloaded (/.git/HEAD)",
        "Environment file exposed: it usually holds passwords and API keys (/.env)",
    ]
    assert [f["severity"] for f in report["findings"]] == sorted((f["severity"] for f in report["findings"]), key=ORDER.get)
    assert all(f["urls"] for f in report["findings"])


def test_scan_options_turn_off_extra_requests(serve):
    port = serve(demo.Handler)
    report = scan(f"http://127.0.0.1:{port}/", check_files=False, check_eol=False)
    assert not any(f["check"] in ("files", "security-txt", "eol") for f in report["findings"])


def test_crawl_stays_on_the_site_and_merges_findings(serve):
    other = serve(site_handler({"/": "<p>other site</p>"}))
    port = serve(site_handler({
        "/": '<a href="/a">A</a> <a href="/b#x">B</a> <a href="/old">Old</a> <a href="/style.css">CSS</a> '
             f'<a href="http://127.0.0.1:{other}/">Elsewhere</a> <a href="/missing">Gone</a>',
        "/a": '<a href="/">Home</a> <a href="/c">C</a> <img src="http://cdn.example/x.png">',
        "/b": "<p>B</p>",
        "/c": "<p>C</p>",
        "/old": (301, "/a"),
    }, GOOD))
    base = f"http://127.0.0.1:{port}"
    report = scan(base + "/", check_files=False, crawl=10)
    assert report["pages"] == [base + "/", base + "/a", base + "/b", base + "/c"]
    https = next(f for f in report["findings"] if f["id"] == "HH-HTTPS-001")
    assert https["urls"] == [base + "/"]
    assert scan(base + "/", check_files=False, crawl=2)["pages"] == [base + "/", base + "/a"]


def test_page_findings_on_some_pages_list_those_pages(serve):
    port = serve(site_handler({"/": '<a href="/login">Sign in</a>', "/login": '<form><input type="password"></form>'}, GOOD))
    report = scan(f"http://127.0.0.1:{port}/", check_files=False, crawl=5)
    password = next(f for f in report["findings"] if f["id"] == "HH-PAGE-004")
    assert password["urls"] == [f"http://127.0.0.1:{port}/login"]


def test_csp_in_a_meta_tag_is_not_reported_missing(serve):
    headers = [h for h in GOOD if h[0] != "Content-Security-Policy"]
    port = serve(site_handler({"/": "<head><meta http-equiv='Content-Security-Policy' content=\"default-src 'self'\"></head>"}, headers))
    assert not any(i.startswith("HH-CSP") for i in ids(scan(f"http://127.0.0.1:{port}/", check_files=False)))


def test_end_of_life_software_in_headers_and_pages(serve):
    port = serve(site_handler({"/": '<meta name="generator" content="PHP 5.6.1">'}, GOOD + [("Server", "nginx/1.24.0 (Ubuntu)")]))
    report = scan(f"http://127.0.0.1:{port}/", check_files=False)
    assert {"HH-EOL-001", "HH-EOL-002", "HH-LEAK-001", "HH-LEAK-006"} <= set(ids(report))
