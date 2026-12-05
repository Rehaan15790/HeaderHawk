from headerhawk import demo
from headerhawk.findings import ORDER, count_severities
from headerhawk.scanner import scan


def test_scan_of_the_demo_server(serve):
    port = serve(demo.Handler)
    report = scan(f"http://127.0.0.1:{port}/")
    found = [f["message"] for f in report["findings"]]
    assert report["final_url"] == f"http://127.0.0.1:{port}/home"
    assert count_severities(report["findings"]) == {"high": 4, "medium": 8, "low": 5, "info": 0}
    assert (report["score"], report["grade"]) == (0, "F")
    assert "Cookie 'session' missing: secure, samesite" in found
    assert "X-Powered-By header reveals: PHP/5.6.40" in found
    assert [m for m in found if m.startswith(("Git", "Environment"))] == [
        "Git repository exposed: the source code and its history can be downloaded (/.git/HEAD)",
        "Environment file exposed: it usually holds passwords and API keys (/.env)",
    ]
    assert [f["severity"] for f in report["findings"]] == sorted((f["severity"] for f in report["findings"]), key=ORDER.get)


def test_scan_can_skip_file_checks(serve):
    port = serve(demo.Handler)
    assert not any(f["check"] == "files" for f in scan(f"http://127.0.0.1:{port}/", check_files=False)["findings"])
