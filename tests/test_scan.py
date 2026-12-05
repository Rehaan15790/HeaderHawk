import json
import socket
import sys

import pytest

import demo_server
import scanner as s


def levels(findings):
    return [(f["check"], f["severity"]) for f in findings]


def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run_main(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["scanner.py", *args])
    with pytest.raises(SystemExit) as exc:
        s.main()
    return exc.value.code


def test_scan_demo_server(serve):
    port = serve(demo_server.H)
    report = s.scan(f"http://127.0.0.1:{port}/")
    found = [f["message"] for f in report["findings"]]
    assert report["final_url"] == f"http://127.0.0.1:{port}/home"
    assert s.count_severities(report) == {"high": 4, "medium": 8, "low": 5, "info": 0}
    assert (report["score"], report["grade"]) == (0, "F")
    assert "Cookie 'session' missing: secure, samesite" in found
    assert [m for m in found if m.startswith(("Git", "Environment"))] == [
        "Git repository exposed: the source code and its history can be downloaded (/.git/HEAD)",
        "Environment file exposed: it usually holds passwords and API keys (/.env)",
    ]
    assert "X-Powered-By header reveals: PHP/5.6.40" in found
    assert [f["severity"] for f in report["findings"]] == sorted((f["severity"] for f in report["findings"]), key=s.ORDER.get)


def test_http_redirects_to_https(serve):
    port = serve(status=301, headers=[("Location", "https://example.test/")])
    assert s.check_http_redirect("127.0.0.1", port) == [s.finding("https", "info", "HTTP redirects to HTTPS")]


def test_http_redirect_chain(serve):
    last = serve(status=302, headers=[("Location", "https://example.test/")])
    first = serve(status=301, headers=[("Location", f"http://127.0.0.1:{last}/")])
    assert s.check_http_redirect("127.0.0.1", first)[0]["severity"] == "info"


def test_http_without_redirect(serve):
    port = serve()
    found = s.check_http_redirect("127.0.0.1", port)
    assert levels(found) == [("https", "high")]
    assert found[0]["message"] == f"Plain HTTP version does not redirect to HTTPS (http://127.0.0.1:{port}/)"


def test_http_redirect_loop(serve):
    port = serve(status=302, headers=[("Location", "/again")])
    assert s.check_http_redirect("127.0.0.1", port)[0]["severity"] == "high"


def test_http_not_reachable():
    assert s.check_http_redirect("127.0.0.1", closed_port())[0]["message"].startswith("Plain HTTP is not reachable")


def test_main_requires_authorized(monkeypatch, capsys):
    assert run_main(monkeypatch, "example.com") == 2
    assert "--authorized" in capsys.readouterr().err


def test_main_saves_reports_and_fails_on_high(serve, monkeypatch, tmp_path):
    port = serve(demo_server.H)
    out, html = tmp_path / "r.json", tmp_path / "r.html"
    code = run_main(monkeypatch, f"http://127.0.0.1:{port}/", "--authorized", "-o", str(out), "--html", str(html), "--fail-on", "high")
    assert code == 1
    assert json.loads(out.read_text(encoding="utf-8"))["final_url"].endswith("/home")
    assert "Security scan report" in html.read_text(encoding="utf-8")


def test_main_exits_normally_without_fail_on(serve, monkeypatch, capsys):
    port = serve()
    monkeypatch.setattr(sys, "argv", ["scanner.py", f"http://127.0.0.1:{port}/", "--authorized"])
    s.main()
    assert "Summary:" in capsys.readouterr().out


def test_main_reports_connection_errors(monkeypatch, capsys):
    assert run_main(monkeypatch, f"http://127.0.0.1:{closed_port()}/", "--authorized") == 2
    assert "Request failed" in capsys.readouterr().err


def test_main_reports_unwritable_output(serve, monkeypatch, capsys, tmp_path):
    port = serve()
    assert run_main(monkeypatch, f"http://127.0.0.1:{port}/", "--authorized", "-o", str(tmp_path / "missing" / "r.json")) == 2
    assert "Could not save report" in capsys.readouterr().err
