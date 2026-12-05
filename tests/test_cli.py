import json
import subprocess
import sys
from pathlib import Path

import pytest

from headerhawk import __version__, cli, demo
from headerhawk.findings import finding


def test_requires_authorized(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["example.com"])
    assert exc.value.code == 2 and "--authorized" in capsys.readouterr().err


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0 and capsys.readouterr().out.strip() == f"headerhawk {__version__}"


def test_runs_as_python_dash_m():
    result = subprocess.run([sys.executable, "-m", "headerhawk", "--version"], capture_output=True, text=True,
                            cwd=Path(__file__).resolve().parent.parent)
    assert result.returncode == 0 and result.stdout.strip() == f"headerhawk {__version__}"


def test_saves_reports_and_fails_on_high(serve, tmp_path):
    port = serve(demo.Handler)
    out, html = tmp_path / "r.json", tmp_path / "r.html"
    code = cli.main([f"http://127.0.0.1:{port}/", "--authorized", "-o", str(out), "--html", str(html), "--fail-on", "high"])
    assert code == 1
    assert json.loads(out.read_text(encoding="utf-8"))["final_url"].endswith("/home")
    assert "Security scan report" in html.read_text(encoding="utf-8")


def fake_scan(monkeypatch, *findings):
    report = {"target": "t", "final_url": "u", "status": 200, "scanned_at": "now", "score": 97, "grade": "A",
              "findings": list(findings)}
    monkeypatch.setattr(cli, "scan", lambda url, check_files: report)


def test_fail_on_levels(monkeypatch, capsys):
    fake_scan(monkeypatch, finding("headers", "low", "x", "y."))
    assert cli.main(["example.com", "--authorized"]) == 0
    assert cli.main(["example.com", "--authorized", "--fail-on", "medium"]) == 0
    assert cli.main(["example.com", "--authorized", "--fail-on", "low"]) == 1


def test_brief_and_skip_files(serve, capsys):
    port = serve(demo.Handler)
    assert cli.main([f"http://127.0.0.1:{port}/", "--authorized", "--brief", "--skip-files"]) == 0
    out = capsys.readouterr().out
    assert "Fix:" not in out and "/.git/HEAD" not in out and "Grade: F" in out


def test_connection_errors(closed_port, capsys):
    assert cli.main([f"http://127.0.0.1:{closed_port}/", "--authorized"]) == 2
    assert "Request failed" in capsys.readouterr().err


def test_unwritable_output(serve, capsys, tmp_path):
    port = serve()
    assert cli.main([f"http://127.0.0.1:{port}/", "--authorized", "-o", str(tmp_path / "missing" / "r.json")]) == 2
    assert "Could not save report" in capsys.readouterr().err


def test_ctrl_c(monkeypatch, capsys):
    def interrupted(url, check_files):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "scan", interrupted)
    assert cli.main(["example.com", "--authorized"]) == 130
    assert "cancelled" in capsys.readouterr().err
