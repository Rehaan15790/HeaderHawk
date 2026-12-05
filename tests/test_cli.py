import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from headerhawk import __version__, cli, demo
from headerhawk.findings import finding


def run(*args):
    return cli.main([*args, "--authorized", "--rate", "1000"])


def test_requires_authorized(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["example.com"])
    assert exc.value.code == 2 and "--authorized" in capsys.readouterr().err


def test_requires_a_target(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--authorized"])
    assert exc.value.code == 2 and "give a URL" in capsys.readouterr().err


@pytest.mark.parametrize("option", ["--rate", "--workers", "--crawl"])
def test_counts_must_be_positive(option, capsys):
    with pytest.raises(SystemExit):
        cli.main(["example.com", "--authorized", option, "0"])
    assert "must be a whole number of 1 or more, not '0'" in capsys.readouterr().err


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
    assert run(f"http://127.0.0.1:{port}/", "-o", str(out), "--html", str(html), "--fail-on", "high") == 1
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["final_url"].endswith("/home") and saved["headerhawk"] == __version__ and saved["ignored"] == []
    assert all(f["id"].startswith("HH-") and f["fingerprint"] for f in saved["findings"])
    assert "Security scan report" in html.read_text(encoding="utf-8")


def fake_scan(monkeypatch, *findings, calls=None):
    template = {"target": "https://example.com", "final_url": "https://example.com/", "status": 200, "scanned_at": "now",
                "pages": ["https://example.com/"], "score": 97, "grade": "A", "findings": list(findings)}

    def scan(url, **kw):
        if calls is not None:
            calls.append((url, kw))
        return copy.deepcopy({**template, "target": url})

    monkeypatch.setattr(cli, "scan", scan)


def test_fail_on_levels(monkeypatch, capsys):
    fake_scan(monkeypatch, finding("HH-HDR-005"))
    assert run("example.com") == 0
    assert run("example.com", "--fail-on", "medium") == 0
    assert run("example.com", "--fail-on", "low") == 1


def test_options_reach_the_scanner(monkeypatch, capsys):
    calls = []
    fake_scan(monkeypatch, calls=calls)
    assert run("example.com", "--crawl", "5", "--no-eol", "--skip-files") == 0
    assert calls == [("https://example.com", {"check_files": False, "crawl": 5, "check_eol": False})]


def test_brief_and_skip_files(serve, capsys):
    port = serve(demo.Handler)
    assert run(f"http://127.0.0.1:{port}/", "--brief", "--skip-files", "--no-eol") == 0
    out = capsys.readouterr().out
    assert "Fix:" not in out and "/.git/HEAD" not in out and "Grade: F" in out


def test_connection_errors(closed_port, capsys):
    assert run(f"http://127.0.0.1:{closed_port}/") == 2
    assert "Request failed" in capsys.readouterr().err


def test_unwritable_output(serve, capsys, tmp_path):
    port = serve()
    assert run(f"http://127.0.0.1:{port}/", "--skip-files", "-o", str(tmp_path / "missing" / "r.json")) == 2
    assert "Could not save report" in capsys.readouterr().err


def test_ctrl_c(monkeypatch, capsys):
    def interrupted(url, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "scan", interrupted)
    assert run("example.com") == 130
    assert "cancelled" in capsys.readouterr().err


def test_targets_file(serve, closed_port, tmp_path, capsys):
    port = serve(demo.Handler)
    targets = tmp_path / "sites.txt"
    targets.write_text(f"# demo sites\nhttp://127.0.0.1:{port}/\n\n  http://127.0.0.1:{closed_port}/  \n"
                       f"http://127.0.0.1:{port}/\n", encoding="utf-8")
    out = tmp_path / "all.json"
    assert run("-f", str(targets), "--skip-files", "--no-eol", "--workers", "2", "-o", str(out)) == 2
    captured = capsys.readouterr()
    assert f"Request failed for http://127.0.0.1:{closed_port}/" in captured.err
    assert "Overview\n  F    0/100" in captured.out and "  -  failed" in captured.out
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["headerhawk"] == __version__ and [("error" in r) for r in saved["reports"]] == [False, True]


def test_missing_targets_file(tmp_path, capsys):
    with pytest.raises(SystemExit):
        run("-f", str(tmp_path / "nope.txt"))
    assert "could not read" in capsys.readouterr().err


def test_config_file_in_the_current_folder(monkeypatch, tmp_path, capsys):
    fake_scan(monkeypatch, finding("HH-HTTPS-001"), finding("HH-HDR-005"))
    (tmp_path / ".headerhawk.toml").write_text('[[ignore]]\nid = "HH-HTTPS-001"\nreason = "Internal site"\n\n'
                                               '[severity]\nHH-HDR-005 = "high"\n', encoding="utf-8")
    assert run("example.com", "--fail-on", "high") == 1
    out = capsys.readouterr().out
    assert "Ignored by config: 1 finding (HH-HTTPS-001)" in out and "[HIGH  ] HH-HDR-005" in out


def test_config_option_and_errors(monkeypatch, tmp_path, capsys):
    fake_scan(monkeypatch, finding("HH-HTTPS-001"))
    config = tmp_path / "policy.toml"
    config.write_text('[[ignore]]\nid = "HH-HTTPS-001"\nreason = "Internal site"\n', encoding="utf-8")
    assert run("example.com", "--config", str(config), "--fail-on", "high") == 0
    config.write_text('[[ignore]]\nid = "HH-HTTPS-001"\n', encoding="utf-8")
    assert run("example.com", "--config", str(config)) == 2
    assert "needs a reason" in capsys.readouterr().err


def test_baseline_fails_only_on_new_findings(monkeypatch, tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    fake_scan(monkeypatch, finding("HH-HTTPS-001"), finding("HH-HDR-005"))
    assert run("example.com", "-o", str(baseline)) == 0
    fake_scan(monkeypatch, finding("HH-HTTPS-001"))
    assert run("example.com", "--baseline", str(baseline), "--fail-on", "low") == 0
    assert "· 0 new, 1 fixed" in capsys.readouterr().out
    fake_scan(monkeypatch, finding("HH-HTTPS-001"), finding("HH-CSP-001"))
    assert run("example.com", "--baseline", str(baseline), "--fail-on", "medium") == 1
    assert run("example.com", "--baseline", str(tmp_path / "missing.json")) == 2
