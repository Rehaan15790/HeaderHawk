from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace

import pytest

from headerhawk import net
from headerhawk.checks import files

SOFT_404 = b"<!DOCTYPE html><html><head><title>Not found</title></head><body>Sorry, PHP Version page phpinfo() moved</body></html>"


def site(pages):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, body = pages.get(self.path, (200, SOFT_404))
            self.send_response(status)
            if status in (301, 302):
                self.send_header("Location", "/login")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


@pytest.mark.parametrize("check,data,expected", [
    (files.is_git_head, b"ref: refs/heads/main\n", True),
    (files.is_git_head, b"3f786850e387550fdab836ed7e6dc881de23001b\n", True),
    (files.is_git_head, SOFT_404, False),
    (files.is_git_head, b"ref: refs/heads/main\n<html>", False),
    (files.is_env_file, b"# settings\nDB_PASSWORD=x\nexport API_KEY = 'y'\n", True),
    (files.is_env_file, SOFT_404, False),
    (files.is_env_file, b"\n\n", False),
    (files.is_env_file, b"DB=1\n<p>hi</p>", False),
    (files.is_htpasswd, b"admin:$apr1$abc$def\nbob:{SHA}abc=\nold:abcdefghijklm\n", True),
    (files.is_htpasswd, b"Note: this page moved", False),
    (files.is_htpasswd, SOFT_404, False),
    (files.is_sql_dump, b"-- MySQL dump\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);", True),
    (files.is_sql_dump, b"<html><body>Learn INSERT INTO statements</body></html>", False),
    (files.is_sql_dump, b"hello", False),
    (files.is_phpinfo, b'<title>PHP 8.3.0 - phpinfo()</title><h1 class="p">PHP Version 8.3.0</h1>', True),
    (files.is_phpinfo, SOFT_404, False),
    (files.is_tar_gz, b"\x1f\x8b\x08\x00", True),
    (files.is_tar_gz, b"\x00" * 257 + b"ustar\x00", True),
    (files.is_tar_gz, SOFT_404, False),
])
def test_file_content_checks(check, data, expected):
    assert check(data) is expected


def test_exposed_files_need_real_content(serve):
    port = serve(site({
        "/.git/HEAD": (200, b"ref: refs/heads/main\n"),
        "/.DS_Store": (200, b"\x00\x00\x00\x01Bud1\x00\x00"),
        "/backup.zip": (200, b"PK\x03\x04rest-of-zip"),
        "/backup.tar.gz": (200, b"\x1f\x8b\x08\x00"),
        "/phpinfo.php": (200, b'<title>PHP 8.3.0 - phpinfo()</title><h1 class="p">PHP Version 8.3.0</h1>'),
        "/server-status": (200, b"<html><h1>Apache Server Status for example</h1></html>"),
        "/.env": (302, b"DB_PASSWORD=x\n"),
        "/.htpasswd": (403, b"admin:$apr1$abc$def\n"),
        "/dump.sql": (404, b"CREATE TABLE x (id int);"),
    }))
    found = files.check_exposed_files(f"http://127.0.0.1:{port}")
    assert [(f["severity"], f["message"].rsplit("(", 1)[1]) for f in found] == [
        ("high", "/.git/HEAD)"), ("low", "/.DS_Store)"), ("high", "/backup.zip)"), ("high", "/backup.tar.gz)"),
        ("medium", "/phpinfo.php)"), ("medium", "/server-status)"),
    ]
    assert all(f["check"] == "files" and f["fix"] for f in found)
    assert [f["id"] for f in found] == ["HH-FILE-001", "HH-FILE-005", "HH-FILE-006", "HH-FILE-006", "HH-FILE-008", "HH-FILE-009"]
    assert found[2]["fingerprint"] == "HH-FILE-006:/backup.zip" and found[2]["urls"] == [f"http://127.0.0.1:{port}/backup.zip"]


def test_exposed_files_ignore_an_unreachable_site(closed_port):
    assert files.check_exposed_files(f"http://127.0.0.1:{closed_port}") == []


def test_read_body_stops_at_the_limit():
    chunks = iter([b"a" * 8192] * 100)
    assert len(net.read_body(SimpleNamespace(iter_content=lambda size: chunks), 10000)) == 10000
    assert next(chunks)
