import re
from contextlib import nullcontext

import requests

from ..findings import finding
from ..net import get, new_session, read_body
from ..rules import RULES

READ_LIMIT = 65536


def text_lines(data):
    return [line.strip() for line in data.decode("utf-8", "replace").splitlines() if line.strip()]


def is_git_head(data):
    return re.fullmatch(rb"(ref: refs/\S+|[0-9a-f]{40})\s*", data) is not None


def is_svn_db(data):
    return data.startswith(b"SQLite format 3\x00")


def is_env_file(data):
    lines = [line for line in text_lines(data) if not line.startswith("#")]
    return bool(lines) and all(re.match(r"(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=", line) for line in lines)


def is_htpasswd(data):
    lines = text_lines(data)
    return bool(lines) and all(re.fullmatch(r"[^:\s]+:(\$\S+|\{SHA\}\S+|[./0-9A-Za-z]{13})", line) for line in lines)


def is_ds_store(data):
    return data.startswith(b"\x00\x00\x00\x01Bud1")


def is_zip(data):
    return data.startswith(b"PK\x03\x04")


def is_tar_gz(data):
    return data.startswith(b"\x1f\x8b") or data[257:262] == b"ustar"


def is_sql_dump(data):
    return not data.lstrip().startswith(b"<") and re.search(rb"(?i)\b(create table|insert into)\b", data) is not None


def is_phpinfo(data):
    return re.search(rb'<h1 class="p">PHP Version \d', data) is not None


def is_server_status(data):
    return b"Apache Server Status for" in data


EXPOSED_FILES = [
    ("/.git/HEAD", "HH-FILE-001", is_git_head),
    ("/.svn/wc.db", "HH-FILE-002", is_svn_db),
    ("/.env", "HH-FILE-003", is_env_file),
    ("/.htpasswd", "HH-FILE-004", is_htpasswd),
    ("/.DS_Store", "HH-FILE-005", is_ds_store),
    ("/backup.zip", "HH-FILE-006", is_zip),
    ("/backup.tar.gz", "HH-FILE-006", is_tar_gz),
    ("/backup.sql", "HH-FILE-007", is_sql_dump),
    ("/dump.sql", "HH-FILE-007", is_sql_dump),
    ("/database.sql", "HH-FILE-007", is_sql_dump),
    ("/phpinfo.php", "HH-FILE-008", is_phpinfo),
    ("/server-status", "HH-FILE-009", is_server_status),
]


def check_exposed_files(base, verify=True, session=None):
    out = []
    with nullcontext(session) if session else new_session() as s:
        for path, rule, looks_real in EXPOSED_FILES:
            try:
                with get(base + path, s, timeout=5, allow_redirects=False, stream=True, verify=verify) as r:
                    data = read_body(r, READ_LIMIT) if r.status_code == 200 else b""
            except requests.RequestException:
                continue
            if data and looks_real(data):
                out.append(finding(rule, f"{RULES[rule].title} ({path})", key=path, url=base + path))
    return out
