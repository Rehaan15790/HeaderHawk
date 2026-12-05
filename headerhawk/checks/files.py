import re

import requests

from ..findings import finding
from ..net import UA

READ_LIMIT = 65536
DOTFILE_FIX = "Remove it from the web root and block hidden files, e.g. nginx: `location ~ /\\. { deny all; }`."
BACKUP_FIX = "Delete backups from the web root and store them somewhere private. Treat any passwords in them as leaked."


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
    ("/.git/HEAD", "high", "Git repository exposed: the source code and its history can be downloaded", is_git_head, DOTFILE_FIX),
    ("/.svn/wc.db", "high", "Subversion repository exposed: the source code can be downloaded", is_svn_db, DOTFILE_FIX),
    ("/.env", "high", "Environment file exposed: it usually holds passwords and API keys", is_env_file,
     DOTFILE_FIX + " Then change every secret it contained."),
    ("/.htpasswd", "high", "Password file exposed: its password hashes can be cracked offline", is_htpasswd,
     DOTFILE_FIX + " Then change the passwords."),
    ("/.DS_Store", "low", "macOS .DS_Store file exposed: it lists the names of files in the folder", is_ds_store, DOTFILE_FIX),
    ("/backup.zip", "high", "Backup archive exposed", is_zip, BACKUP_FIX),
    ("/backup.tar.gz", "high", "Backup archive exposed", is_tar_gz, BACKUP_FIX),
    ("/backup.sql", "high", "Database dump exposed", is_sql_dump, BACKUP_FIX),
    ("/dump.sql", "high", "Database dump exposed", is_sql_dump, BACKUP_FIX),
    ("/database.sql", "high", "Database dump exposed", is_sql_dump, BACKUP_FIX),
    ("/phpinfo.php", "medium", "phpinfo() page exposed: it shows server paths, versions and settings", is_phpinfo,
     "Delete `phpinfo.php` from the server."),
    ("/server-status", "medium", "Apache server-status page exposed: it shows visitors' IP addresses and URLs", is_server_status,
     "Allow it only from the server itself: `<Location /server-status> Require local </Location>`"),
]


def read_start(resp, limit=READ_LIMIT):
    data = b""
    for chunk in resp.iter_content(8192):
        data += chunk
        if len(data) >= limit:
            break
    return data[:limit]


def check_exposed_files(base, verify=True):
    out = []
    with requests.Session() as session:
        session.headers["User-Agent"] = UA
        for path, severity, message, looks_real, fix in EXPOSED_FILES:
            try:
                with session.get(base + path, timeout=5, allow_redirects=False, stream=True, verify=verify) as r:
                    data = read_start(r) if r.status_code == 200 else b""
            except requests.RequestException:
                continue
            if data and looks_real(data):
                out.append(finding("files", severity, f"{message} ({path})", fix))
    return out
