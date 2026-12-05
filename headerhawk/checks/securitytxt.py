import re
from contextlib import nullcontext
from datetime import datetime, timezone

import requests

from ..findings import finding
from ..net import get, new_session, read_body

PATHS = ("/.well-known/security.txt", "/security.txt")
FIELD = re.compile(r"^([A-Za-z-]+):\s*(\S.*)$")


def parse_fields(text):
    fields = {}
    for line in text.splitlines():
        m = FIELD.match(line.strip())
        if m:
            fields.setdefault(m.group(1).lower(), []).append(m.group(2).strip())
    return fields


def parse_expires(value):
    try:
        moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def fetch_security_txt(base, verify, session):
    for path in PATHS:
        try:
            with get(base + path, session, timeout=5, stream=True, verify=verify) as r:
                text = read_body(r, 32768).decode("utf-8", "replace") if r.status_code == 200 else ""
        except requests.RequestException:
            continue
        fields = parse_fields(text) if not text.lstrip().startswith("<") else {}
        if fields.get("contact"):
            return path, fields
    return None, {}


def check_security_txt(base, verify=True, session=None, now=None):
    with nullcontext(session) if session else new_session() as s:
        path, fields = fetch_security_txt(base, verify, s)
    if not path:
        return [finding("HH-TXT-001")]
    out = [finding("HH-TXT-004", f"security.txt found at {path} (Contact: {fields['contact'][0]})", url=base + path)]
    expires = parse_expires(fields["expires"][0]) if fields.get("expires") else None
    if not expires:
        out.append(finding("HH-TXT-003", url=base + path))
    elif expires < (now or datetime.now(timezone.utc)):
        out.append(finding("HH-TXT-002", f"security.txt expired on {expires:%Y-%m-%d}", url=base + path))
    return out
