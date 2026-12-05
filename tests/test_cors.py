import pytest
from requests.structures import CaseInsensitiveDict

from headerhawk.checks.cors import check_cors
from headerhawk.net import PROBE_ORIGIN


@pytest.mark.parametrize("acao,creds,expected", [
    (PROBE_ORIGIN, "true", [("cors", "high")]),
    (PROBE_ORIGIN, None, [("cors", "medium")]),
    ("null", None, [("cors", "medium")]),
    ("*", "true", [("cors", "medium")]),
    ("*", None, [("cors", "info")]),
    ("https://trusted.example", "true", []),
    (None, None, []),
])
def test_cors(acao, creds, expected):
    headers = {k: v for k, v in {"Access-Control-Allow-Origin": acao, "Access-Control-Allow-Credentials": creds}.items() if v}
    assert [(f["check"], f["severity"]) for f in check_cors(CaseInsensitiveDict(headers))] == expected
