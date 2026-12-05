from types import SimpleNamespace

import pytest
from requests.structures import CaseInsensitiveDict
from urllib3._collections import HTTPHeaderDict

from headerhawk.checks import cookies, cors, csp, files, framing, headers, hsts, https
from headerhawk.findings import count_severities, finding, grade, sort_findings
from headerhawk.net import PROBE_ORIGIN


def f(check, severity):
    return finding(check, severity, "x")


@pytest.mark.parametrize("findings,expected", [
    ([], (100, "A")),
    ([f("tls", "info"), f("https", "info")], (100, "A")),
    ([f("headers", "low")] * 3, (91, "A")),
    ([f("csp", "medium"), f("hsts", "medium")], (80, "B")),
    ([f("https", "high")], (75, "C")),
    ([f("https", "high"), f("csp", "medium"), f("headers", "low")], (62, "D")),
    ([f("https", "high"), f("csp", "medium"), f("headers", "medium")], (55, "F")),
    ([f("cookies", "medium")] * 10, (70, "C")),
    ([f(check, "high") for check in "abcde"], (0, "F")),
])
def test_grade(findings, expected):
    assert grade(findings) == expected


def test_sort_and_count():
    found = [f("a", "low"), f("b", "info"), f("c", "high"), f("d", "low")]
    assert [x["severity"] for x in sort_findings(found)] == ["high", "low", "low", "info"]
    assert count_severities(found) == {"high": 1, "medium": 0, "low": 2, "info": 1}


def sample_findings():
    h = CaseInsensitiveDict
    cookie_headers = HTTPHeaderDict()
    for cookie in ("a=1", "b=2; SameSite=None"):
        cookie_headers.add("Set-Cookie", cookie)
    return [
        *https.check_https("http://x/", SimpleNamespace(url="http://x/")),
        *(x for value in (None, "max-age=60", "max-age=0", "x")
          for x in hsts.check_hsts(h({"Strict-Transport-Security": value} if value else {}))),
        *csp.check_csp(h()), *csp.check_csp(h({"Content-Security-Policy-Report-Only": "default-src 'self'"})),
        *csp.check_csp(h({"Content-Security-Policy": "img-src *"})),
        *csp.check_csp(h({"Content-Security-Policy": "script-src * 'unsafe-inline' 'unsafe-eval'"})),
        *framing.check_framing(h()), *framing.check_framing(h({"X-Frame-Options": "bad"})),
        *framing.check_framing(h({"Content-Security-Policy": "frame-ancestors *"})),
        *headers.check_headers(h({"X-Content-Type-Options": "no", "Referrer-Policy": "unsafe-url", "Server": "nginx/1.2",
                                  "X-Powered-By": "PHP", "X-AspNet-Version": "4", "X-AspNetMvc-Version": "5"})),
        *headers.check_headers(h()),
        *(x for acao in (PROBE_ORIGIN, "null", "*") for creds in ("true", "")
          for x in cors.check_cors(h({"Access-Control-Allow-Origin": acao, "Access-Control-Allow-Credentials": creds}))),
        *cookies.check_cookies([SimpleNamespace(raw=SimpleNamespace(headers=cookie_headers))]),
        *(finding("files", severity, message, fix) for _, severity, message, _, fix in files.EXPOSED_FILES),
    ]


def test_every_problem_has_fix_advice():
    found = sample_findings()
    assert len({x["check"] for x in found}) >= 9
    for x in found:
        if x["severity"] == "info":
            assert x["fix"] is None, x
        else:
            assert x["fix"] and x["fix"].strip().endswith((".", "`")), x
