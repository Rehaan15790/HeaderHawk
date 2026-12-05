from types import SimpleNamespace

from headerhawk.checks.https import check_http_redirect, check_https


def levels(findings):
    return [(f["check"], f["severity"]) for f in findings]


def test_check_https():
    assert levels(check_https("http://x/", SimpleNamespace(url="http://x/"))) == [("https", "high")]
    assert check_https("https://x/", SimpleNamespace(url="https://x/"))[0]["message"] == "Site is served over HTTPS"
    assert check_https("http://x/", SimpleNamespace(url="https://x/"))[0]["message"] == "HTTP redirects to HTTPS"


def test_http_redirects_to_https(serve):
    port = serve(status=301, headers=[("Location", "https://example.test/")])
    found = check_http_redirect("127.0.0.1", port)
    assert levels(found) == [("https", "info")] and found[0]["message"] == "HTTP redirects to HTTPS"


def test_http_redirect_chain(serve):
    last = serve(status=302, headers=[("Location", "https://example.test/")])
    first = serve(status=301, headers=[("Location", f"http://127.0.0.1:{last}/")])
    assert levels(check_http_redirect("127.0.0.1", first)) == [("https", "info")]


def test_http_without_redirect(serve):
    port = serve()
    found = check_http_redirect("127.0.0.1", port)
    assert levels(found) == [("https", "high")]
    assert found[0]["message"] == f"Plain HTTP version does not redirect to HTTPS (http://127.0.0.1:{port}/)"


def test_http_redirect_loop(serve):
    port = serve(status=302, headers=[("Location", "/again")])
    assert levels(check_http_redirect("127.0.0.1", port)) == [("https", "high")]


def test_http_not_reachable(closed_port):
    assert check_http_redirect("127.0.0.1", closed_port)[0]["message"].startswith("Plain HTTP is not reachable")
