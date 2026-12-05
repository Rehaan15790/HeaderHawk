import pytest

from headerhawk.checks.page import Page, check_page


def page(html, url="https://shop.example/"):
    p = Page(url)
    p.feed(html)
    p.close()
    return p


def ids(html, url="https://shop.example/", policies=()):
    return [f["id"] for f in check_page(page(html, url), policies)]


def test_parser_collects_what_the_checks_need():
    p = page("""<html><head><base href="https://cdn.shop.example/app/">
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'">
    <meta name="generator" content="WordPress 6.4.2"><link rel="preload stylesheet" href="s.css"></head>
    <body><meta http-equiv="Content-Security-Policy" content="script-src *">
    <a href="/about#team">About</a> <a href="mailto:x@shop.example">Mail</a> <a href="report.pdf">PDF</a>
    <script src="//other.example/x.js" integrity="sha384-abc"></script>
    <form action=""><input type="password"></form><form action="/search"></form><input type="password"></body></html>""")
    assert p.meta_csp == ["default-src 'self'"]
    assert p.generator == "WordPress 6.4.2"
    assert p.links == ["https://cdn.shop.example/about"]
    assert p.scripts == [("https://other.example/x.js", True)]
    assert p.resources == [("active", "https://cdn.shop.example/app/s.css"), ("active", "https://other.example/x.js")]
    assert p.forms == [["https://cdn.shop.example/app/", True], ["https://cdn.shop.example/search", False]]
    assert p.passwords == 2


@pytest.mark.parametrize("html,expected", [
    ('<script src="http://cdn.example/x.js" integrity="sha384-a"></script>', ["HH-PAGE-001"]),
    ('<link rel="stylesheet" href="http://cdn.example/x.css"><iframe src="http://x.example/"></iframe>', ["HH-PAGE-001"]),
    ('<img src="http://cdn.example/x.png"><video src="http://cdn.example/x.mp4"></video>', ["HH-PAGE-002"]),
    ('<img src="http://localhost:8000/x.png"><img src="https://cdn.example/x.png"><img src="/x.png">', []),
    ('<script src="https://cdn.example/a.js"></script><script src="/b.js"></script>', ["HH-PAGE-003"]),
    ('<script src="https://shop.example/a.js"></script><script src="https://cdn.example/b.js" integrity="sha384-x"></script>', []),
    ('<form action="http://shop.example/login"><input type="password"></form>', ["HH-PAGE-004"]),
    ('<form action="http://shop.example/search"><input name="q"></form>', ["HH-PAGE-005"]),
    ('<form action="/login"><input type="password"></form>', []),
    ('<meta name="generator" content="Hugo 0.121.0">', ["HH-LEAK-006"]),
    ('<meta name="generator" content="Hugo">', []),
])
def test_https_page_checks(html, expected):
    assert ids(html) == expected


def test_password_field_on_a_plain_http_page():
    assert ids('<form action="https://shop.example/login"><input type="password"></form>', "http://shop.example/") == ["HH-PAGE-004"]
    assert ids('<img src="http://cdn.example/x.png"><form action="/s"></form>', "http://shop.example/") == []


def test_upgrade_insecure_requests_fixes_mixed_content():
    html = '<script src="http://cdn.example/x.js" integrity="sha384-a"></script><img src="http://cdn.example/x.png">'
    assert ids(html, policies=[{"upgrade-insecure-requests": []}]) == []


def test_long_lists_are_shortened():
    html = "".join(f'<img src="http://cdn.example/{i}.png">' for i in range(5))
    assert check_page(page(html))[0]["message"] == ("Page loads images or media over plain HTTP (mixed content): "
                                                    "http://cdn.example/0.png, http://cdn.example/1.png, http://cdn.example/2.png "
                                                    "and 2 more")
