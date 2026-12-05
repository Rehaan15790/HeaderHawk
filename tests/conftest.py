import base64
import socket
import ssl
import threading
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import trustme

from headerhawk import net
from headerhawk.checks import eol

CLEARED_ENV = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NO_COLOR"]
FAKE_RELEASES = {
    "php": [{"name": "8.4", "isEol": False, "eolFrom": "2028-12-31", "latest": {"name": "8.4.1"}},
            {"name": "5.6", "isEol": True, "eolFrom": "2018-12-31", "latest": {"name": "5.6.40"}}],
    "nginx": [{"name": "1.31", "isEol": False, "eolFrom": None, "latest": {"name": "1.31.2"}},
              {"name": "1.24", "isEol": True, "eolFrom": "2024-04-23", "latest": {"name": "1.24.0"}}],
    "openssl": [{"name": "3.5", "isEol": False, "eolFrom": "2030-04-08", "latest": {"name": "3.5.10"}},
                {"name": "1.0.2", "isEol": True, "eolFrom": "2019-12-31", "latest": {"name": "1.0.2u"}}],
}
RFC2409_GROUP2 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B"
    "302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6"
    "49286651ECE65381FFFFFFFFFFFFFFFF", 16)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for name in CLEARED_ENV:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(eol, "fetch_releases", lambda slug: FAKE_RELEASES.get(slug, []))
    monkeypatch.setattr(eol, "_cache", {})
    yield
    net.throttle.set_rate(0)


def make_handler(status, headers, body=b"ok"):
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "TestServer", ""

        def do_GET(self):
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


def site_handler(pages, headers=()):
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "TestServer", ""

        def do_GET(self):
            page = pages.get(self.path)
            if isinstance(page, tuple):
                self.send_response(page[0])
                self.send_header("Location", page[1])
                self.end_headers()
                return
            self.send_response(200 if page is not None else 404)
            self.send_header("Content-Type", "text/plain" if self.path.endswith(".txt") else "text/html; charset=utf-8")
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write((page or "not found").encode())

        def log_message(self, *args):
            pass

    return Handler


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


@pytest.fixture
def serve():
    servers = []

    def start(handler=None, status=200, headers=(), tls=None):
        server = QuietServer(("127.0.0.1", 0), handler or make_handler(status, headers))
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_port

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="session")
def ca():
    return trustme.CA()


@pytest.fixture
def trust(ca, tmp_path, monkeypatch):
    path = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(str(path))
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(path))


def der_length(size):
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([size]) if size < 128 else bytes([0x80 | len(raw)]) + raw


def der_int(value):
    data = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return b"\x02" + der_length(len(data)) + data


@pytest.fixture(scope="session")
def dh1024(tmp_path_factory):
    body = der_int(RFC2409_GROUP2) + der_int(2)
    der = b"\x30" + der_length(len(body)) + body
    path = tmp_path_factory.mktemp("dh") / "dh1024.pem"
    path.write_text(f"-----BEGIN DH PARAMETERS-----\n{base64.encodebytes(der).decode()}-----END DH PARAMETERS-----\n")
    return str(path)


@pytest.fixture
def tls_context(ca):
    def make(minimum="TLSv1_2", maximum="TLSv1_3", names=("localhost", "127.0.0.1"), not_after=None,
             ciphers="DEFAULT", key_type=None, dh=None, alpn=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ca.issue_cert(*names, not_after=not_after, key_type=key_type or trustme.KeyType.ECDSA).configure_cert(ctx)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = getattr(ssl.TLSVersion, minimum)
            ctx.maximum_version = getattr(ssl.TLSVersion, maximum)
        ctx.set_ciphers(f"{ciphers}:@SECLEVEL=0")
        if dh:
            ctx.load_dh_params(dh)
        if alpn:
            ctx.set_alpn_protocols(alpn)
        return ctx

    return make


@pytest.fixture
def tls_server(tls_context):
    sockets = []

    def start(*args, **kwargs):
        ctx = tls_context(*args, **kwargs)
        sock = socket.create_server(("127.0.0.1", 0))
        sockets.append(sock)

        def accept_forever():
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except OSError:
                    pass

        threading.Thread(target=accept_forever, daemon=True).start()
        return sock.getsockname()[1]

    yield start
    for sock in sockets:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()
