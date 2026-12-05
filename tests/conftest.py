import socket
import ssl
import threading
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import trustme

CLEARED_ENV = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in CLEARED_ENV:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)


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


@pytest.fixture
def tls_context(ca):
    def make(minimum="TLSv1_2", maximum="TLSv1_3", names=("localhost", "127.0.0.1"), not_after=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ca.issue_cert(*names, not_after=not_after).configure_cert(ctx)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = getattr(ssl.TLSVersion, minimum)
            ctx.maximum_version = getattr(ssl.TLSVersion, maximum)
        ctx.set_ciphers("ALL:@SECLEVEL=0")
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
