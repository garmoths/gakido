"""Local HTTP(S) servers and a CONNECT proxy for end-to-end tests."""

from __future__ import annotations

import json
import select
import shutil
import socket
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import BaseRequestHandler

import pytest


class EchoHandler(BaseHTTPRequestHandler):
    """Answer every request with a JSON description of it."""

    protocol_version = "HTTP/1.1"

    def _reply(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        path = self.path.split("?")[0]
        if path.endswith("/slow"):
            time.sleep(1.5)
        payload = json.dumps(
            {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body.decode("latin-1"),
                "client": self.client_address[1],
            }
        ).encode()
        try:
            self.send_response(404 if path.endswith("/missing") else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "sid=abc=1; Path=/; HttpOnly")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        except OSError:
            pass  # the client gave up

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _reply

    def log_message(self, *args) -> None:
        pass


def relay(a: socket.socket, b: socket.socket) -> None:
    """Copy data both ways until one side closes or nothing happens for 5 s."""
    while True:
        for sock in select.select([a, b], [], [], 5)[0] or [None]:
            data = sock.recv(65536) if sock else b""
            if not data:
                return
            (b if sock is a else a).sendall(data)


class SocksHandler(BaseRequestHandler):
    """SOCKS5 proxy without authentication that records its targets."""

    def handle(self) -> None:
        sock = self.request
        _, count = self._read(2)
        self._read(count)
        sock.sendall(b"\x05\x00")
        kind = self._read(4)[3]
        if kind == 1:
            host = socket.inet_ntoa(self._read(4))
        else:
            host = self._read(self._read(1)[0]).decode()
        port = int.from_bytes(self._read(2), "big")
        self.server.seen.append((host, port))  # ty: ignore[unresolved-attribute]
        with socket.create_connection((host, port), 5) as upstream:
            sock.sendall(b"\x05\x00\x00\x01" + bytes(6))
            relay(sock, upstream)

    def _read(self, count: int) -> bytes:
        return self.request.recv(count, socket.MSG_WAITALL)


class ProxyHandler(BaseHTTPRequestHandler):
    """HTTP proxy that wants alice:p@ss and records what it was asked."""

    protocol_version = "HTTP/1.1"

    def _authorized(self) -> bool:
        self.server.seen.append((self.command, self.path))  # ty: ignore[unresolved-attribute]
        # alice:p@ss
        if self.headers.get("Proxy-Authorization") == "Basic YWxpY2U6cEBzcw==":
            return True
        self.send_response(407)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def do_CONNECT(self) -> None:
        if not self._authorized():
            return
        host, port = self.path.rsplit(":", 1)
        with socket.create_connection((host, int(port)), 5) as upstream:
            self.send_response(200, "Connection established")
            self.end_headers()
            relay(self.connection, upstream)
            self.close_connection = True

    def do_GET(self) -> None:
        if not self._authorized():
            return
        body = b"via proxy"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@contextmanager
def serve(handler, tls: ssl.SSLContext | None = None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    server.seen = []  # ty: ignore[unresolved-attribute]
    server.handle_error = lambda *args: None  # failed handshakes are expected
    if tls:
        # Handshake in the handler thread, not while accepting.
        server.socket = tls.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def make_certificate(directory: Path) -> tuple[str, str]:
    """Create a self-signed certificate for localhost and return its paths."""
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl is not installed")
    cert, key = directory / "cert.pem", directory / "key.pem"
    config = directory / "openssl.cnf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
        "[dn]\nCN=localhost\n"
        "[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=critical,CA:TRUE\n"
    )
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-config", str(config), "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )  # fmt: skip
    return str(cert), str(key)
