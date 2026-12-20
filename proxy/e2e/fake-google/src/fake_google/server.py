"""The HTTPS listener: one address for every host of hosts.HOSTS, told apart
by the Host header. Each request is recorded to requests.jsonl before the
fake answers it."""

import json
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import answers, hosts

MAX_BODY = 64 << 20


def make_certificates(directory: Path) -> tuple[Path, Path, Path]:
    """A throwaway CA and one leaf for every host, made with openssl as the
    fake AWS makes its own."""
    ca, ca_key = directory / "upstream-ca.pem", directory / "upstream-ca.key"
    cert, key = directory / "fake-google.pem", directory / "fake-google.key"
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1"]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(directory)}

    def openssl(*args: str) -> None:
        subprocess.run(["openssl", "req", "-x509", *ec, *args], env=env, check=True, capture_output=True)

    # Python 3.13's strict verification needs the CA's key usage.
    openssl(
        "-subj", "/CN=fake-google-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", str(ca_key), "-out", str(ca),
    )  # fmt: skip
    openssl(
        "-subj", "/CN=aiplatform.googleapis.com",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature",
        "-addext", "extendedKeyUsage=serverAuth",
        "-addext", "subjectAltName=" + ",".join(f"DNS:{h}" for h in hosts.HOSTS),
        "-CA", str(ca), "-CAkey", str(ca_key), "-keyout", str(key), "-out", str(cert),
    )  # fmt: skip
    return ca, cert, key


class Recorder:
    """Appends one JSON line per request: host, method, path (no query),
    kind, authorized, has_authorization, status. Never a header value or a
    body."""

    def __init__(self, path: Path):
        self._file = path.open("a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, record: dict) -> None:
        with self._lock:
            self._file.write(json.dumps(record) + "\n")
            self._file.flush()


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, tls: ssl.SSLContext, world: answers.World, recorder: Recorder):
        super().__init__(address, Handler)
        self.tls, self.world, self.recorder = tls, world, recorder

    def get_request(self):
        sock, addr = self.socket.accept()
        return self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def setup(self):
        self.request.settimeout(self.timeout)
        self.request.do_handshake()
        super().setup()

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self._serve()

    do_PUT = do_POST = do_DELETE = do_HEAD = do_PATCH = do_GET

    def _body(self) -> bytes:
        if self.headers.get("transfer-encoding", "").lower() == "chunked":
            chunks = []
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip(), 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return b"".join(chunks)
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
        length = int(self.headers.get("content-length") or 0)
        if length > MAX_BODY:
            raise ValueError("body too large")
        return self.rfile.read(length)

    def _serve(self):
        server: Server = self.server
        body = self._body()
        path, _, query = self.path.partition("?")
        host = hosts.host_of(self.headers.get("host", ""))
        headers = {k.lower(): v for k, v in reversed(self.headers.items())}
        if host is None:
            reply, kind = answers.Reply(421, {"content-type": "text/plain"}, b"the fake Google does not serve this host\n"), "host"
        elif host == hosts.TOKEN:
            if self.command == "POST" and path == "/token":
                reply, kind = server.world.token(body)
            else:
                reply, kind = answers.json_reply(404, {"error": "not_found"}), "token-other"
        else:
            reply, kind = server.world.answer(host, self.command, path, query, headers, body)
        server.recorder.write(
            {
                "host": host or self.headers.get("host", ""),
                "method": self.command,
                "path": path,
                "kind": kind,
                "authorized": server.world.authorized(headers.get("authorization")),
                "has_authorization": "authorization" in headers,
                "status": reply.status,
            }
        )
        self.send_response(reply.status)
        for name, value in reply.headers.items():
            self.send_header(name, value)
        self.send_header("content-length", str(len(reply.body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(reply.body)
