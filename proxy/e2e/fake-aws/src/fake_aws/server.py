"""The HTTPS listener: one address for every host of hosts.HOSTS, told apart
by the Host header. Each request is recorded to requests.jsonl before the
fake answers it, so a client that has its answer can read its record."""

import datetime
import json
import ssl
import subprocess
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import answers
from .hosts import HOSTS, row_for
from .verify import credential_key, verify

MAX_BODY = 64 << 20


def make_certificates(directory: Path) -> tuple[Path, Path, Path]:
    """A throwaway CA and one leaf for every host, made with openssl as
    gate/e2e/src/fake-github/certs.ts makes the fake GitHub's."""
    ca, ca_key = directory / "upstream-ca.pem", directory / "upstream-ca.key"
    cert, key = directory / "fake-aws.pem", directory / "fake-aws.key"
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1"]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(directory)}

    def openssl(*args: str) -> None:
        subprocess.run(["openssl", "req", "-x509", *ec, *args], env=env, check=True, capture_output=True)

    openssl("-subj", "/CN=fake-aws-ca", "-keyout", str(ca_key), "-out", str(ca))
    openssl(
        "-subj", "/CN=iam.amazonaws.com",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "subjectAltName=" + ",".join(f"DNS:{h}" for h in HOSTS),
        "-CA", str(ca), "-CAkey", str(ca_key), "-keyout", str(key), "-out", str(cert),
    )  # fmt: skip
    return ca, cert, key


class Recorder:
    """Appends one JSON line per request: host, method, path (encoded, no
    query), operation, verified, reason, status. Never a header value or a body."""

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
        # The handshake runs in the request's thread (Handler.setup), not here.
        return self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        pass  # a client that drops the connection or fails the handshake


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def setup(self):
        self.request.settimeout(self.timeout)
        self.request.do_handshake()
        super().setup()

    def log_message(self, format, *args):
        pass  # request lines hold query strings; requests.jsonl is the log

    def do_GET(self):
        self._serve()

    do_PUT = do_POST = do_DELETE = do_HEAD = do_GET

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
        rid = str(uuid.uuid4())
        head = self.command == "HEAD"
        path, _, query = self.path.partition("?")
        found = row_for(self.headers.get("host", ""))
        if found is None:
            self._send(answers.Reply(421, {"content-type": "text/plain"}, b"the fake AWS does not serve this host\n"), head)
            server.recorder.write(
                {"host": self.headers.get("host", ""), "method": self.command, "path": path,
                 "operation": None, "verified": False, "reason": "host", "account": None, "status": 421}
            )  # fmt: skip
            return
        host, row = found
        first = {k.lower(): v for k, v in reversed(self.headers.items())}
        call = answers.identify(row, self.command, path, query, first, body)
        reason = verify(
            method=self.command,
            host=host,
            target=self.path,
            headers=list(self.headers.items()),
            body=body,
            signing_name=row.signing_name,
            region=row.region,
            s3=row.protocol == "rest-xml",
            keys=server.world.keys(),
            now=datetime.datetime.now(datetime.timezone.utc),
        )
        account = None if reason is not None else server.world.account_of(credential_key(self.headers["authorization"]) or "")
        if reason is not None:
            reply = answers.rejection(row, reason, rid, head)
        else:
            try:
                reply = server.world.answer(row, call, first, body, rid, account)
            except answers.AwsError as e:
                reply = answers.error(row, e.status, e.code, e.message, rid, head)
            except answers.NotCanned:
                reply = answers.not_canned(row, call.operation, rid, head)
        reply.headers.update(answers.request_id_headers(row, rid))
        server.recorder.write(
            {
                "host": host,
                "method": self.command,
                "path": path,
                "operation": f"{row.service_model}:{call.operation}" if call.operation else None,
                "verified": reason is None,
                "reason": reason,
                "account": account,
                "status": reply.status,
            }
        )
        self._send(reply, head)

    def _send(self, reply: answers.Reply, head: bool):
        self.send_response(reply.status)
        for name, value in reply.headers.items():
            if name != "content-length":
                self.send_header(name, value)
        self.send_header("content-length", reply.headers.get("content-length", str(len(reply.body))))
        self.end_headers()
        if not head:
            self.wfile.write(reply.body)
