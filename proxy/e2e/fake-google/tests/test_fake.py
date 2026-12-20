"""The fake Google's self-test, straight to the fake with no proxy: the
token endpoint mints only for the world's root, the API hosts take only a
minted token, google-genai parses the canned Vertex answers, and a
resumable upload's continuation needs no token. Run it from this folder:

    uv run --locked python -m unittest discover -s tests -v
"""

import json
import ssl
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode

RECORD_KEYS = {"host", "method", "path", "kind", "authorized", "has_authorization", "status"}


class Fake:
    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="fake-google-")
        self.dir = Path(self._tmp.name)
        self.proc = subprocess.Popen([sys.executable, "-m", "fake_google", "--dir", str(self.dir)], stdout=subprocess.PIPE, text=True)
        self.ready = json.loads(self.proc.stdout.readline())
        self.world = json.loads(Path(self.ready["world"]).read_text())
        self.port = int(self.ready["address"].rsplit(":", 1)[1])
        self.tls = ssl.create_default_context(cafile=self.ready["ca_pem"])

    def records(self) -> list[dict]:
        path = Path(self.ready["requests"])
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def call(self, method: str, host: str, path: str, body: bytes = b"", headers: dict | None = None):
        conn = __import__("http.client").client.HTTPSConnection("127.0.0.1", self.port, context=self.tls)
        conn._server_hostname = host  # SNI and the leaf's name
        conn.request(method, path, body=body, headers={"Host": host, **(headers or {})})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), data

    def close(self):
        self.proc.terminate()
        self.proc.wait(10)
        self._tmp.cleanup()


def _patch_sni():
    # http.client sends SNI from the host it dials; point it at the Host.
    import http.client

    original = http.client.HTTPSConnection.connect

    def connect(self):
        name = getattr(self, "_server_hostname", None)
        if name is None:
            return original(self)
        import socket

        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=name)

    http.client.HTTPSConnection.connect = connect


_patch_sni()


class FakeGoogleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake = Fake()

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def mint(self) -> str:
        root = self.fake.world["root"]
        form = urlencode({"grant_type": "refresh_token", "client_id": root["client_id"], "client_secret": root["client_secret"], "refresh_token": root["refresh_token"]})
        status, _, body = self.fake.call("POST", "oauth2.googleapis.com", "/token", form.encode(), {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200)
        return json.loads(body)["access_token"]

    def test_token_endpoint_takes_only_the_root(self):
        form = urlencode({"grant_type": "refresh_token", "client_id": "scro", "client_secret": "scro", "refresh_token": "scro-gcp-x"})
        status, _, _ = self.fake.call("POST", "oauth2.googleapis.com", "/token", form.encode(), {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 400)
        self.assertEqual(self.fake.records()[-1]["kind"], "not-the-root")
        self.assertTrue(self.mint().startswith("ya29.fake-"))

    def test_vertex_answers_parse_with_google_genai(self):
        from google.genai import types

        token = self.mint()
        w = self.fake.world
        path = f"/v1beta1/projects/{w['project']}/locations/{w['location']}/publishers/google/models/{w['model']}:generateContent"
        status, _, body = self.fake.call("POST", "us-central1-aiplatform.googleapis.com", path, b"{}", {"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)
        resp = types.GenerateContentResponse.model_validate(json.loads(body))
        self.assertEqual(resp.text, w["reply_text"])
        status, _, _ = self.fake.call("POST", "us-central1-aiplatform.googleapis.com", path, b"{}", {"Authorization": "Bearer scro-gcp-x"})
        self.assertEqual(status, 401)
        for r in self.fake.records():
            self.assertEqual(set(r), RECORD_KEYS)

    def test_resumable_upload_and_public_read(self):
        token = self.mint()
        status, headers, _ = self.fake.call("POST", "storage.googleapis.com", "/upload/storage/v1/b/scro-e2e-data/o?uploadType=resumable", b'{"name":"up.txt"}',
                                            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        self.assertEqual(status, 200)
        location = {k.lower(): v for k, v in headers.items()}["location"]
        status, _, _ = self.fake.call("PUT", "storage.googleapis.com", location.split("storage.googleapis.com", 1)[1], b"abc")
        self.assertEqual(status, 200)
        self.assertEqual(self.fake.records()[-1]["kind"], "storage.session")
        status, _, body = self.fake.call("GET", "storage.googleapis.com", "/public-artifacts/tool.zip")
        self.assertEqual((status, body), (200, b"public bytes"))
        self.assertEqual([self.fake.records()[-1][k] for k in ("kind", "authorized", "has_authorization")], ["storage.public", False, False])
        status, _, _ = self.fake.call("GET", "storage.googleapis.com", "/storage/v1/b/scro-e2e-data/o/notes.txt?alt=media")
        self.assertEqual(status, 401)
        bearer = {"Authorization": f"Bearer {token}"}
        status, _, body = self.fake.call("GET", "storage.googleapis.com", "/storage/v1/b/scro-e2e-data/o/notes.txt", headers=bearer)
        self.assertEqual(status, 200)
        media = json.loads(body)["mediaLink"].split("storage.googleapis.com", 1)[1]
        status, _, body = self.fake.call("GET", "storage.googleapis.com", media, headers=bearer)
        self.assertEqual((status, body, self.fake.records()[-1]["kind"]), (200, b"private notes", "storage.objects.media"))


if __name__ == "__main__":
    unittest.main()
