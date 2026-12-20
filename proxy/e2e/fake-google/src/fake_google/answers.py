"""What the fake answers: the token endpoint, Vertex AI inference, Cloud
Storage objects with resumable uploads, an IAM key create and a Resource
Manager IAM policy. Each answer is a Reply; the server records it."""

import json
import re
import threading
import uuid
from dataclasses import dataclass, field
from urllib.parse import parse_qs, quote, unquote

from . import hosts


@dataclass
class Reply:
    status: int
    headers: dict = field(default_factory=dict)
    body: bytes = b""


def json_reply(status: int, obj, extra: dict | None = None) -> Reply:
    return Reply(status, {"content-type": "application/json; charset=UTF-8", **(extra or {})}, json.dumps(obj).encode())


def google_error(status: int, message: str, name: str) -> Reply:
    return json_reply(status, {"error": {"code": status, "message": message, "status": name}})


class World:
    """The fake's state: the root, the tokens it minted, objects and sessions."""

    def __init__(self, data: dict):
        self.data = data
        self.root = data["root"]
        self.objects: dict[str, bytes] = {k: v.encode() for k, v in data["objects"].items()}
        self.tokens: list[str] = []
        self.sessions: dict[str, str] = {}
        self.lock = threading.Lock()

    # ---- the token endpoint: the proxy process's exchange, never the agent's
    def token(self, body: bytes) -> tuple[Reply, str]:
        form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
        if form.get("grant_type") != "refresh_token":
            return json_reply(400, {"error": "unsupported_grant_type"}), "grant"
        if form.get("refresh_token") != self.root["refresh_token"] or form.get("client_secret") != self.root["client_secret"] or form.get("client_id") != self.root["client_id"]:
            # A placeholder here means the proxy forwarded the agent's refresh.
            return json_reply(400, {"error": "invalid_grant"}), "not-the-root"
        with self.lock:
            token = f"ya29.fake-{len(self.tokens) + 1}"
            self.tokens.append(token)
        return json_reply(200, {"access_token": token, "expires_in": 3599, "token_type": "Bearer"}), "minted"

    def authorized(self, header: str | None) -> bool:
        if header is None or not header.startswith("Bearer "):
            return False
        with self.lock:
            return header[len("Bearer "):] in self.tokens

    # ---- the API hosts
    def answer(self, host: str, method: str, path: str, query: str, headers: dict, body: bytes) -> tuple[Reply, str]:
        q = {k: v[0] for k, v in parse_qs(query).items()}
        if host == hosts.STORAGE:
            return self.storage(method, path, q, headers, body)
        auth = self.authorized(headers.get("authorization"))
        if not auth:
            return google_error(401, "Request had invalid authentication credentials.", "UNAUTHENTICATED"), "unauthenticated"
        if host in hosts.VERTEX:
            return self.vertex(method, path, q, body)
        if host == hosts.IAM:
            m = re.fullmatch(r"/v1/projects/([^/]+)/serviceAccounts/([^/]+)/keys", path)
            if method == "POST" and m:
                return json_reply(200, {"name": f"projects/{m[1]}/serviceAccounts/{m[2]}/keys/k1", "privateKeyData": self.data["private_key_data"]}), "iam.keys.create"
            if method == "GET" and re.fullmatch(r"/v1/projects/[^/]+/serviceAccounts", path):
                return json_reply(200, {"accounts": [{"email": f"agent@{self.data['project']}.iam.gserviceaccount.com"}]}), "iam.serviceAccounts.list"
        if host == hosts.CRM:
            m = re.fullmatch(r"/v1/projects/([^/:]+):(getIamPolicy|setIamPolicy)", path)
            if method == "POST" and m:
                policy = {"bindings": [{"role": "roles/owner", "members": ["user:person@example.com"]}], "etag": "BwE="}
                if m[2] == "setIamPolicy":
                    policy = json.loads(body or b"{}").get("policy", policy)
                return json_reply(200, policy), f"crm.{m[2]}"
        return google_error(404, "not canned", "NOT_FOUND"), "not-canned"

    def vertex(self, method: str, path: str, q: dict, body: bytes) -> tuple[Reply, str]:
        m = re.fullmatch(r"/v1(?:beta1)?/projects/[^/]+/locations/[^/]+/publishers/(google|anthropic)/models/([^/:]+):(\w+)", path)
        if method != "POST" or not m:
            return google_error(404, "not canned", "NOT_FOUND"), "not-canned"
        publisher, verb = m[1], m[3]
        text = self.data["reply_text"]
        candidate = {"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": "STOP"}
        usage = {"promptTokenCount": 3, "candidatesTokenCount": 6, "totalTokenCount": 9}
        if publisher == "google" and verb == "generateContent":
            return json_reply(200, {"candidates": [candidate], "usageMetadata": usage, "modelVersion": m[2]}), "vertex.generateContent"
        if publisher == "google" and verb == "streamGenerateContent":
            events = [{"candidates": [{"content": {"role": "model", "parts": [{"text": w + " "}]}}]} for w in text.split()]
            events[-1]["candidates"][0]["finishReason"] = "STOP"
            events[-1]["usageMetadata"] = usage
            sse = "".join(f"data: {json.dumps(e)}\r\n\r\n" for e in events).encode()
            return Reply(200, {"content-type": "text/event-stream"}, sse), "vertex.streamGenerateContent"
        if publisher == "google" and verb == "countTokens":
            return json_reply(200, {"totalTokens": 3}), "vertex.countTokens"
        if publisher == "anthropic" and verb == "rawPredict":
            msg = {"id": "msg_e2e", "type": "message", "role": "assistant", "model": m[2], "content": [{"type": "text", "text": text}],
                   "stop_reason": "end_turn", "usage": {"input_tokens": 3, "output_tokens": 6}}
            return json_reply(200, msg), "vertex.rawPredict"
        return google_error(404, "not canned", "NOT_FOUND"), "not-canned"

    def storage(self, method: str, path: str, q: dict, headers: dict, body: bytes) -> tuple[Reply, str]:
        auth = self.authorized(headers.get("authorization"))
        # Anonymous XML-style read of a public object.
        m = re.fullmatch(r"/([^/]+)/(.+)", path)
        if method == "GET" and m and not path.startswith(("/storage/", "/upload/", "/download/", "/resumable/")):
            key = f"{m[1]}/{unquote(m[2])}"
            if m[1] in self.data["public_buckets"] and key in self.objects:
                return Reply(200, {"content-type": "application/octet-stream"}, self.objects[key]), "storage.public"
            return Reply(403, {"content-type": "application/xml"}, b"<Error><Code>AccessDenied</Code></Error>"), "storage.public-denied"
        # A resumable upload's continuation authorizes itself by upload_id.
        m = re.fullmatch(r"/(?:resumable/)?upload/storage/v1/b/([^/]+)/o", path)
        if m and "upload_id" in q:
            with self.lock:
                name = self.sessions.pop(q["upload_id"], None)
            if name is None:
                return google_error(404, "no such upload", "NOT_FOUND"), "storage.session-unknown"
            self.objects[f"{m[1]}/{name}"] = body
            return json_reply(200, {"bucket": m[1], "name": name, "size": str(len(body))}), "storage.session"
        if not auth:
            return google_error(401, "Request had invalid authentication credentials.", "UNAUTHENTICATED"), "unauthenticated"
        if m and method == "POST":
            if q.get("uploadType") == "resumable":
                meta = json.loads(body or b"{}")
                name = meta.get("name") or q.get("name", "")
                sid = uuid.uuid4().hex
                with self.lock:
                    self.sessions[sid] = name
                loc = f"https://{hosts.STORAGE}{path}?uploadType=resumable&upload_id={sid}"
                return Reply(200, {"location": loc, "x-guploader-uploadid": sid}), "storage.resumable-start"
            name = q.get("name", "")
            self.objects[f"{m[1]}/{name}"] = body
            return json_reply(200, {"bucket": m[1], "name": name, "size": str(len(body))}), "storage.objects.insert"
        m = re.fullmatch(r"/(?:download/)?storage/v1/b/([^/]+)/o/([^/]+)", path)
        if m and method == "GET":
            key = f"{m[1]}/{unquote(m[2])}"
            if key not in self.objects:
                return google_error(404, "No such object", "NOT_FOUND"), "storage.objects.get"
            if q.get("alt") == "media":
                return Reply(200, {"content-type": "application/octet-stream"}, self.objects[key]), "storage.objects.media"
            # gcloud storage downloads from mediaLink.
            media = f"https://{hosts.STORAGE}/download/storage/v1/b/{m[1]}/o/{quote(unquote(m[2]), safe='')}?generation=1&alt=media"
            meta = {"bucket": m[1], "name": unquote(m[2]), "size": str(len(self.objects[key])), "generation": "1", "metageneration": "1", "mediaLink": media}
            return json_reply(200, meta), "storage.objects.get"
        m = re.fullmatch(r"/storage/v1/b/([^/]+)/o", path)
        if m and method == "GET":
            items = [{"bucket": m[1], "name": k.split("/", 1)[1]} for k in self.objects if k.startswith(m[1] + "/")]
            return json_reply(200, {"kind": "storage#objects", "items": items}), "storage.objects.list"
        return google_error(404, "not canned", "NOT_FOUND"), "not-canned"
