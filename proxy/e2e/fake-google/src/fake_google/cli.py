"""fake-google --dir DIR: start the fake Google and print its ready line."""

import argparse
import json
import os
import signal
import ssl
import sys
from importlib import resources
from pathlib import Path

from . import answers
from .hosts import HOSTS
from .server import Recorder, Server, make_certificates


def world_path() -> Path:
    return Path(str(resources.files("fake_google") / "world.json"))


def main() -> None:
    parser = argparse.ArgumentParser(prog="fake-google", description="Serve the fake Google over HTTPS on loopback.")
    parser.add_argument("--dir", required=True, type=Path, help="scratch directory for the certificates, requests.jsonl and ready.json")
    parser.add_argument("--port", type=int, default=0, help="loopback port; 0 picks a free one")
    args = parser.parse_args()

    directory = args.dir.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    ca, cert, key = make_certificates(directory)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.set_alpn_protocols(["http/1.1"])
    tls.load_cert_chain(cert, key)

    world = answers.World(json.loads(world_path().read_text()))
    requests = directory / "requests.jsonl"
    server = Server(("127.0.0.1", args.port), tls, world, Recorder(requests))
    address = f"127.0.0.1:{server.server_address[1]}"
    ready = {
        "address": address,
        "ca_pem": str(ca),
        "hosts": list(HOSTS),
        "test_upstream": ",".join(f"{h}={address}" for h in HOSTS),
        "requests": str(requests),
        "world": str(world_path()),
    }
    line = json.dumps(ready)
    tmp = directory / "ready.json.tmp"
    tmp.write_text(line + "\n")
    os.replace(tmp, directory / "ready.json")
    print(line, flush=True)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
