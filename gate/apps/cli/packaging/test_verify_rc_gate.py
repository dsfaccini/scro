"""Tests for the API-only verify-rc-gate job embedded in release workflows."""

import json
import re
import textwrap
import threading
import types
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
CLI_WORKFLOW = REPO_ROOT / ".github/workflows/cli-release.yml"
IMAGES_WORKFLOW = REPO_ROOT / ".github/workflows/images-release.yml"

TARGET_SHA = "a" * 40
OTHER_SHA = "b" * 40
TAG_OBJ_SHA = "c" * 40
RC_TAG_OBJ_SHA = "d" * 40
HEX_64 = "0" * 64
REPO = "dsfaccini/scro"

CLI_JOBS = (
    "npm",
    "pypi",
    "github-release",
    "registry (linux-x64)",
    "registry (linux-arm64)",
    "registry (darwin-arm64)",
    "registry (darwin-x64)",
)
IMAGE_JOBS = ("publish (proxy)", "publish (gate)", "deploy-bundle")
LEGACY_CLI_JOBS = (
    "npm",
    "pypi",
    "github-release",
    "registry (linux-x64, ubuntu-latest)",
    "registry (linux-arm64, ubuntu-24.04-arm)",
    "registry (darwin-arm64, macos-15)",
    "registry (darwin-x64, macos-15-intel)",
)


def extract_gate_job(workflow_text: str) -> str:
    match = re.search(r"^  verify-rc-gate:\n(.*?)(?=^  [a-z0-9_-]+:|\Z)", workflow_text, re.MULTILINE | re.DOTALL)
    if not match:
        raise AssertionError("verify-rc-gate job not found")
    return match.group(1)


def extract_gate_script(workflow_path: Path) -> str:
    job = extract_gate_job(workflow_path.read_text(encoding="utf-8"))
    match = re.search(r"python3 -B - <<'PY'\n(.*?)\n          PY\n", job, re.DOTALL)
    if not match:
        raise AssertionError(f"inline Python script not found in {workflow_path}")
    return textwrap.dedent(match.group(1))


def load_gate_module(workflow_path: Path) -> types.ModuleType:
    module = types.ModuleType("verify_rc_gate")
    exec(compile(extract_gate_script(workflow_path), str(workflow_path), "exec"), module.__dict__)
    return module


def make_fixture(rc_tag: str = "v0.12.2-rc.1", target_sha: str = TARGET_SHA) -> dict[str, object]:
    return {
        f"/repos/{REPO}/git/ref/tags/v0.12.2": {"object": {"type": "commit", "sha": target_sha}},
        f"/repos/{REPO}/git/ref/tags/{rc_tag}": {"object": {"type": "commit", "sha": target_sha}},
        f"/repos/{REPO}/git/matching-refs/tags/v0.12.2-rc.": [
            {"ref": f"refs/tags/{rc_tag}", "object": {"type": "commit", "sha": target_sha}},
        ],
        f"/repos/{REPO}/releases/tags/{rc_tag}": {
            "tag_name": rc_tag,
            "draft": False,
            "prerelease": True,
        },
        f"/repos/{REPO}/actions/workflows/cli-release.yml/runs?head_sha={target_sha}&event=push&per_page=100": {
            "workflow_runs": [
                {
                    "id": 101,
                    "event": "push",
                    "head_sha": target_sha,
                    "head_branch": rc_tag,
                    "status": "completed",
                    "conclusion": "success",
                }
            ]
        },
        f"/repos/{REPO}/actions/runs/101/jobs?filter=latest&per_page=100": {
            "jobs": [{"name": name, "status": "completed", "conclusion": "success"} for name in CLI_JOBS]
        },
        f"/repos/{REPO}/actions/workflows/images-release.yml/runs?head_sha={target_sha}&event=push&per_page=100": {
            "workflow_runs": [
                {
                    "id": 202,
                    "event": "push",
                    "head_sha": target_sha,
                    "head_branch": rc_tag,
                    "status": "completed",
                    "conclusion": "success",
                }
            ]
        },
        f"/repos/{REPO}/actions/runs/202/jobs?filter=latest&per_page=100": {
            "jobs": [{"name": name, "status": "completed", "conclusion": "success"} for name in IMAGE_JOBS]
        },
        f"/repos/{REPO}/commits/{target_sha}/check-runs?check_name=rc-staging-smoke&per_page=100": {
            "check_runs": []
        },
        f"/repos/{REPO}/commits/{target_sha}/statuses?per_page=100": [
            {
                "id": 10,
                "context": "scro/rc-staging-smoke",
                "state": "success",
                "creator": {"login": "dsfaccini"},
                "description": f"rc={rc_tag} run=20261221-abc sha256={HEX_64}",
                "created_at": "2026-12-21T12:00:00Z",
            }
        ],
    }


def make_env(event_name: str = "push", ref: str = "refs/tags/v0.12.2", sha: str = TARGET_SHA) -> dict[str, str]:
    ref_name = ref[len("refs/tags/"):] if ref.startswith("refs/tags/") else ref
    return {
        "GITHUB_EVENT_NAME": event_name,
        "GITHUB_REF": ref,
        "GITHUB_REF_NAME": ref_name,
        "GITHUB_SHA": sha,
        "GITHUB_REPOSITORY": REPO,
        "RC_STAGING_STATUS_CREATORS": "dsfaccini",
    }


def fake_getter(routes: dict[str, object]):
    def get_json(path: str, allow_404: bool = False):
        if path in routes:
            return routes[path], None
        if allow_404:
            return None, None
        raise AssertionError(f"unexpected route: {path}")

    return get_json


class VerifyRcGateWorkflowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = load_gate_module(CLI_WORKFLOW)

    def test_workflows_share_identical_script_and_invariants(self) -> None:
        cli_text = CLI_WORKFLOW.read_text(encoding="utf-8")
        images_text = IMAGES_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(extract_gate_script(CLI_WORKFLOW), extract_gate_script(IMAGES_WORKFLOW))

        for path, text in ((CLI_WORKFLOW, cli_text), (IMAGES_WORKFLOW, images_text)):
            with self.subTest(workflow=path.name):
                gate_job = extract_gate_job(text)
                self.assertNotIn("actions/checkout", gate_job)
                self.assertIn("contents: read", gate_job)
                self.assertIn("actions: read", gate_job)
                self.assertIn("statuses: read", gate_job)
                self.assertIn("checks: read", gate_job)
                self.assertIn("- 'v[0-9]+.[0-9]+.[0-9]+'", text)
                self.assertIn("- 'v[0-9]+.[0-9]+.[0-9]+-rc.[0-9]+'", text)
                self.assertIn("environment: release-stable", text)
                self.assertIn("needs.verify-rc-gate.outputs.is_rc == 'true' || needs.approve-stable.result == 'success'", text)

        self.assertIn("environment: npm", cli_text)
        self.assertIn("environment: pypi", cli_text)
        self.assertIn('npm publish --tag "$tag" "./npm/$platform.tgz"', cli_text)
        self.assertIn('npm publish --tag "$tag" ./npm/main.tgz', cli_text)
        self.assertIn("--prerelease --latest=false", cli_text)
        self.assertIn("pypi_version=\"${VERSION/-rc./rc}\"", cli_text)

        self.assertIn("latest=false", images_text)
        self.assertIn("type=semver,pattern={{major}}.{{minor}},enable=${{ needs.verify-rc-gate.outputs.is_rc != 'true' }}", images_text)
        self.assertIn("type=raw,value=latest,enable=${{ needs.verify-rc-gate.outputs.is_rc != 'true' }}", images_text)
        self.assertIn("type=raw,value=rc,enable=${{ needs.verify-rc-gate.outputs.is_rc == 'true' }}", images_text)
        self.assertIn("name: install (${{ matrix.platform }})", cli_text)
        self.assertIn("name: registry (${{ matrix.platform }})", cli_text)
        self.assertIn("name: publish (${{ matrix.image }})", images_text)

    def test_non_tag_push_and_dispatch_pass_without_api(self) -> None:
        def boom(path: str, allow_404: bool = False):
            raise AssertionError(f"should not call API: {path}")

        for event, ref in (("push", "refs/heads/main"), ("workflow_dispatch", "refs/heads/main"), ("workflow_dispatch", "refs/tags/v0.12.2")):
            with self.subTest(event=event, ref=ref):
                out = self.mod.verify(make_env(event, ref), boom)
                self.assertEqual(out["is_rc"], "false")
                self.assertEqual(out["version"], "")

    def test_invalid_tag_grammar_rejected(self) -> None:
        for tag in ("v0.12.2-rc.0", "v0.12.2-rc.01", "v0.12.2-alpha.1", "v0.12.2-rc", "0.12.2"):
            with self.subTest(tag=tag):
                with self.assertRaises(SystemExit):
                    self.mod.verify(make_env("push", f"refs/tags/{tag}"), fake_getter({}))

    def test_rc_tag_bypasses_stable_gate(self) -> None:
        routes = {f"/repos/{REPO}/git/ref/tags/v0.12.2-rc.1": {"object": {"type": "commit", "sha": TARGET_SHA}}}
        out = self.mod.verify(make_env("push", "refs/tags/v0.12.2-rc.1"), fake_getter(routes))
        self.assertEqual(
            out,
            {
                "is_rc": "true",
                "version": "0.12.2-rc.1",
                "pypi_version": "0.12.2rc1",
                "target_sha": TARGET_SHA,
                "rc_tag": "",
            },
        )

    def test_valid_full_promotion_with_bound_status(self) -> None:
        out = self.mod.verify(make_env(), fake_getter(make_fixture()))
        self.assertEqual(
            out,
            {
                "is_rc": "false",
                "version": "0.12.2",
                "pypi_version": "0.12.2",
                "target_sha": TARGET_SHA,
                "rc_tag": "v0.12.2-rc.1",
            },
        )

    def test_annotated_tag_peeling(self) -> None:
        routes = make_fixture()
        routes[f"/repos/{REPO}/git/ref/tags/v0.12.2"] = {"object": {"type": "tag", "sha": TAG_OBJ_SHA}}
        routes[f"/repos/{REPO}/git/tags/{TAG_OBJ_SHA}"] = {"object": {"type": "commit", "sha": TARGET_SHA}}
        routes[f"/repos/{REPO}/git/matching-refs/tags/v0.12.2-rc."] = [
            {"ref": "refs/tags/v0.12.2-rc.1", "object": {"type": "tag", "sha": RC_TAG_OBJ_SHA}},
        ]
        routes[f"/repos/{REPO}/git/tags/{RC_TAG_OBJ_SHA}"] = {"object": {"type": "commit", "sha": TARGET_SHA}}
        out = self.mod.verify(make_env(), fake_getter(routes))
        self.assertEqual(out["rc_tag"], "v0.12.2-rc.1")

    def test_moved_tag_mismatch_rejected(self) -> None:
        routes = make_fixture()
        routes[f"/repos/{REPO}/git/ref/tags/v0.12.2"] = {"object": {"type": "commit", "sha": OTHER_SHA}}
        with self.assertRaises(SystemExit):
            self.mod.verify(make_env(), fake_getter(routes))

    def test_missing_wrong_sha_and_rc0_tags_rejected(self) -> None:
        cases = [
            [],
            [{"ref": "refs/tags/v0.12.2-rc.1", "object": {"type": "commit", "sha": OTHER_SHA}}],
            [{"ref": "refs/tags/v0.12.2-rc.0", "object": {"type": "commit", "sha": TARGET_SHA}}],
            [{"ref": "refs/tags/v0.12.2-rc.1-extra", "object": {"type": "commit", "sha": TARGET_SHA}}],
        ]
        for matching in cases:
            with self.subTest(matching=matching):
                routes = make_fixture()
                routes[f"/repos/{REPO}/git/matching-refs/tags/v0.12.2-rc."] = matching
                with self.assertRaises(SystemExit):
                    self.mod.verify(make_env(), fake_getter(routes))

    def test_missing_draft_and_non_prerelease_github_release_rejected(self) -> None:
        for rel in (None, {"tag_name": "v0.12.2-rc.1", "draft": True, "prerelease": True}, {"tag_name": "v0.12.2-rc.1", "draft": False, "prerelease": False}):
            with self.subTest(release=rel):
                routes = make_fixture()
                if rel is None:
                    routes.pop(f"/repos/{REPO}/releases/tags/v0.12.2-rc.1")
                else:
                    routes[f"/repos/{REPO}/releases/tags/v0.12.2-rc.1"] = rel
                with self.assertRaises(SystemExit):
                    self.mod.verify(make_env(), fake_getter(routes))

    def test_workflow_dispatch_and_wrong_branch_spoof_rejected(self) -> None:
        for wf in ("cli-release.yml", "images-release.yml"):
            for mutate in ({"event": "workflow_dispatch"}, {"head_branch": "main"}, {"conclusion": "failure"}):
                with self.subTest(wf=wf, mutate=mutate):
                    routes = make_fixture()
                    key = f"/repos/{REPO}/actions/workflows/{wf}/runs?head_sha={TARGET_SHA}&event=push&per_page=100"
                    run = dict(routes[key]["workflow_runs"][0])
                    run.update(mutate)
                    routes[key] = {"workflow_runs": [run]}
                    with self.assertRaises(SystemExit):
                        self.mod.verify(make_env(), fake_getter(routes))

    def test_missing_or_failed_publish_jobs_rejected(self) -> None:
        for run_id, jobs in ((101, CLI_JOBS), (202, IMAGE_JOBS)):
            key = f"/repos/{REPO}/actions/runs/{run_id}/jobs?filter=latest&per_page=100"
            for job_name in jobs:
                with self.subTest(missing=job_name):
                    routes = make_fixture()
                    routes[key] = {
                        "jobs": [{"name": n, "status": "completed", "conclusion": "success"} for n in jobs if n != job_name]
                    }
                    with self.assertRaises(SystemExit):
                        self.mod.verify(make_env(), fake_getter(routes))
                with self.subTest(failed=job_name):
                    routes = make_fixture()
                    routes[key] = {
                        "jobs": [
                            {"name": n, "status": "completed", "conclusion": "failure" if n == job_name else "success"}
                            for n in jobs
                        ]
                    }
                    with self.assertRaises(SystemExit):
                        self.mod.verify(make_env(), fake_getter(routes))

    def test_legacy_registry_job_names_accepted(self) -> None:
        routes = make_fixture()
        routes[f"/repos/{REPO}/actions/runs/101/jobs?filter=latest&per_page=100"] = {
            "jobs": [{"name": name, "status": "completed", "conclusion": "success"} for name in LEGACY_CLI_JOBS]
        }
        out = self.mod.verify(make_env(), fake_getter(routes))
        self.assertEqual(out["rc_tag"], "v0.12.2-rc.1")

    def test_unlisted_registry_suffix_and_duplicate_failure_rejected(self) -> None:
        key = f"/repos/{REPO}/actions/runs/101/jobs?filter=latest&per_page=100"
        routes = make_fixture()
        routes[key] = {
            "jobs": [
                {
                    "name": "registry (linux-x64, evil-runner)" if n == "registry (linux-x64)" else n,
                    "status": "completed",
                    "conclusion": "success",
                }
                for n in CLI_JOBS
            ]
        }
        with self.assertRaises(SystemExit):
            self.mod.verify(make_env(), fake_getter(routes))

        routes = make_fixture()
        routes[key] = {
            "jobs": [{"name": n, "status": "completed", "conclusion": "success"} for n in CLI_JOBS]
            + [{"name": "registry (linux-x64, ubuntu-latest)", "status": "completed", "conclusion": "failure"}]
        }
        with self.assertRaises(SystemExit):
            self.mod.verify(make_env(), fake_getter(routes))

    def test_staging_status_checks(self) -> None:
        status_key = f"/repos/{REPO}/commits/{TARGET_SHA}/statuses?per_page=100"
        cases = [
            [],
            [
                {
                    "id": 10,
                    "context": "scro/rc-staging-smoke",
                    "state": "success",
                    "creator": {"login": "dsfaccini"},
                    "description": f"rc=v0.12.2-rc.1 run=r1 sha256={HEX_64}",
                    "created_at": "2026-12-21T12:00:00Z",
                },
                {
                    "id": 11,
                    "context": "scro/rc-staging-smoke",
                    "state": "failure",
                    "creator": {"login": "dsfaccini"},
                    "description": f"rc=v0.12.2-rc.1 run=r2 sha256={HEX_64}",
                    "created_at": "2026-12-21T12:05:00Z",
                },
            ],
            [
                {
                    "id": 10,
                    "context": "scro/rc-staging-smoke",
                    "state": "success",
                    "creator": {"login": "other-user"},
                    "description": f"rc=v0.12.2-rc.1 run=r1 sha256={HEX_64}",
                    "created_at": "2026-12-21T12:00:00Z",
                }
            ],
            [
                {
                    "id": 10,
                    "context": "scro/rc-staging-smoke",
                    "state": "success",
                    "creator": {"login": "dsfaccini"},
                    "description": f"rc=v0.12.2-rc.2 run=r1 sha256={HEX_64}",
                    "created_at": "2026-12-21T12:00:00Z",
                }
            ],
            [
                {
                    "id": 10,
                    "context": "scro/rc-staging-smoke",
                    "state": "success",
                    "creator": {"login": "dsfaccini"},
                    "description": f"rc=v0.12.2-rc.1 sha256={HEX_64}",
                    "created_at": "2026-12-21T12:00:00Z",
                }
            ],
            [
                {
                    "id": 10,
                    "context": "scro/rc-staging-smoke",
                    "state": "success",
                    "creator": {"login": "dsfaccini"},
                    "description": "rc=v0.12.2-rc.1 run=r1 sha256=deadbeef",
                    "created_at": "2026-12-21T12:00:00Z",
                }
            ],
        ]
        for statuses in cases:
            with self.subTest(statuses=statuses):
                routes = make_fixture()
                routes[status_key] = statuses
                with self.assertRaises(SystemExit):
                    self.mod.verify(make_env(), fake_getter(routes))

    def test_staging_check_run_pass_and_latest_failure(self) -> None:
        check_key = f"/repos/{REPO}/commits/{TARGET_SHA}/check-runs?check_name=rc-staging-smoke&per_page=100"
        status_key = f"/repos/{REPO}/commits/{TARGET_SHA}/statuses?per_page=100"

        routes = make_fixture()
        routes[status_key] = []
        routes[check_key] = {
            "check_runs": [
                {
                    "id": 1,
                    "name": "rc-staging-smoke",
                    "status": "completed",
                    "conclusion": "success",
                    "started_at": "2026-12-21T12:00:00Z",
                    "completed_at": "2026-12-21T12:01:00Z",
                }
            ]
        }
        out = self.mod.verify(make_env(), fake_getter(routes))
        self.assertEqual(out["rc_tag"], "v0.12.2-rc.1")

        # Latest failing check-run must not be masked by an earlier green check-run or status.
        routes = make_fixture()
        routes[check_key] = {
            "check_runs": [
                {
                    "id": 1,
                    "name": "rc-staging-smoke",
                    "status": "completed",
                    "conclusion": "success",
                    "started_at": "2026-12-21T12:00:00Z",
                    "completed_at": "2026-12-21T12:01:00Z",
                },
                {
                    "id": 2,
                    "name": "rc-staging-smoke",
                    "status": "completed",
                    "conclusion": "failure",
                    "started_at": "2026-12-21T12:05:00Z",
                    "completed_at": "2026-12-21T12:06:00Z",
                },
            ]
        }
        with self.assertRaises(SystemExit):
            self.mod.verify(make_env(), fake_getter(routes))

    def test_multiple_rc_tags_selects_verified_candidate(self) -> None:
        routes = make_fixture("v0.12.2-rc.1")
        routes[f"/repos/{REPO}/git/matching-refs/tags/v0.12.2-rc."] = [
            {"ref": "refs/tags/v0.12.2-rc.1", "object": {"type": "commit", "sha": TARGET_SHA}},
            {"ref": "refs/tags/v0.12.2-rc.2", "object": {"type": "commit", "sha": TARGET_SHA}},
        ]
        # rc.2 has no release, so verifier falls back to rc.1 whose status binds to rc.1.
        out = self.mod.verify(make_env(), fake_getter(routes))
        self.assertEqual(out["rc_tag"], "v0.12.2-rc.1")

    def test_http_getter_pagination_and_cross_origin_guard(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                if self.headers.get("Authorization") != "Bearer test-token":
                    self.send_response(401)
                    self.end_headers()
                    return
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/page1":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Link", f'<http://127.0.0.1:{self.server.server_port}/page2>; rel="next"')
                    self.end_headers()
                    self.wfile.write(json.dumps([{"id": 1}]).encode("utf-8"))
                elif parsed.path == "/page2":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps([{"id": 2}]).encode("utf-8"))
                elif parsed.path == "/evil":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Link", '<https://evil.example/steal>; rel="next"')
                    self.end_headers()
                    self.wfile.write(json.dumps([]).encode("utf-8"))
                else:
                    self.send_response(404)
                    self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            getter = self.mod.make_getter(f"http://127.0.0.1:{server.server_port}", "test-token")
            items = self.mod.get_paginated(getter, "/page1")
            self.assertEqual(items, [{"id": 1}, {"id": 2}])
            with self.assertRaises(SystemExit):
                self.mod.get_paginated(getter, "/evil")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
