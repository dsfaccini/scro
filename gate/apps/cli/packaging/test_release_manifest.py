"""Unit tests for release_manifest.py and latest.json release/site wiring."""

import copy
import json
import re
import tempfile
import unittest
from pathlib import Path

from release_manifest import (
    CHANGELOG_URL_PREFIX,
    DEFAULT_ESTIMATED_DURATION,
    ManifestError,
    changelog_slug,
    extract_changelog_section,
    generate_manifest,
    load_manifest_file,
    load_manifest_text,
    main,
    summarize_section,
    validate_manifest,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
LATEST_JSON = REPO_ROOT / "site/public/releases/latest.json"
CHANGELOG_MD = REPO_ROOT / "CHANGELOG.md"
CLI_WORKFLOW = REPO_ROOT / ".github/workflows/cli-release.yml"
SITE_SYNC_WORKFLOW = REPO_ROOT / ".github/workflows/site-sync.yml"
GATE_CI_WORKFLOW = REPO_ROOT / ".github/workflows/gate-ci.yml"


def valid_manifest() -> dict[str, object]:
    return {
        "v": 1,
        "version": "0.12.1",
        "publishedAt": "2026-12-21T15:43:40Z",
        "changelogUrl": f"{CHANGELOG_URL_PREFIX}v0121--2026-12-21",
        "summary": "Fix HTTP/3 0-RTT 400 on host Caddy ingress-fence.",
        "security": False,
        "estimatedDuration": "~2–3 min",
        "noRollback": False,
    }


SAMPLE_CHANGELOG = """# Changelog

## v0.13.0 — 2026-12-23

### Highlights

- **Add typed gates & presets (#112, #119):** Adds [Polar](https://example.com) and `azure`.

### Upgrade

`scro-host upgrade --apply` upgrades both processes.

## v0.12.1 — 2026-12-21

### Fixes

- **Fix HTTP/3 0-RTT `400` on host Caddy ingress-fence (#56, #57):** Removes empty header override.
"""


class ReleaseManifestTest(unittest.TestCase):
    def test_committed_latest_json_valid_and_matches_changelog(self) -> None:
        manifest = load_manifest_file(LATEST_JSON, changelog_path=CHANGELOG_MD)
        self.assertEqual(manifest["v"], 1)
        self.assertRegex(str(manifest["version"]), r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
        self.assertNotIn("-rc.", str(manifest["version"]))
        self.assertIsInstance(manifest["security"], bool)
        self.assertIsInstance(manifest["noRollback"], bool)

    def test_changelog_slug_matches_github_slugger(self) -> None:
        self.assertEqual(changelog_slug("v0.12.1 — 2026-12-21"), "v0121--2026-12-21")
        self.assertEqual(changelog_slug("v0.13.0 — 2026-12-23"), "v0130--2026-12-23")

    def test_rejects_invalid_versions_including_rc(self) -> None:
        bad_versions = [
            "v0.12.1",
            "0.13.0-rc.1",
            "0.13.0-rc.2",
            "0.13.0-alpha.1",
            "0.13.0-beta.0",
            "0.13.0+build.1",
            "01.2.3",
            "0.02.3",
            "0.2.03",
            "0.12",
            "0.12.1.0",
            " 0.12.1",
            "0.12.1\n",
            "",
            123,
        ]
        for version in bad_versions:
            with self.subTest(version=version):
                data = valid_manifest()
                data["version"] = version
                with self.assertRaises(ManifestError):
                    validate_manifest(data)

    def test_rejects_schema_version_keys_and_duplicate_json_keys(self) -> None:
        for bad_v in (0, 2, "1", True, False, None, 1.0):
            with self.subTest(v=bad_v):
                data = valid_manifest()
                data["v"] = bad_v
                with self.assertRaises(ManifestError):
                    validate_manifest(data)

        missing = valid_manifest()
        missing.pop("noRollback")
        with self.assertRaisesRegex(ManifestError, "missing keys: noRollback"):
            validate_manifest(missing)

        extra = valid_manifest()
        extra["extraField"] = "nope"
        with self.assertRaisesRegex(ManifestError, "unexpected keys: extraField"):
            validate_manifest(extra)

        with self.assertRaisesRegex(ManifestError, "manifest must be a JSON object"):
            validate_manifest([])

        dup_text = '{"v":1,"v":1,"version":"0.12.1"}'
        with self.assertRaisesRegex(ManifestError, "duplicate JSON key"):
            load_manifest_text(dup_text)

    def test_rejects_invalid_booleans_timestamps_urls_and_strings(self) -> None:
        for field in ("security", "noRollback"):
            for bad_val in (0, 1, "false", "true", None):
                with self.subTest(field=field, value=bad_val):
                    data = valid_manifest()
                    data[field] = bad_val
                    with self.assertRaises(ManifestError):
                        validate_manifest(data)

        for bad_ts in (
            "2026-12-21T15:43:40+00:00",
            "2026-12-21T15:43:40.000Z",
            "2026-12-21 15:43:40Z",
            "2026-02-30T00:00:00Z",
            "2026-12-21",
            "",
        ):
            with self.subTest(publishedAt=bad_ts):
                data = valid_manifest()
                data["publishedAt"] = bad_ts
                with self.assertRaises(ManifestError):
                    validate_manifest(data)

        for bad_url in (
            "http://scro.dev/docs/reference/changelog/#v0121--2026-12-21",
            "https://example.com/docs/reference/changelog/#v0121--2026-12-21",
            "https://scro.dev/docs/reference/changelog/",
            "https://scro.dev/docs/reference/changelog/#",
            "https://scro.dev/docs/reference/changelog/#bad fragment",
        ):
            with self.subTest(changelogUrl=bad_url):
                data = valid_manifest()
                data["changelogUrl"] = bad_url
                with self.assertRaises(ManifestError):
                    validate_manifest(data)

        mismatched = valid_manifest()
        mismatched["changelogUrl"] = f"{CHANGELOG_URL_PREFIX}wrong-anchor"
        with self.assertRaisesRegex(ManifestError, "does not match expected"):
            validate_manifest(mismatched, changelog_text=SAMPLE_CHANGELOG)

        for field, max_len in (("summary", 200), ("estimatedDuration", 64)):
            for bad_text in (
                "",
                " leading",
                "trailing ",
                "line one\nline two",
                "tab\there",
                "x" * (max_len + 1),
                "mentions scro-private example",
            ):
                with self.subTest(field=field, text=bad_text):
                    data = valid_manifest()
                    data[field] = bad_text
                    with self.assertRaises(ManifestError):
                        validate_manifest(data)

    def test_generate_strictly_excludes_rc_and_v_prefix(self) -> None:
        for bad_version in ("0.13.0-rc.1", "0.13.0-rc.2", "v0.13.0", "0.13.0+meta"):
            with self.subTest(version=bad_version):
                with self.assertRaises(ManifestError):
                    generate_manifest(
                        version=bad_version,
                        published_at="2026-12-23T16:00:00Z",
                        changelog_text=SAMPLE_CHANGELOG,
                    )

    def test_generate_defaults_and_overrides(self) -> None:
        generated = generate_manifest(
            version="0.13.0",
            published_at="2026-12-23T16:00:00Z",
            changelog_text=SAMPLE_CHANGELOG,
            existing=valid_manifest(),
            skip_if_older=True,
        )
        self.assertIsNotNone(generated)
        assert generated is not None
        self.assertEqual(
            generated,
            {
                "v": 1,
                "version": "0.13.0",
                "publishedAt": "2026-12-23T16:00:00Z",
                "changelogUrl": f"{CHANGELOG_URL_PREFIX}v0130--2026-12-23",
                "summary": "Add typed gates & presets.",
                "security": False,
                "estimatedDuration": DEFAULT_ESTIMATED_DURATION,
                "noRollback": False,
            },
        )

        overridden = generate_manifest(
            version="0.13.0",
            published_at="2026-12-23T16:00:00Z",
            changelog_text=SAMPLE_CHANGELOG,
            summary="Security fix for proxy ingress.",
            security=True,
            estimated_duration="~3–5 min",
            no_rollback=True,
        )
        assert overridden is not None
        self.assertTrue(overridden["security"])
        self.assertTrue(overridden["noRollback"])
        self.assertEqual(overridden["estimatedDuration"], "~3–5 min")
        self.assertEqual(overridden["summary"], "Security fix for proxy ingress.")

    def test_generate_skip_if_older_and_rerun_preservation(self) -> None:
        newer = {
            **valid_manifest(),
            "version": "0.13.0",
            "publishedAt": "2026-12-23T16:00:00Z",
            "changelogUrl": f"{CHANGELOG_URL_PREFIX}v0130--2026-12-23",
            "summary": "Curated 0.13.0 summary.",
            "security": True,
            "estimatedDuration": "~4 min",
            "noRollback": True,
        }
        skipped = generate_manifest(
            version="0.12.1",
            published_at="2026-12-21T15:43:40Z",
            changelog_text=SAMPLE_CHANGELOG,
            existing=newer,
            skip_if_older=True,
        )
        self.assertIsNone(skipped)

        rerun = generate_manifest(
            version="0.13.0",
            published_at="2026-12-23T16:05:00Z",
            changelog_text=SAMPLE_CHANGELOG,
            existing=copy.deepcopy(newer),
            skip_if_older=True,
        )
        assert rerun is not None
        self.assertEqual(rerun["publishedAt"], "2026-12-23T16:05:00Z")
        self.assertEqual(rerun["summary"], "Curated 0.13.0 summary.")
        self.assertTrue(rerun["security"])
        self.assertEqual(rerun["estimatedDuration"], "~4 min")
        self.assertTrue(rerun["noRollback"])

    def test_summarize_section_handles_plain_prose_and_truncation(self) -> None:
        long_bullet = "- " + "word " * 80
        summary = summarize_section([long_bullet])
        self.assertLessEqual(len(summary), 200)
        self.assertTrue(summary.endswith("…"))

        plain = summarize_section(["### Fixes", "", "Fixes `proxy` [startup](https://example.com) (#9)."])
        self.assertEqual(plain, "Fixes proxy startup.")

        with self.assertRaises(ManifestError):
            extract_changelog_section("## v0.12.1 — 2026-12-21\n\n\n", "0.12.1")

    def test_cli_end_to_end_rc_rejected_and_stable_written(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            changelog = root / "CHANGELOG.md"
            changelog.write_text(SAMPLE_CHANGELOG, encoding="utf-8")
            out = root / "out/latest.json"

            rc_exit = main(
                [
                    "generate",
                    "--version",
                    "0.13.0-rc.1",
                    "--published-at",
                    "2026-12-23T16:00:00Z",
                    "--changelog-md",
                    str(changelog),
                    "--out",
                    str(out),
                ]
            )
            self.assertEqual(rc_exit, 1)
            self.assertFalse(out.exists())

            ok_exit = main(
                [
                    "generate",
                    "--version",
                    "0.13.0",
                    "--published-at",
                    "2026-12-23T16:00:00Z",
                    "--changelog-md",
                    str(changelog),
                    "--out",
                    str(out),
                    "--no-rollback",
                ]
            )
            self.assertEqual(ok_exit, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "0.13.0")
            self.assertTrue(data["noRollback"])
            self.assertFalse(data["security"])

            val_exit = main(["validate", str(out), "--changelog-md", str(changelog)])
            self.assertEqual(val_exit, 0)

    def test_workflows_wire_latest_json_and_exclude_rcs(self) -> None:
        cli_text = CLI_WORKFLOW.read_text(encoding="utf-8")
        match = re.search(r"^  github-release:\n(.*?)(?=^  [a-z0-9_-]+:|\Z)", cli_text, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match)
        job = match.group(1)
        self.assertIn("site/public/releases/latest.json", job)
        self.assertIn("gate/apps/cli/packaging/release_manifest.py", job)
        self.assertIn("if: needs.verify-rc-gate.outputs.is_rc == 'true'", job)
        self.assertIn("if: needs.verify-rc-gate.outputs.is_rc != 'true'", job)
        self.assertIn("--skip-if-older", job)
        self.assertIn("name: release-latest-json", job)
        self.assertNotIn("release/github/latest.json", job)

        site_sync = SITE_SYNC_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("gate/apps/cli/packaging/release_manifest.py", site_sync)

        gate_ci = GATE_CI_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("site/public/releases/latest.json", gate_ci)
        self.assertIn("CHANGELOG.md", gate_ci)


if __name__ == "__main__":
    unittest.main()
