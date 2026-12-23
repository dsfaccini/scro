"""Schema validator and generator for scro.dev/releases/latest.json (schema v: 1).

Canonical format (closed key set):
  {
    "v": 1,
    "version": "0.12.1",              # bare stable semver X.Y.Z (no "v", no prerelease/build)
    "publishedAt": "2026-12-21T15:43:40Z",  # UTC RFC 3339 timestamp with trailing Z
    "changelogUrl": "https://scro.dev/docs/reference/changelog/#v0121--2026-12-21",
    "summary": "Fix HTTP/3 0-RTT 400 on host Caddy ingress-fence.",
    "security": false,
    "estimatedDuration": "~2–3 min",
    "noRollback": false
  }

Subcommands:
  python3 -B gate/apps/cli/packaging/release_manifest.py validate <path> [--changelog-md <path>]
  python3 -B gate/apps/cli/packaging/release_manifest.py generate \
    --version <X.Y.Z> --published-at <UTC> --changelog-md <path> --out <path> \
    [--summary <text>] [--security] [--estimated-duration <text>] [--no-rollback] \
    [--existing <path>] [--skip-if-older]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_ESTIMATED_DURATION = "~2–3 min"
CHANGELOG_URL_PREFIX = "https://scro.dev/docs/reference/changelog/#"
MAX_SUMMARY_LEN = 200
MAX_DURATION_LEN = 64

REQUIRED_KEYS = frozenset(
    {
        "v",
        "version",
        "publishedAt",
        "changelogUrl",
        "summary",
        "security",
        "estimatedDuration",
        "noRollback",
    }
)

STABLE_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
PUBLISHED_AT_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
SLUG_RE = re.compile(r"^[a-z0-9_-]+$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
PRIVATE_REF_RE = re.compile(r"scro-private", re.IGNORECASE)
LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
TRAILING_PR_RE = re.compile(r"\s*\((?:#[0-9]+(?:\s*,\s*#[0-9]+)*)\)(\s*\.?)\s*$")
BOLD_PREFIX_RE = re.compile(r"^\*\*([^*]+)\*\*\s*(.*)$")


class ManifestError(ValueError):
    """Raised when a release manifest or its inputs fail validation."""


def parse_stable_semver(version: object) -> tuple[int, int, int]:
    if type(version) is not str:
        raise ManifestError(f"version must be a string, got {type(version).__name__}")
    if not STABLE_VERSION_RE.fullmatch(version):
        raise ManifestError(
            f"version {version!r} is not bare stable semver X.Y.Z (no 'v' prefix, prerelease, build metadata, or leading zeros)"
        )
    major, minor, patch = version.split(".")
    return (int(major), int(minor), int(patch))


def parse_published_at(value: object) -> datetime:
    if type(value) is not str:
        raise ManifestError(f"publishedAt must be a string, got {type(value).__name__}")
    if not PUBLISHED_AT_RE.fullmatch(value):
        raise ManifestError(f"publishedAt {value!r} must match YYYY-MM-DDTHH:MM:SSZ (UTC)")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ManifestError(f"publishedAt {value!r} is not a valid UTC timestamp: {exc}") from exc
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ManifestError(f"publishedAt {value!r} did not round-trip as UTC")
    return parsed


def changelog_slug(heading: str) -> str:
    # Matches github-slugger@2.0.0 used by Starlight for CHANGELOG.md headings
    # (for example, "v0.12.1 — 2026-12-21" -> "v0121--2026-12-21").
    cleaned = re.sub(r"[^a-z0-9_ -]", "", heading.lower())
    return cleaned.replace(" ", "-")


def extract_changelog_section(changelog_text: str, version: str) -> tuple[str, list[str]]:
    parse_stable_semver(version)
    prefix = f"## v{version}"
    lines = changelog_text.splitlines()
    for idx, line in enumerate(lines):
        if line == prefix or line.startswith(f"{prefix} "):
            heading = line[3:].strip()
            body: list[str] = []
            for rest in lines[idx + 1 :]:
                if rest.startswith("## "):
                    break
                body.append(rest)
            if not any(item.strip() for item in body):
                raise ManifestError(f"CHANGELOG.md section {heading!r} is empty")
            return heading, body
    raise ManifestError(f"CHANGELOG.md is missing a '## v{version}' section")


def _strip_inline_markdown(text: str) -> str:
    stripped = LINK_RE.sub(r"\1", text)
    stripped = stripped.replace("`", "").replace("**", "")
    return re.sub(r"\s+", " ", stripped).strip()


def _truncate_line(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    cutoff = text.rfind(" ", 0, max_len)
    if cutoff <= max_len // 2:
        cutoff = max_len - 1
    return text[:cutoff].rstrip(" ,;:-") + "…"


def summarize_section(body_lines: list[str]) -> str:
    candidate = ""
    for raw in body_lines:
        line = raw.strip()
        if line.startswith(("- ", "* ")):
            candidate = line[2:].strip()
            break
    if not candidate:
        for raw in body_lines:
            line = raw.strip()
            if line and not line.startswith("#"):
                candidate = line
                break
    if not candidate:
        raise ManifestError("could not derive a 1-line summary from the changelog section")

    bold_match = BOLD_PREFIX_RE.match(candidate)
    if bold_match:
        lead = bold_match.group(1).strip()
        lead = TRAILING_PR_RE.sub("", lead.rstrip(":")).rstrip(":.")
        if lead:
            candidate = f"{lead}."
        else:
            candidate = bold_match.group(2).strip()
    else:
        candidate = TRAILING_PR_RE.sub(lambda m: m.group(1).strip(), candidate).strip()

    cleaned = _strip_inline_markdown(candidate)
    cleaned = _truncate_line(cleaned, MAX_SUMMARY_LEN)
    if not cleaned:
        raise ManifestError("derived summary is empty")
    return cleaned


def _validate_single_line(field: str, value: object, max_len: int) -> str:
    if type(value) is not str:
        raise ManifestError(f"{field} must be a string, got {type(value).__name__}")
    if not value:
        raise ManifestError(f"{field} must be non-empty")
    if value != value.strip():
        raise ManifestError(f"{field} must not have leading or trailing whitespace")
    if CONTROL_CHAR_RE.search(value):
        raise ManifestError(f"{field} must be a single line with no control characters")
    if len(value) > max_len:
        raise ManifestError(f"{field} length {len(value)} exceeds {max_len} characters")
    if PRIVATE_REF_RE.search(value):
        raise ManifestError(f"{field} must not reference private repositories")
    return value


def validate_manifest(raw: object, changelog_text: str | None = None) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise ManifestError("manifest must be a JSON object")
    keys = set(raw.keys())
    missing = sorted(REQUIRED_KEYS - keys)
    extra = sorted(keys - REQUIRED_KEYS)
    if missing or extra:
        parts: list[str] = []
        if missing:
            parts.append(f"missing keys: {', '.join(missing)}")
        if extra:
            parts.append(f"unexpected keys: {', '.join(extra)}")
        raise ManifestError("; ".join(parts))

    schema_v = raw["v"]
    if type(schema_v) is not int or schema_v != SCHEMA_VERSION:
        raise ManifestError(f"v must be integer {SCHEMA_VERSION}, got {schema_v!r}")

    version = raw["version"]
    parse_stable_semver(version)

    published_at = raw["publishedAt"]
    parse_published_at(published_at)

    changelog_url = raw["changelogUrl"]
    if type(changelog_url) is not str:
        raise ManifestError(f"changelogUrl must be a string, got {type(changelog_url).__name__}")
    if not changelog_url.startswith(CHANGELOG_URL_PREFIX):
        raise ManifestError(f"changelogUrl must start with {CHANGELOG_URL_PREFIX!r}")
    slug = changelog_url[len(CHANGELOG_URL_PREFIX) :]
    if not slug or not SLUG_RE.fullmatch(slug):
        raise ManifestError(f"changelogUrl fragment {slug!r} is not a valid heading slug")
    if PRIVATE_REF_RE.search(changelog_url):
        raise ManifestError("changelogUrl must not reference private repositories")

    if changelog_text is not None:
        heading, _ = extract_changelog_section(changelog_text, version)
        expected_url = f"{CHANGELOG_URL_PREFIX}{changelog_slug(heading)}"
        if changelog_url != expected_url:
            raise ManifestError(f"changelogUrl {changelog_url!r} does not match expected {expected_url!r}")

    summary = _validate_single_line("summary", raw["summary"], MAX_SUMMARY_LEN)

    security = raw["security"]
    if type(security) is not bool:
        raise ManifestError(f"security must be a boolean, got {type(security).__name__}")

    estimated_duration = _validate_single_line("estimatedDuration", raw["estimatedDuration"], MAX_DURATION_LEN)

    no_rollback = raw["noRollback"]
    if type(no_rollback) is not bool:
        raise ManifestError(f"noRollback must be a boolean, got {type(no_rollback).__name__}")

    return {
        "v": SCHEMA_VERSION,
        "version": version,
        "publishedAt": published_at,
        "changelogUrl": changelog_url,
        "summary": summary,
        "security": security,
        "estimatedDuration": estimated_duration,
        "noRollback": no_rollback,
    }


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def load_manifest_text(text: str) -> object:
    if PRIVATE_REF_RE.search(text):
        raise ManifestError("manifest must not reference private repositories")
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
    except ManifestError:
        raise
    except json.JSONDecodeError as exc:
        raise ManifestError(f"invalid JSON: {exc}") from exc


def load_manifest_file(path: Path, changelog_path: Path | None = None) -> dict[str, object]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"could not read {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ManifestError(f"{path} is not valid UTF-8: {exc}") from exc
    changelog_text = None
    if changelog_path is not None:
        try:
            changelog_text = changelog_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ManifestError(f"could not read {changelog_path}: {exc}") from exc
    return validate_manifest(load_manifest_text(text), changelog_text=changelog_text)


def generate_manifest(
    *,
    version: str,
    published_at: str,
    changelog_text: str,
    summary: str | None = None,
    security: bool | None = None,
    estimated_duration: str | None = None,
    no_rollback: bool | None = None,
    existing: dict[str, object] | None = None,
    skip_if_older: bool = False,
) -> dict[str, object] | None:
    target_semver = parse_stable_semver(version)
    parse_published_at(published_at)

    existing_valid: dict[str, object] | None = None
    if existing is not None:
        existing_valid = validate_manifest(existing)
        existing_semver = parse_stable_semver(existing_valid["version"])
        if skip_if_older and target_semver < existing_semver:
            return None

    heading, body_lines = extract_changelog_section(changelog_text, version)
    changelog_url = f"{CHANGELOG_URL_PREFIX}{changelog_slug(heading)}"
    same_version = existing_valid is not None and existing_valid["version"] == version

    resolved_summary = (
        summary
        if summary is not None
        else (str(existing_valid["summary"]) if same_version else summarize_section(body_lines))
    )
    resolved_security = (
        security
        if security is not None
        else (bool(existing_valid["security"]) if same_version else False)
    )
    resolved_duration = (
        estimated_duration
        if estimated_duration is not None
        else (str(existing_valid["estimatedDuration"]) if same_version else DEFAULT_ESTIMATED_DURATION)
    )
    resolved_no_rollback = (
        no_rollback
        if no_rollback is not None
        else (bool(existing_valid["noRollback"]) if same_version else False)
    )

    candidate = {
        "v": SCHEMA_VERSION,
        "version": version,
        "publishedAt": published_at,
        "changelogUrl": changelog_url,
        "summary": resolved_summary,
        "security": resolved_security,
        "estimatedDuration": resolved_duration,
        "noRollback": resolved_no_rollback,
    }
    return validate_manifest(candidate, changelog_text=changelog_text)


def write_manifest_atomic(path: Path, manifest: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".latest-json-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate or generate scro.dev/releases/latest.json")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate an existing latest.json file")
    p_val.add_argument("path", type=Path)
    p_val.add_argument("--changelog-md", type=Path, default=None)

    p_gen = sub.add_parser("generate", help="Generate and validate latest.json for a stable release")
    p_gen.add_argument("--version", required=True)
    p_gen.add_argument("--published-at", required=True)
    p_gen.add_argument("--changelog-md", type=Path, required=True)
    p_gen.add_argument("--out", type=Path, required=True)
    p_gen.add_argument("--summary", default=None)
    p_gen.add_argument("--security", action=argparse.BooleanOptionalAction, default=None)
    p_gen.add_argument("--estimated-duration", default=None)
    rollback_group = p_gen.add_mutually_exclusive_group()
    rollback_group.add_argument("--no-rollback", dest="no_rollback", action="store_true", default=None)
    rollback_group.add_argument("--rollback", dest="no_rollback", action="store_false")
    p_gen.add_argument("--existing", type=Path, default=None)
    p_gen.add_argument("--skip-if-older", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            manifest = load_manifest_file(args.path, changelog_path=args.changelog_md)
            print(f"release-manifest ok: {manifest['version']} ({args.path})")
            return 0

        existing: dict[str, object] | None = None
        if args.existing is not None:
            existing = load_manifest_file(args.existing)
        changelog_text = args.changelog_md.read_text(encoding="utf-8")
        generated = generate_manifest(
            version=args.version,
            published_at=args.published_at,
            changelog_text=changelog_text,
            summary=args.summary,
            security=args.security,
            estimated_duration=args.estimated_duration,
            no_rollback=args.no_rollback,
            existing=existing,
            skip_if_older=args.skip_if_older,
        )
        if generated is None:
            assert existing is not None
            print(
                f"release-manifest skipped: {args.version} is older than existing stable {existing['version']}"
            )
            return 0
        write_manifest_atomic(args.out, generated)
        print(f"release-manifest wrote {generated['version']} to {args.out}")
        return 0
    except (ManifestError, OSError) as exc:
        print(f"release-manifest: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
