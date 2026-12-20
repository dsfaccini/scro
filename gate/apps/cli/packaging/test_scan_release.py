import gzip
import io
import os
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from build import (
    COMMAND, GITHUB_ARCHIVE_MEMBERS, PLATFORMS, WHEEL_DISTRIBUTION,
    build_github_assets, github_archive_filename, github_checksum_manifest, wheel_filename,
)
from scan_release import POLICY_ENV

VERSION = "1.2.3"
SCANNER = Path(__file__).with_name("scan_release.py")
PATTERN = r"fixture-canary-\d{4}"
MATCH = "fixture-canary-4821"
BINARY = b"\x7fELF\0fixture\xff"
SCRIPT = f"{WHEEL_DISTRIBUTION}-{VERSION}.data/scripts/{COMMAND}"
GITHUB_CONTENTS = {name: BINARY if name == COMMAND else name.encode() for name in GITHUB_ARCHIVE_MEMBERS}


def write_tarball(path: Path, members: dict[str, bytes]) -> None:
    # Release archives omit the optional gzip filename field.
    with path.open("wb") as destination, gzip.GzipFile(filename="", fileobj=destination, mode="wb") as stream:
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, data in members.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                if name == f"package/{COMMAND}":
                    member.mode = 0o755
                archive.addfile(member, io.BytesIO(data))


def write_wheel(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)


def insert_before_wheel_directory(source: bytes, offset: int, data: bytes) -> bytearray:
    directory_offset = struct.unpack_from("<I", source, len(source) - 6)[0]
    modified = bytearray(source[:offset] + data + source[offset:])
    struct.pack_into("<I", modified, len(modified) - 6, directory_offset + len(data))
    return modified


class ReleaseScanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.upload = self.root / "uploaded"
        self.release = self.root / "release"
        (self.release / "npm").mkdir(parents=True)
        (self.release / "pypi").mkdir()
        write_tarball(self.release / "npm/main.tgz", {"package/launcher.js": b"launcher"})
        for platform, tags in PLATFORMS.items():
            binary = self.release / "bin" / platform / COMMAND
            binary.parent.mkdir(parents=True)
            binary.write_bytes(BINARY)
            write_tarball(
                self.release / "npm" / f"{platform}.tgz",
                {f"package/{name}": contents for name, contents in GITHUB_CONTENTS.items()},
            )
            write_wheel(self.release / "pypi" / wheel_filename(VERSION, tags), {SCRIPT: BINARY})

    def run_guard(self, policy: str | None = PATTERN, ref_type: str = "branch") -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop(POLICY_ENV, None)
        if policy is not None:
            env[POLICY_ENV] = policy
        return subprocess.run(
            ["sh", "-ec", '"$1" -B "$2" "$3" "$4" "$5"; touch "$6"', "sh", sys.executable,
             str(SCANNER), str(self.release), VERSION, ref_type, str(self.upload)],
            env=env,
            capture_output=True,
            text=True,
        )

    def assert_rejected(self, diagnostic: str, policy: str | None = PATTERN, ref_type: str = "branch") -> None:
        result = self.run_guard(policy, ref_type)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, diagnostic + "\n")
        self.assertFalse(self.upload.exists())

    def test_clean_inventory_can_upload(self) -> None:
        result = self.run_guard()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.upload.exists())

    def test_clean_tag_inventory_can_upload(self) -> None:
        build_github_assets(self.release, VERSION)
        github = self.release / "github"
        for platform in PLATFORMS:
            with tarfile.open(github / github_archive_filename(VERSION, platform), "r:gz") as archive:
                self.assertEqual(archive.getnames(), list(GITHUB_ARCHIVE_MEMBERS))
                self.assertEqual(archive.getmember(COMMAND).mode, 0o755)
                for name, expected in GITHUB_CONTENTS.items():
                    with archive.extractfile(name) as member:
                        self.assertEqual(member.read(), expected)
        result = self.run_guard(ref_type="tag")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.upload.exists())

    def test_github_archive_only_match_blocks_upload(self) -> None:
        build_github_assets(self.release, VERSION)
        github = self.release / "github"
        write_tarball(github / github_archive_filename(VERSION, "linux-x64"), {**GITHUB_CONTENTS, "NOTICE": MATCH.encode()})
        (github / "SHA256SUMS").write_bytes(github_checksum_manifest(github, VERSION))
        self.assert_rejected("Release artifact rejected: GitHub linux-x64.", ref_type="tag")

    def test_manifest_content_and_exact_digests(self) -> None:
        build_github_assets(self.release, VERSION)
        manifest = self.release / "github/SHA256SUMS"
        original = manifest.read_bytes()
        self.assert_rejected("Release artifact rejected: GitHub checksums.", r"^[0-9a-f]{64}  ", ref_type="tag")
        lines = original.splitlines(keepends=True)
        stale = bytes([ord("a") if original[0] != ord("a") else ord("b")]) + original[1:]
        for modified in (stale, b"".join(lines[1:]), original + lines[0]):
            manifest.write_bytes(modified)
            self.assert_rejected("Release artifact rejected: GitHub checksums.", ref_type="tag")

    def test_github_inventory_is_tag_only_and_required(self) -> None:
        self.assert_rejected("Release artifact inventory rejected: github.", ref_type="tag")
        build_github_assets(self.release, VERSION)
        self.assert_rejected("Release artifact inventory rejected: github.")
        (self.release / "github/SHA256SUMS").unlink()
        self.assert_rejected("Release artifact inventory rejected: github.", ref_type="tag")

    def test_raw_binary_match(self) -> None:
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                binary = self.release / "bin" / platform / COMMAND
                binary.write_bytes(BINARY + MATCH.encode() + b"\0")
                self.assert_rejected(f"Release artifact rejected: raw {platform}.")
                binary.write_bytes(BINARY)

    def test_npm_member_contents_and_names(self) -> None:
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                tarball = self.release / "npm" / f"{platform}.tgz"
                write_tarball(tarball, {f"package/{COMMAND}": BINARY + MATCH.encode()})
                self.assert_rejected(f"Release artifact rejected: npm {platform}.")
                write_tarball(tarball, {f"package/{COMMAND}": BINARY, f"package/{MATCH}.txt": b"clean"})
                self.assert_rejected(f"Release artifact rejected: npm {platform}.")
                write_tarball(tarball, {f"package/{COMMAND}": BINARY})
        write_tarball(self.release / "npm/main.tgz", {"package/launcher.js": f"launcher\n{MATCH}\n".encode()})
        self.assert_rejected("Release artifact rejected: npm launcher.")

    def test_wheel_member_contents_and_names(self) -> None:
        for platform, tags in PLATFORMS.items():
            with self.subTest(platform=platform):
                whl = self.release / "pypi" / wheel_filename(VERSION, tags)
                write_wheel(whl, {SCRIPT: BINARY + MATCH.encode()})
                self.assert_rejected(f"Release artifact rejected: PyPI {platform}.")
                write_wheel(whl, {SCRIPT: BINARY, f"{MATCH}.txt": b"clean"})
                self.assert_rejected(f"Release artifact rejected: PyPI {platform}.")
                write_wheel(whl, {SCRIPT: BINARY})

    def test_artifact_name_match(self) -> None:
        self.assert_rejected("Release artifact rejected: npm launcher.", r"^npm/main\.tgz$")

    def test_missing_and_invalid_policy(self) -> None:
        for policy in (None, "", "# comment\n\n", f"({MATCH}"):
            with self.subTest(policy=policy):
                self.assert_rejected("Release artifact guard policy missing or invalid.", policy)

    def test_missing_inventory_and_binary(self) -> None:
        binary = self.release / "bin/linux-x64" / COMMAND
        binary.unlink()
        self.assert_rejected("Release artifact rejected: raw linux-x64.")
        binary.write_bytes(BINARY)
        tarball = self.release / "npm/main.tgz"
        tarball.unlink()
        self.assert_rejected("Release artifact inventory rejected: npm.")
        write_tarball(tarball, {"package/launcher.js": b"clean"})
        (self.release / "pypi" / wheel_filename(VERSION, PLATFORMS["linux-x64"])).unlink()
        self.assert_rejected("Release artifact inventory rejected: pypi.")

    def test_malformed_archives(self) -> None:
        tarball = self.release / "npm/main.tgz"
        original = tarball.read_bytes()
        tarball.write_bytes(original[:-4])
        self.assert_rejected("Release artifact rejected: npm launcher.")
        tarball.write_bytes(original)
        whl = self.release / "pypi" / wheel_filename(VERSION, PLATFORMS["linux-x64"])
        whl.write_bytes(whl.read_bytes() + MATCH.encode())
        self.assert_rejected("Release artifact rejected: PyPI linux-x64.")
        whl.write_bytes(MATCH.encode())
        self.assert_rejected("Release artifact rejected: PyPI linux-x64.")

    def test_npm_hidden_header_match(self) -> None:
        tarball = self.release / "npm/main.tgz"
        plain = bytearray(gzip.decompress(tarball.read_bytes()))
        # The bytes after the first NUL in the tar name field are invisible to TarInfo.name.
        hidden = MATCH.encode()
        plain[70:70 + len(hidden)] = hidden
        plain[148:156] = b" " * 8
        plain[148:156] = f"{sum(plain[:512]):06o}\0 ".encode()
        tarball.write_bytes(gzip.compress(plain))
        with tarfile.open(tarball, "r:gz") as archive:
            self.assertEqual(archive.getnames(), ["package/launcher.js"])
            with archive.extractfile("package/launcher.js") as member:
                self.assertEqual(member.read(), b"launcher")
        self.assert_rejected("Release artifact rejected: npm launcher.")

    def test_npm_padding_and_partial_tail(self) -> None:
        tarball = self.release / "npm/main.tgz"
        original = gzip.decompress(tarball.read_bytes())
        padding_offset = 512 + len(b"launcher")
        hidden = MATCH.encode()
        padded = original[:padding_offset] + hidden + original[padding_offset + len(hidden):]
        for plain in (padded, original + b"\0"):
            with self.subTest(padding=plain is padded):
                tarball.write_bytes(gzip.compress(plain))
                with tarfile.open(tarball, "r:gz") as archive, archive.extractfile("package/launcher.js") as member:
                    self.assertEqual(member.read(), b"launcher")
                self.assert_rejected("Release artifact rejected: npm launcher.", r"^never-match$")

    def test_wheel_local_extra_and_header_mismatch(self) -> None:
        whl = self.release / "pypi" / wheel_filename(VERSION, PLATFORMS["linux-x64"])
        original = whl.read_bytes()
        # The local extra is absent from the central entry and skipped by ZipFile.read.
        hidden = MATCH.encode()
        extra = struct.pack("<HH", 0xCAFE, len(hidden)) + hidden
        local_name_end = 30 + len(SCRIPT.encode())
        extra_wheel = insert_before_wheel_directory(original, local_name_end, extra)
        struct.pack_into("<H", extra_wheel, 28, len(extra))
        timestamp_wheel = bytearray(original)
        struct.pack_into("<H", timestamp_wheel, 10, 1)
        for modified in (extra_wheel, timestamp_wheel):
            with self.subTest(local_extra=modified is extra_wheel):
                whl.write_bytes(modified)
                with zipfile.ZipFile(whl) as archive:
                    self.assertEqual(archive.getinfo(SCRIPT).extra, b"")
                    self.assertEqual(archive.read(SCRIPT), BINARY)
                self.assert_rejected("Release artifact rejected: PyPI linux-x64.", r"^never-match$")

    def test_wheel_gaps_and_deflate_trailer(self) -> None:
        whl = self.release / "pypi" / wheel_filename(VERSION, PLATFORMS["linux-x64"])
        original = whl.read_bytes()
        directory_offset = struct.unpack_from("<I", original, len(original) - 6)[0]
        hidden = MATCH.encode()
        gap_wheel = insert_before_wheel_directory(original, directory_offset, hidden)
        trailer_wheel = bytearray(gap_wheel)
        compressed_size = struct.unpack_from("<I", original, 18)[0] + len(hidden)
        struct.pack_into("<I", trailer_wheel, 18, compressed_size)
        struct.pack_into("<I", trailer_wheel, directory_offset + len(hidden) + 20, compressed_size)
        for modified in (gap_wheel, trailer_wheel):
            with self.subTest(deflate_trailer=modified is trailer_wheel):
                whl.write_bytes(modified)
                with zipfile.ZipFile(whl) as archive:
                    self.assertEqual(archive.read(SCRIPT), BINARY)
                self.assert_rejected("Release artifact rejected: PyPI linux-x64.", r"^never-match$")

    def test_unsafe_member_paths_and_links(self) -> None:
        tarball = self.release / "npm/main.tgz"
        write_tarball(tarball, {"package/launcher.js": b"clean", f"package/../{MATCH}": b"clean"})
        self.assert_rejected("Release artifact rejected: npm launcher.")
        write_tarball(tarball, {"package/launcher.js": b"clean"})
        whl = self.release / "pypi" / wheel_filename(VERSION, PLATFORMS["linux-x64"])
        write_wheel(whl, {SCRIPT: BINARY, f"/{MATCH}": b"clean"})
        self.assert_rejected("Release artifact rejected: PyPI linux-x64.")
        write_wheel(whl, {SCRIPT: BINARY})
        binary = self.release / "bin/linux-x64" / COMMAND
        binary.unlink()
        binary.symlink_to(self.release / "bin/darwin-x64" / COMMAND)
        self.assert_rejected("Release artifact rejected: raw linux-x64.")
