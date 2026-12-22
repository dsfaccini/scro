"""Scan local CLI release outputs before they can leave the build job."""

import hashlib
import io
import os
import re
import stat
import struct
import sys
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

from build import (
    COMMAND, GITHUB_ARCHIVE_MEMBERS, PLATFORMS, VERSION_RE, WHEEL_DISTRIBUTION,
    github_archive_filename, github_checksum_manifest, pypi_version, wheel_filename,
)

POLICY_ENV = "SCRO_RELEASE_GUARD_PATTERNS"
MEMBER_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
# A binary string ends at a control byte or a byte that could not be decoded as UTF-8.
BINARY_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x9f\udc80-\udcff]")
BINARY_STRING = re.compile(r"[^\x00-\x1f\x7f-\x9f\udc80-\udcff]+")
# Fixed records for the seekable, single-disk ZIP layout written by the packager.
ZIP_LOCAL = struct.Struct("<4s5H3I2H")
ZIP_CENTRAL = struct.Struct("<4s6H3I5H2I")
ZIP_END = struct.Struct("<4s4H2IH")


class Rejected(Exception):
    pass


def check_text(value: str, patterns: list[re.Pattern[str]]) -> None:
    if any(pattern.search(value) for pattern in patterns):
        raise Rejected


def check_content(data: bytes, patterns: list[re.Pattern[str]]) -> None:
    content = data.decode("utf-8", errors="surrogateescape")
    strings = BINARY_STRING.findall(content) if BINARY_CONTROL.search(content) else content.splitlines()
    if any(any(map(pattern.search, strings)) for pattern in patterns):
        raise Rejected


def check_member(name: str, seen: set[str], patterns: list[re.Pattern[str]]) -> None:
    if not MEMBER_PATH.fullmatch(name) or {".", ".."}.intersection(name.split("/")) or name in seen:
        raise Rejected
    check_text(name, patterns)
    check_text(name.rsplit("/", 1)[-1], patterns)
    seen.add(name)


def scan_tarball(
    path: Path, required: set[str], patterns: list[re.Pattern[str]], scan_content: Callable[[bytes], None]
) -> set[str]:
    seen: set[str] = set()
    # Release tarballs use one gzip stream with no optional name or other fields.
    compressed = path.read_bytes()
    if not compressed.startswith(b"\x1f\x8b\x08\x00"):
        raise Rejected
    scan_content(compressed[:10])
    decoder = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    with io.BytesIO(decoder.decompress(compressed)) as stream, tarfile.open(fileobj=stream, mode="r:") as archive:
        if not decoder.eof or decoder.unused_data:
            raise Rejected
        next_header = 0
        for member in archive:
            check_member(member.name, seen, patterns)
            if (
                member.type != tarfile.REGTYPE
                or member.offset != next_header
                or member.offset_data != next_header + tarfile.BLOCKSIZE
                or member.pax_headers
                or member.size < 0
                or (member.name in required and member.size == 0)
            ):
                raise Rejected
            stream.seek(next_header)
            scan_content(stream.read(tarfile.BLOCKSIZE))
            payload = stream.read(member.size)
            padding = (-member.size) % tarfile.BLOCKSIZE
            if len(payload) != member.size or stream.read(padding) != bytes(padding):
                raise Rejected
            scan_content(payload)
            next_header = stream.tell()
        # tarfile can stop at an invalid header following an otherwise valid member.
        if archive.offset != next_header:
            raise Rejected
        stream.seek(next_header)
        tail = stream.read()
        if len(tail) < 2 * tarfile.BLOCKSIZE or len(tail) % tarfile.BLOCKSIZE or tail.strip(b"\0"):
            raise Rejected
    if not required <= seen:
        raise Rejected
    return seen


def scan_npm(path: Path, required: str, patterns: list[re.Pattern[str]], scan_content: Callable[[bytes], None]) -> None:
    if any(not name.startswith("package/") for name in scan_tarball(path, {required}, patterns, scan_content)):
        raise Rejected


def scan_github_archive(path: Path, patterns: list[re.Pattern[str]], scan_content: Callable[[bytes], None], extra_members: set[str] | None = None) -> None:
    expected = set(GITHUB_ARCHIVE_MEMBERS) | (extra_members or set())
    if scan_tarball(path, expected, patterns, scan_content) != expected:
        raise Rejected


def scan_github_manifest(path: Path, version: str, scan_content: Callable[[bytes], None]) -> None:
    manifest = path.read_bytes()
    scan_content(manifest)
    if manifest != github_checksum_manifest(path.parent, version):
        raise Rejected


def check_wheel_metadata(data: bytes, expected_version: str) -> None:
    header = data.decode("utf-8").replace("\r\n", "\n").split("\n\n", 1)[0]
    versions = [line.split(":", 1)[1].strip() for line in header.splitlines() if line.startswith("Version:")]
    if versions != [expected_version]:
        raise Rejected


def scan_wheel(
    path: Path,
    required: str,
    patterns: list[re.Pattern[str]],
    scan_content: Callable[[bytes], None],
    expected_version: str | None = None,
) -> None:
    seen: set[str] = set()
    metadata_name = f"{WHEEL_DISTRIBUTION}-{expected_version}.dist-info/METADATA" if expected_version is not None else None
    metadata_seen = False
    with path.open("rb") as stream:
        footer_offset = stream.seek(-ZIP_END.size, os.SEEK_END)
        footer = stream.read(ZIP_END.size)
        signature, disk, directory_disk, disk_count, count, directory_size, directory_offset, comment = ZIP_END.unpack(footer)
        if (
            signature != b"PK\x05\x06"
            or disk or directory_disk or comment
            or not count or count != disk_count
            or directory_offset + directory_size != footer_offset
        ):
            raise Rejected
        scan_content(footer)
        next_local, next_central = 0, directory_offset
        for _ in range(count):
            stream.seek(next_central)
            central = stream.read(ZIP_CENTRAL.size)
            (
                signature, _made_by, version, flags, method, modified_time, modified_date,
                crc, compressed_size, size, name_length, extra, comment, member_disk,
                _internal_mode, mode, local_offset,
            ) = ZIP_CENTRAL.unpack(central)
            if (
                signature != b"PK\x01\x02"
                or version not in (10, 20)
                or flags or extra or comment or member_disk
                or stat.S_IFMT(mode >> 16) not in (0, stat.S_IFREG)
                or method not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or local_offset != next_local
                or stream.tell() + name_length > footer_offset
            ):
                raise Rejected
            name_bytes = stream.read(name_length)
            name = name_bytes.decode("ascii")
            check_member(name, seen, patterns)
            if name == required and not size:
                raise Rejected
            scan_content(central)
            next_central = stream.tell()

            stream.seek(local_offset)
            local = stream.read(ZIP_LOCAL.size)
            expected_local = ZIP_LOCAL.pack(
                b"PK\x03\x04", version, flags, method, modified_time, modified_date,
                crc, compressed_size, size, name_length, 0,
            )
            if local != expected_local or stream.read(name_length) != name_bytes:
                raise Rejected
            scan_content(local)
            next_local = stream.tell() + compressed_size
            if next_local > directory_offset:
                raise Rejected
            payload = stream.read(compressed_size)
            if method == zipfile.ZIP_DEFLATED:
                decoder = zlib.decompressobj(-zlib.MAX_WBITS)
                payload = decoder.decompress(payload, size + 1)
                if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                    raise Rejected
            if len(payload) != size or zlib.crc32(payload) != crc:
                raise Rejected
            if expected_version is not None:
                if ".dist-info/" in name and not name.startswith(f"{WHEEL_DISTRIBUTION}-{expected_version}.dist-info/"):
                    raise Rejected
                if ".data/" in name and not name.startswith(f"{WHEEL_DISTRIBUTION}-{expected_version}.data/"):
                    raise Rejected
                if name == metadata_name:
                    check_wheel_metadata(payload, expected_version)
                    metadata_seen = True
            scan_content(payload)
        if next_local != directory_offset or next_central != footer_offset:
            raise Rejected
    if required not in seen or (metadata_name is not None and not metadata_seen):
        raise Rejected


def scan_binary(path: Path, scan_content: Callable[[bytes], None]) -> None:
    data = path.read_bytes()
    if not data:
        raise Rejected
    scan_content(data)


def scan_artifact(
    root: Path,
    name: str,
    identity: str,
    patterns: list[re.Pattern[str]],
    scan: Callable[[Path], None],
) -> bool:
    try:
        path = root / name
        check_text(name, patterns)
        check_text(path.name, patterns)
        if any(parent.is_symlink() or not parent.is_dir() for parent in path.parents if parent.is_relative_to(root)):
            raise Rejected
        if path.is_symlink() or not path.is_file():
            raise Rejected
        scan(path)
    except Exception:
        # Parser errors and policy matches can contain protected values or untrusted names.
        print(f"Release artifact rejected: {identity}.", file=sys.stderr)
        return False
    return True


def scan_release(root: Path, version: str, patterns: list[re.Pattern[str]], ref_type: str) -> bool:
    # The same binary bytes can appear in the raw build and multiple packages.
    scanned: set[bytes] = set()

    def scan_content(data: bytes) -> None:
        digest = hashlib.sha256(data).digest()
        if digest not in scanned:
            check_content(data, patterns)
            scanned.add(digest)

    wheel_ver = pypi_version(version)
    wheels = {platform: wheel_filename(version, tags) for platform, tags in PLATFORMS.items()}
    inventories = {"npm": {"main.tgz", *(f"{platform}.tgz" for platform in PLATFORMS)}, "pypi": set(wheels.values())}
    if ref_type == "tag":
        inventories["github"] = {"SHA256SUMS", *(github_archive_filename(version, platform) for platform in PLATFORMS)}
    elif (root / "github").exists() or (root / "github").is_symlink():
        print("Release artifact inventory rejected: github.", file=sys.stderr)
        return False
    for kind, expected in inventories.items():
        try:
            directory = root / kind
            if root.is_symlink() or directory.is_symlink() or {entry.name for entry in directory.iterdir()} != expected:
                raise Rejected
        except (OSError, Rejected):
            print(f"Release artifact inventory rejected: {kind}.", file=sys.stderr)
            return False

    if not scan_artifact(
        root, "npm/main.tgz", "npm launcher", patterns, lambda path: scan_npm(path, "package/launcher.js", patterns, scan_content)
    ):
        return False
    for platform, wheel in wheels.items():
        if not scan_artifact(root, f"bin/{platform}/{COMMAND}", f"raw {platform}", patterns, lambda path: scan_binary(path, scan_content)):
            return False
        if not scan_artifact(
            root, f"npm/{platform}.tgz", f"npm {platform}", patterns, lambda path: scan_npm(path, f"package/{COMMAND}", patterns, scan_content)
        ):
            return False
        script = f"{WHEEL_DISTRIBUTION}-{wheel_ver}.data/scripts/{COMMAND}"
        if not scan_artifact(
            root, f"pypi/{wheel}", f"PyPI {platform}", patterns,
            lambda path, expected=wheel_ver: scan_wheel(path, script, patterns, scan_content, expected),
        ):
            return False
        if ref_type == "tag":
            extra_members: set[str] = set()
            if platform.startswith("darwin-"):
                try:
                    with tarfile.open(root / "npm" / f"{platform}.tgz", "r:gz") as npm:
                        if "package/libscro_se.dylib" in npm.getnames():
                            extra_members.add("libscro_se.dylib")
                except (OSError, tarfile.TarError):
                    pass
            if not scan_artifact(
                root, f"github/{github_archive_filename(version, platform)}", f"GitHub {platform}", patterns,
                lambda path, extra=extra_members: scan_github_archive(path, patterns, scan_content, extra),
            ):
                return False
    if ref_type == "tag" and not scan_artifact(
        root, "github/SHA256SUMS", "GitHub checksums", patterns, lambda path: scan_github_manifest(path, version, scan_content)
    ):
        return False
    return True


def main() -> int:
    ref_type = sys.argv[3] if len(sys.argv) == 4 else "branch"
    if (
        len(sys.argv) not in (3, 4)
        or not VERSION_RE.fullmatch(sys.argv[2])
        or ref_type not in ("branch", "tag")
    ):
        print("Release artifact guard input rejected.", file=sys.stderr)
        return 1
    lines = os.environ.get(POLICY_ENV, "").splitlines()
    try:
        patterns = [re.compile(line) for line in lines if line.strip() and not line.startswith("#")]
        if not patterns:
            raise Rejected
    except (re.error, Rejected, OverflowError, RecursionError):
        print("Release artifact guard policy missing or invalid.", file=sys.stderr)
        return 1
    if not scan_release(Path(sys.argv[1]), sys.argv[2], patterns, ref_type):
        return 1
    print("Release artifacts passed the guard.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
