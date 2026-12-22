"""Builds the CLI's release artifacts at the version in ../package.json, under
the names in names.json:

- command: the command every package installs.
- npm: the npm package. Each platform package is named `<npm>-<platform>`.
- pypi: the PyPI project. When it differs from the command, its wheels also
  install a command of that name, so `uvx <pypi>` works.
- mcp: the MCP server's name in the official MCP Registry. The registry checks
  it as `mcpName` in the npm package's package.json and as an `mcp-name:` line
  in the PyPI description, so both carry it.

    python3 apps/cli/packaging/build.py OUT [branch|tag]

writes one binary per platform to OUT/bin, OUT/npm/main.tgz and one
OUT/npm/<platform>.tgz per platform, and one wheel per platform to OUT/pypi.
Each platform package and wheel carries THIRD_PARTY_NOTICES beside the
binary: the licenses of Bun and of every npm package bun bundled into it.
Tag builds also write the GitHub release downloads and checksums to OUT/github.
Run it from `gate/` after `bun install`; it reads Bun's license from GitHub.
"""

import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import string
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

PACKAGING = Path(__file__).resolve().parent
CLI = PACKAGING.parent
LICENSE = PACKAGING / "LICENSE"
NOTICE = PACKAGING / "NOTICE"
# The LGPL 2.0 text, the same for every Bun: Source/JavaScriptCore/COPYING.LIB of
# oven-sh/WebKit, copied at the commit Bun 1.4.4 builds (WEBKIT_VERSION in Bun's
# scripts/build/deps/webkit.ts).
JAVASCRIPTCORE_LICENSE = PACKAGING / "JavaScriptCore-COPYING.LIB"
LICENSE_FILE = re.compile(r"(LICEN[CS]E|COPYING|NOTICE|THIRD_PARTY_NOTICES)([.-].*)?", re.IGNORECASE)
NAMES = json.loads((PACKAGING / "names.json").read_text())
COMMAND, NPM, PYPI, MCP = NAMES["command"], NAMES["npm"], NAMES["pypi"], NAMES["mcp"]
WHEEL_DISTRIBUTION = re.sub(r"[-_.]+", "_", PYPI).lower()
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?")
GITHUB_ARCHIVE_MEMBERS = (COMMAND, "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES")
README = string.Template((PACKAGING / "README.md").read_text()).substitute(NAMES)
# npm's description and PyPI's Summary: scroDescription in site/pages.ts, after the package's role (C-scro-description-hardware-bound).
SUMMARY = f"CLI and MCP server for {COMMAND}, a self-hosted credential broker for AI coding agents: they use your keys without holding them, with hardware-bound tokens and passkey approvals."
SITE = "https://scro.dev"

# Wheel platform tags per bun target. The binaries declare macOS 13.0 as their
# minimum (LC_BUILD_VERSION) and need glibc 2.17 (their newest symbol version).
PLATFORMS = {
    "darwin-arm64": ["macosx_13_0_arm64"],
    "darwin-x64": ["macosx_13_0_x86_64"],
    "linux-x64": ["manylinux_2_17_x86_64", "manylinux2014_x86_64"],
    "linux-arm64": ["manylinux_2_17_aarch64", "manylinux2014_aarch64"],
}


def repository() -> str:
    """npm trusted publishing refuses a package whose repository.url is not the
    repository it publishes from, so the url comes from the checkout's origin."""
    origin = subprocess.run(["git", "remote", "get-url", "origin"], cwd=CLI, check=True, stdout=subprocess.PIPE, text=True)
    match = re.fullmatch(r"(?:https://|git@)github\.com[/:](.+?)(?:\.git)?", origin.stdout.strip())
    if not match:
        sys.exit(f"build.py: origin {origin.stdout.strip()!r} is not a GitHub repository")
    return f"https://github.com/{match[1]}"


def bundled_packages(metafile: Path) -> dict[str, Path]:
    """The npm packages bun bundled, as name@version to the package's directory,
    from the inputs of the metafile, whose paths are relative to the CLI."""
    packages = {}
    for source in json.loads(metafile.read_text())["inputs"]:
        head, separator, rest = source.rpartition("node_modules/")
        if not separator:
            continue
        name = "/".join(rest.split("/")[: 2 if rest.startswith("@") else 1])
        directory = CLI / head / "node_modules" / name
        manifest = json.loads((directory / "package.json").read_text())
        packages[f"{manifest['name']}@{manifest['version']}"] = directory
    return packages


def section(title: str, body: str) -> str:
    rule = "=" * 78
    return f"{rule}\n{title}\n{rule}\n\n{body.strip()}\n"


def third_party_notices(metafile: Path, bun: str, bun_license: str, repo: str) -> str:
    sections = [
        f"The {COMMAND} binary is built with `bun build --compile`. Besides {COMMAND}'s own code,\n"
        f"under LICENSE and NOTICE, it holds the Bun {bun} runtime and the npm packages below.\n",
        section(f"Bun {bun}", bun_license),
        section(
            "JavaScriptCore and WebCore: GNU Library General Public License, version 2",
            "Bun links JavaScriptCore and WebCore statically, as Bun's license above says. To relink\n"
            "this binary with a changed JavaScriptCore, build Bun with it as that license says, then\n"
            f"build this binary with that Bun from {COMMAND}'s source at this version's tag in\n"
            f"{repo}, with gate/apps/cli/packaging/build.py.\n\n" + JAVASCRIPTCORE_LICENSE.read_text(),
        ),
    ]
    for package, directory in sorted(bundled_packages(metafile).items()):
        files = sorted(path for path in directory.iterdir() if path.is_file() and LICENSE_FILE.fullmatch(path.name))
        if not files:
            sys.exit(f"build.py: {package}, which the {COMMAND} binary bundles, has no license file")
        license = json.loads((directory / "package.json").read_text()).get("license", "see below")
        sections.append(section(f"{package} ({license})", "\n\n".join(path.read_text() for path in files)))
    return "\n".join(sections)


def npm_pack(out: Path, tarball: str, manifest: dict[str, object], files: dict[str, Path]) -> None:
    stage = out / "stage" / tarball
    stage.mkdir(parents=True)
    (stage / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")
    for name, source in files.items():
        shutil.copy2(source, stage / name)
    packed = subprocess.run(["npm", "pack", "--json"], cwd=stage, check=True, stdout=subprocess.PIPE, text=True)
    # npm 11 prints a list of packed packages, npm 12 an object keyed by name.
    report = json.loads(packed.stdout)
    filename = (report[0] if isinstance(report, list) else report[manifest["name"]])["filename"]
    (stage / filename).rename(out / "npm" / f"{tarball}.tgz")


def record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def pypi_version(version: str) -> str:
    """Convert a validated semver version (X.Y.Z or X.Y.Z-rc.N) to PEP 440."""
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"version {version!r} is not X.Y.Z or X.Y.Z-rc.N")
    return version.replace("-rc.", "rc", 1)


def wheel_filename(version: str, tags: list[str]) -> str:
    return f"{WHEEL_DISTRIBUTION}-{pypi_version(version)}-py3-none-{'.'.join(tags)}.whl"


def wheel(out: Path, version: str, tags: list[str], binary: Path, notices: Path, repo: str, extra_scripts: dict[str, Path] | None = None) -> None:
    distribution = WHEEL_DISTRIBUTION
    wheel_ver = pypi_version(version)
    dist_info = f"{distribution}-{wheel_ver}.dist-info"
    metadata = (
        "Metadata-Version: 2.4\n"
        f"Name: {PYPI}\n"
        f"Version: {wheel_ver}\n"
        f"Summary: {SUMMARY}\n"
        "License-Expression: Apache-2.0\n"
        "License-File: LICENSE\n"
        "License-File: NOTICE\n"
        "License-File: THIRD_PARTY_NOTICES\n"
        f"Project-URL: Homepage, {SITE}/\n"
        f"Project-URL: Documentation, {SITE}/docs/\n"
        f"Project-URL: Source, {repo}\n"
        f"Project-URL: Issues, {repo}/issues\n"
        "Description-Content-Type: text/markdown\n"
        "\n"
        + README
        + f"\n<!-- mcp-name: {MCP} -->\n"
    )
    wheel_file = "Wheel-Version: 1.0\nGenerator: gate/apps/cli/packaging/build.py\nRoot-Is-Purelib: false\n"
    wheel_file += "".join(f"Tag: py3-none-{tag}\n" for tag in tags)
    # Installers put .data/scripts/ files in the environment's bin directory.
    scripts = f"{distribution}-{wheel_ver}.data/scripts"
    entries = [(f"{scripts}/{COMMAND}", binary.read_bytes(), 0o755)]
    for extra_name, extra_path in sorted((extra_scripts or {}).items()):
        entries.append((f"{scripts}/{extra_name}", extra_path.read_bytes(), 0o755))
    if PYPI != COMMAND:
        # Runs the binary beside it: a second copy would double the wheel.
        alias = f'#!/bin/sh\nexec "$(dirname "$(readlink -f "$0")")/{COMMAND}" "$@"\n'
        entries.append((f"{scripts}/{PYPI}", alias.encode(), 0o755))
    entries += [
        (f"{dist_info}/licenses/LICENSE", LICENSE.read_bytes(), 0o644),
        (f"{dist_info}/licenses/NOTICE", NOTICE.read_bytes(), 0o644),
        (f"{dist_info}/licenses/THIRD_PARTY_NOTICES", notices.read_bytes(), 0o644),
        (f"{dist_info}/METADATA", metadata.encode(), 0o644),
        (f"{dist_info}/WHEEL", wheel_file.encode(), 0o644),
    ]
    record = "".join(f"{path},{record_hash(data)},{len(data)}\n" for path, data, _ in entries)
    entries.append((f"{dist_info}/RECORD", (record + f"{dist_info}/RECORD,,\n").encode(), 0o644))
    with zipfile.ZipFile(out / wheel_filename(version, tags), "w") as archive:
        for path, data, mode in entries:
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def github_archive_filename(version: str, platform: str) -> str:
    return f"{COMMAND}-{version}-{platform}.tar.gz"


def github_checksum_manifest(directory: Path, version: str) -> bytes:
    lines = []
    for platform in sorted(PLATFORMS):
        filename = github_archive_filename(version, platform)
        with (directory / filename).open("rb") as asset:
            digest = hashlib.file_digest(asset, "sha256").hexdigest()
        lines.append(f"{digest}  {filename}\n")
    return "".join(lines).encode("ascii")


def build_github_assets(out: Path, version: str) -> None:
    destination = out / "github"
    destination.mkdir()
    for platform in PLATFORMS:
        with (
            tarfile.open(out / "npm" / f"{platform}.tgz", "r:gz") as npm,
            (destination / github_archive_filename(version, platform)).open("wb") as asset,
            gzip.GzipFile(filename="", fileobj=asset, mode="wb", compresslevel=6) as compressed,
            tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive,
        ):
            members = list(GITHUB_ARCHIVE_MEMBERS)
            if platform.startswith("darwin-") and "package/libscro_se.dylib" in npm.getnames():
                members.append("libscro_se.dylib")
            for name in members:
                original = npm.getmember(f"package/{name}")
                if original.type != tarfile.REGTYPE:
                    raise ValueError("Invalid member in npm platform package")
                member = tarfile.TarInfo(name)
                member.size, member.mode, member.mtime = original.size, original.mode, original.mtime
                data = npm.extractfile(original)
                if data is None:
                    raise ValueError("Missing member contents in npm platform package")
                with data:
                    archive.addfile(member, data)
    (destination / "SHA256SUMS").write_bytes(github_checksum_manifest(destination, version))


def main(out: Path, ref_type: str) -> None:
    version = json.loads((CLI / "package.json").read_text())["version"]
    if not VERSION_RE.fullmatch(version):
        sys.exit(f"build.py: version {version!r} in apps/cli/package.json is not X.Y.Z or X.Y.Z-rc.N")
    shutil.rmtree(out, ignore_errors=True)
    (out / "npm").mkdir(parents=True)
    (out / "pypi").mkdir()
    (out / "README.md").write_text(README)
    repo = repository()
    bun = subprocess.run(["bun", "--version"], check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    bun_license_url = f"https://raw.githubusercontent.com/oven-sh/bun/bun-v{bun}/LICENSE.md"
    bun_license = subprocess.run(["curl", "-fsSL", bun_license_url], check=True, stdout=subprocess.PIPE, text=True).stdout
    common = {
        "version": version,
        "license": "Apache-2.0",
        "repository": {"type": "git", "url": f"git+{repo}.git"},
        "publishConfig": {"access": "public"},
    }
    for platform, tags in PLATFORMS.items():
        binary = out / "bin" / platform / COMMAND
        metafile = out / "bin" / platform / "metafile.json"
        # Without the autoload flags, the binary loads the .env files of the directory it runs in
        # and runs its bunfig.toml preload (C451). src/compiled.test.ts checks this line.
        build = [
            "bun", "build", "--compile", "--no-compile-autoload-dotenv", "--no-compile-autoload-bunfig",
            f"--target=bun-{platform}", f"--metafile={metafile}", "src/bin.ts", "--outfile", binary,
        ]
        subprocess.run(build, cwd=CLI, check=True)
        notices = out / "bin" / platform / "THIRD_PARTY_NOTICES"
        notices.write_text(third_party_notices(metafile, bun, bun_license, repo))
        system, cpu = platform.split("-")
        manifest: dict[str, object] = {
            "name": f"{NPM}-{platform}",
            **common,
            "description": f"The {COMMAND} CLI binary for {platform}. Install {NPM}, which picks it.",
            "os": [system],
            "cpu": [cpu],
        }
        if system == "linux":
            manifest["libc"] = ["glibc"]
        files = {COMMAND: binary, "LICENSE": LICENSE, "NOTICE": NOTICE, "THIRD_PARTY_NOTICES": notices}
        extra_scripts: dict[str, Path] = {}
        se_libs_dir = os.environ.get("SCRO_SE_LIBS_DIR", "").strip()
        if se_libs_dir and system == "darwin":
            se_lib = Path(se_libs_dir) / platform / "libscro_se.dylib"
            if not se_lib.is_file():
                sys.exit(f"build.py: SCRO_SE_LIBS_DIR is set, but {se_lib} is missing")
            files["libscro_se.dylib"] = se_lib
            extra_scripts["libscro_se.dylib"] = se_lib
        npm_pack(out, platform, manifest, files)
        wheel(out / "pypi", version, tags, binary, notices, repo, extra_scripts)
    manifest = {
        "name": NPM,
        **common,
        "description": SUMMARY,
        "mcpName": MCP,
        "bin": {COMMAND: "launcher.js"},
        "optionalDependencies": {f"{NPM}-{platform}": version for platform in PLATFORMS},
    }
    files = {"launcher.js": PACKAGING / "launcher.js", "README.md": out / "README.md", "LICENSE": LICENSE, "NOTICE": NOTICE}
    npm_pack(out, "main", manifest, files)
    if ref_type == "tag":
        build_github_assets(out, version)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("ref_type", nargs="?", choices=("branch", "tag"), default="branch")
    args = parser.parse_args()
    main(args.out.resolve(), args.ref_type)
