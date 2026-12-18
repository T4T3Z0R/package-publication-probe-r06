"""Validate the exact candidate ZIP and extract only the admitted packages."""

import hashlib
import json
import os
import re
import selectors
import stat
import subprocess
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

from package_release_contract import CONTRACTS
from publication_admission import MAX_ARCHIVE_BYTES, verified_candidate_archive

NAME = re.compile(r"[a-z0-9][a-z0-9._+-]*")
PKGVER = r"[A-Za-z0-9][A-Za-z0-9._+]*"
VERSION = re.compile(rf"(?:[1-9][0-9]*:)?{PKGVER}-[1-9][0-9]*(?:\.[0-9]+)?")
SHA256 = re.compile(r"[0-9a-f]{64}")
PACKAGE_SUFFIX = ".pkg.tar.zst"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
EVIDENCE_LIMIT = 1024 * 1024
COMMON_EVIDENCE = {"package-SHA256SUMS"}
GENERATED_EVIDENCE = {
    "PKGINFO", "source-SHA256SUMS", "package-info.txt", "package-files.txt",
    "namcap-PKGBUILD.txt", "namcap-package.txt",
}
NOCTALIA_EVIDENCE = {"pacman-package-files.txt", "ldd.txt"}
EXTRA_EVIDENCE = {
    "gameshell": {"game-archive-SHA256SUMS"},
    "noctalia-custom": NOCTALIA_EVIDENCE | {
        "rendered-PKGBUILD", "rendered-SRCINFO", "custom-diff-stat.txt",
        "custom-diff-files.txt", "custom-commits.txt", "sensitive-files.txt",
        "noctalia-file.txt",
    },
    "noctalia-greeter-t4t3z0r": NOCTALIA_EVIDENCE | {"upstream-tag-verification.json"},
}
SOURCE_ARCHIVES = {
    "gameshell": "GameShell-source.tar.gz",
    "noctalia-custom": "noctalia-src.tar.gz",
    "noctalia-greeter-t4t3z0r": "noctalia-greeter-src.tar.gz",
}


class PreparationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise PreparationError(message)


def filename(name, version, architecture):
    require(NAME.fullmatch(name) and VERSION.fullmatch(version)
            and architecture in {"x86_64", "any"}, "Invalid package identity, version or architecture")
    return f"{name}-{version.split(':')[-1]}-{architecture}{PACKAGE_SUFFIX}"


def read_native(args, limit, *, timeout=30):
    """Read bounded native-tool stdout and require a successful exit."""
    deadline = time.monotonic() + timeout
    data = bytearray()
    try:
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise subprocess.TimeoutExpired(args, timeout)
                        chunk = os.read(process.stdout.fileno(), min(65536, limit + 1 - len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                        require(len(data) <= limit, f"{args[0]} output exceeds byte limit")
                require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0,
                        f"{args[0]} could not read package metadata")
            finally:
                if process.poll() is None:
                    process.kill()
    except (OSError, subprocess.TimeoutExpired):
        raise PreparationError(f"Cannot run {args[0]} to read package metadata") from None
    return bytes(data)


def package_info(path):
    with path.open("rb") as package:
        require(package.read(4) == ZSTD_MAGIC, "Candidate package must use zstd")
    raw = read_native(["bsdtar", "-xOf", path, ".PKGINFO"], EVIDENCE_LIMIT)
    fields = {}
    try:
        for line in raw.decode().splitlines():
            if not line or line.startswith("#"):
                continue
            match = re.fullmatch(r"([a-z][a-z0-9_]*) = (.*)", line)
            require(match is not None, "Malformed .PKGINFO assignment")
            key, value = match.groups()
            fields.setdefault(key, []).append(value)
    except UnicodeError:
        raise PreparationError("Malformed .PKGINFO encoding") from None
    require(all(len(fields.get(key, ())) == 1 for key in ("pkgname", "pkgver", "arch")),
            "Missing or duplicate package identity fields in .PKGINFO")
    return raw, *(fields[key][0] for key in ("pkgname", "pkgver", "arch"))


@dataclass(frozen=True)
class Candidate:
    name: str
    version: str
    architecture: str
    path: Path
    sha256: str
    size: int


@dataclass(frozen=True)
class GameShellOutputs:
    """Values from the same run's detect job, consumed by unsigned validation."""

    source_sha: str
    pkgver: str
    pkgrel: str
    package_file: str


def zip_members(archive, package, generated):
    candidates = {}
    evidence = {}
    seen = set()
    files = set()
    expanded = 0
    infos = archive.infolist()
    allowed = COMMON_EVIDENCE | (
        GENERATED_EVIDENCE | EXTRA_EVIDENCE[package] if generated else {"package-names.txt"}
    )
    require(len(infos) <= 16_000, "Candidate ZIP contains too many members")
    for info in infos:
        name = info.orig_filename.removesuffix("/")
        parts = name.split("/")
        kind = stat.S_IFMT(info.external_attr >> 16)
        require(name not in seen and info.orig_filename == info.filename
                and not re.search(r"[\\:\x00-\x1f\x7f]", name)
                and all(part and part not in {".", ".."} for part in parts)
                and not info.flag_bits & 1, "Unsafe or duplicate candidate ZIP member")
        seen.add(name)
        expanded += info.file_size
        require(expanded <= MAX_ARCHIVE_BYTES, "Expanded candidate ZIP exceeds byte limit")
        if info.is_dir():
            require(kind in (0, stat.S_IFDIR) and info.file_size == 0,
                    "Malformed candidate ZIP directory")
        else:
            require(kind in (0, stat.S_IFREG) and not info.external_attr & 0x10,
                    "Nonregular candidate ZIP member")
            files.add(name)
        if len(parts) == 2 and parts[0] == "candidate" and not info.is_dir():
            require(parts[1].endswith(PACKAGE_SUFFIX), "Unexpected candidate file or signing material")
            candidates[parts[1]] = info
        elif len(parts) == 2 and parts[0] == "evidence" and parts[1] in allowed and not info.is_dir():
            evidence[parts[1]] = info
        elif name in {"candidate", "evidence"} and info.is_dir():
            continue
        else:
            # Noctalia uploads the inspected package tree as diagnostic evidence.
            # Never extract it or use it as a candidate input.
            require(package.startswith("noctalia-") and parts[:2] == ["evidence", "package-root"]
                    and (len(parts) > 2 or info.is_dir())
                    and all(not part.startswith(".") for part in parts[2:])
                    and not re.search(r"\.(?:sig|asc|gpg|pgp|pem|key|p12|pkg\.tar(?:\.[^/]+)?)$",
                                      name, re.IGNORECASE),
                    "Unexpected candidate ZIP member or signing material")
    for name in seen:
        parts = name.split("/")
        require(not any("/".join(parts[:i]) in files for i in range(1, len(parts))),
                "Candidate ZIP file used as a directory")
    return candidates, evidence


def evidence_bytes(archive, evidence, name):
    info = evidence.get(name)
    require(info is not None and 0 < info.file_size <= EVIDENCE_LIMIT,
            f"Missing or oversized candidate evidence: {name}")
    return archive.read(info)


def source_checksum(read, evidence, filename):
    match = re.fullmatch(rb"([0-9a-f]{64})  " + re.escape(filename.encode()) + rb"\n",
                         read(evidence))
    require(match is not None, f"Malformed generated source checksum: {evidence}")
    return match[1].decode()


def expected_version(approved, read, gameshell, template):
    package = approved.package
    template_version = approved.recipe_version
    source_digest = source_checksum(read, "source-SHA256SUMS", SOURCE_ARCHIVES[package])
    if package == "gameshell":
        source_checksum(read, "game-archive-SHA256SUMS", "gameshell.sh")
        require(isinstance(gameshell, GameShellOutputs)
                and isinstance(gameshell.pkgver, str)
                and gameshell.source_sha == approved.selected_source
                and gameshell.pkgrel == template_version.rsplit("-", 1)[1],
                "Missing or inconsistent GameShell detection outputs")
        pkgver = gameshell.pkgver
        version = template_version.replace("@PKGVER@", pkgver)
        require(gameshell.package_file == filename("gameshell", version, "any"),
                "GameShell detection filename does not match approved version")
    elif package == "noctalia-custom":
        rendered = read("rendered-PKGBUILD").decode()
        pkgver = approved.pkgver
        require(isinstance(pkgver, str) and re.fullmatch(PKGVER, pkgver)
                and template is not None
                and rendered == template.replace("@PKGVER@", pkgver).replace("@SOURCE_SHA256@", source_digest),
                "Rendered Noctalia version does not match the approved commit and release")
    else:
        tag = json.loads(read("upstream-tag-verification.json"))
        verification = tag.get("verification") if isinstance(tag, dict) else None
        require(isinstance(verification, dict) and verification.get("verified") is True
                and verification.get("reason") == "valid" and tag.get("tag") == approved.selected_source
                and isinstance(approved.source_tag_object, str)
                and isinstance(approved.source_commit, str)
                and tag.get("tag_object") == approved.source_tag_object
                and tag.get("target") == approved.source_commit,
                "Invalid Noctalia Greeter annotated-tag evidence")
        pkgver = approved.selected_source.removeprefix("v").replace("-", "_")
    require(re.fullmatch(PKGVER, pkgver), "Invalid generated package version")
    return template_version.replace("@PKGVER@", pkgver)


def extract_candidates(approved, snapshot, directory, *, gameshell=None, template=None):
    contract = CONTRACTS[approved.package]
    generated = contract.recipe_style == "generated"
    directory.mkdir(mode=0o700)
    try:
        with verified_candidate_archive(snapshot, approved.archive_size,
                                        approved.artifact_digest) as stream, zipfile.ZipFile(stream) as archive:
            members, evidence = zip_members(archive, approved.package, generated)

            def read(name):
                return evidence_bytes(archive, evidence, name)

            checksums = {}
            for line in read("package-SHA256SUMS").decode().splitlines():
                match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._+-]+)", line)
                require(match is not None, "Malformed candidate checksums")
                digest, name = match.groups()
                require(name not in checksums, "Duplicate candidate checksum record")
                checksums[name] = digest
            require(checksums.keys() == members.keys(), "Candidate checksums do not cover exact package files")
            if generated:
                version = expected_version(approved, read, gameshell, template)
                saved_info = read("PKGINFO")
            else:
                names = read("package-names.txt").decode().splitlines()
                require(len(names) == len(members) and set(names) == members.keys(),
                        "Package name evidence does not match exact candidate files")
                version = approved.recipe_version

            allowed = set(contract.required + contract.optional)
            require(0 < len(members) <= len(allowed), "Unexpected candidate family size")
            candidates = {}
            for name, member in members.items():
                require(name in {filename(identity, version, contract.architecture) for identity in allowed},
                        "Unexpected package filename or unrelated package")
                path = directory / name
                digest = hashlib.sha256()
                with archive.open(member) as source, path.open("xb") as target:
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(block)
                        target.write(block)
                require(digest.hexdigest() == checksums[name], f"Candidate checksum mismatch: {name}")
                raw, identity, actual_version, architecture = package_info(path)
                require(identity not in candidates, "Duplicate candidate package identity")
                require(identity in allowed and actual_version == version
                        and architecture == contract.architecture
                        and filename(identity, actual_version, architecture) == name,
                        f"Package metadata disagrees with approved filename, version or architecture: {name}")
                if generated:
                    require(raw == saved_info, "Generated candidate .PKGINFO differs from validation evidence")
                candidates[identity] = Candidate(identity, actual_version, architecture, path,
                                                 checksums[name], member.file_size)
            require(set(contract.required) <= candidates.keys(), "Missing required candidate family member")
            return candidates
    except (OSError, RuntimeError, zipfile.BadZipFile, UnicodeError, NotImplementedError,
            json.JSONDecodeError):
        raise PreparationError("Cannot read candidate ZIP or its validation evidence") from None
