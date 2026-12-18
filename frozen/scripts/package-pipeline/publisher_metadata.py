"""Retrieve and inspect signed Pacman metadata without extracting its archive paths."""

import base64
import hashlib
import io
import re
import subprocess
import tarfile
from dataclasses import dataclass

from publisher_candidate import PreparationError, SHA256, ZSTD_MAGIC, filename, read_native, require
from publisher_github import (
    MAX_COMPRESSED, MAX_SIGNATURE, METADATA_PATHS, METADATA_REF, OID, REPO_PATH, metadata_limit,
)
from publisher_public import PublicMetadata

DATABASES = ("t4t3z0r.db", "t4t3z0r.files")
METADATA_FILES = tuple(METADATA_PATHS.values())
SIGNING_SUBKEY = "A2A5AEC28C6D94EF2FB3EC75AC3E97B561D89610"
SIGNING_PRIMARY = "7701018443210874A455D4EF3511E55A86954C48"
PUBLIC_KEY = "arch/keys/t4t3z0r-package-signing.asc"
MAX_UNCOMPRESSED = 64 * 1024 * 1024
MAX_PACKAGES = 150  # Each active package needs two of at most 300 assets.


@dataclass(frozen=True)
class MetadataRevision:
    oid: str
    parents: tuple[str, ...]
    message: str
    entries: dict

    def unrelated_tree(self):
        """Compare everything outside the four files, excluding their container's derived OID."""
        return {path: (kind, mode, None if path == "x86_64" and kind == "tree" else sha, size)
                for path, (kind, mode, sha, size) in self.entries.items() if path not in METADATA_PATHS}

    def matches(self, files):
        return files.keys() == METADATA_PATHS.keys() and all(
            regular_blob(self.entries.get(path), path) and self.entries[path][2:] == (
                git_blob(content), len(content),
            ) for path, content in files.items()
        )


class CompetingHead(PreparationError):
    def __init__(self, expected, observed):
        super().__init__("Unexpected authoritative metadata head")
        self.expected = expected
        self.observed = observed


def git_blob(content):
    digest = hashlib.sha1(f"blob {len(content)}\0".encode(), usedforsecurity=False)
    digest.update(content)
    return digest.hexdigest()


def regular_blob(blob, path):
    return (blob is not None and blob[0] == "blob" and blob[1] in {"100644", "100755"}
            and type(blob[3]) is int and 0 < blob[3] <= metadata_limit(path))


def metadata_head(api, *, recovery=False):
    ref = api.get(METADATA_REF, recovery=recovery) if recovery else api.get(METADATA_REF)
    target = ref.get("object")
    require(ref.get("ref") == "refs/heads/repo-metadata" and isinstance(target, dict)
            and target.get("type") == "commit", "Missing authoritative repo-metadata head")
    head = target.get("sha")
    require(isinstance(head, str) and OID.fullmatch(head), "Invalid repo-metadata head")
    return head


def expect_head(api, expected, *, recovery=False):
    observed = metadata_head(api, recovery=recovery)
    if observed != expected:
        raise CompetingHead(expected, observed)


def read_revision(api, head, *, recovery=False):
    require(isinstance(head, str) and OID.fullmatch(head), "Invalid immutable metadata revision")
    get = (lambda endpoint: api.get(endpoint, recovery=True)) if recovery else api.get
    commit = get(f"{REPO_PATH}/git/commits/{head}")
    tree = commit.get("tree")
    tree_id = tree.get("sha") if isinstance(tree, dict) else None
    require(commit.get("sha") == head and isinstance(tree_id, str) and OID.fullmatch(tree_id),
            "Metadata commit does not identify its Git tree")
    parents = commit.get("parents")
    message = commit.get("message")
    require(isinstance(message, str) and isinstance(parents, list) and all(
        isinstance(parent, dict) and isinstance(parent.get("sha"), str) and OID.fullmatch(parent["sha"])
        for parent in parents
    ), "Incomplete immutable metadata commit identity")
    tree = get(f"{REPO_PATH}/git/trees/{tree_id}?recursive=1")
    entries = tree.get("tree")
    require(tree.get("sha") == tree_id and tree.get("truncated") is False
            and isinstance(entries, list), "Incomplete metadata Git tree")
    result = {}
    for entry in entries:
        require(isinstance(entry, dict), "Malformed metadata Git tree entry")
        path, kind, mode, sha, size = (entry.get(key) for key in ("path", "type", "mode", "sha", "size"))
        require(isinstance(path, str) and path and path not in result
                and isinstance(kind, str) and kind in {"blob", "tree", "commit"}
                and isinstance(mode, str) and re.fullmatch(r"[0-7]{6}", mode)
                and isinstance(sha, str) and OID.fullmatch(sha)
                and (size is None or type(size) is int and size >= 0),
                "Malformed or duplicate metadata Git tree entry")
        result[path] = (kind, mode, sha, size)
    return MetadataRevision(head, tuple(parent["sha"] for parent in parents), message, result)


def save_revision(public, revision, directory):
    for path in METADATA_PATHS:
        require(path in revision.entries, "Missing required predecessor metadata")
        require(regular_blob(revision.entries[path], path), f"Missing or malformed regular predecessor blob: {path}")
    directory.mkdir(mode=0o700)
    files = {}
    for path, name in METADATA_PATHS.items():
        _, _, digest, size = revision.entries[path]
        content = public.get(revision.oid, path, size)
        require(git_blob(content) == digest, f"Predecessor bytes differ from Git blob: {path}")
        with (directory / name).open("xb") as output:
            output.write(content)
        files[path] = content
    return files


def get_predecessor(api, public, directory):
    """Keep the exact four blobs at the observed metadata head for later restoration."""
    revision = read_revision(api, metadata_head(api))
    save_revision(public, revision, directory)
    return revision.oid


def gpg(home, *args, input_data=None):
    try:
        return subprocess.run(
            ["gpg", "--no-options", "--homedir", home, "--batch", "--no-tty", *args],
            input=input_data, stdin=subprocess.DEVNULL if input_data is None else None,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise PreparationError("GnuPG operation failed") from None


def verify_signature(home, payload, signature, *, subkey, primary):
    require(signature.is_file() and not signature.is_symlink()
            and 0 < signature.stat().st_size <= MAX_SIGNATURE, "Expected a regular detached signature")
    status = gpg(home, "--no-auto-key-retrieve", "--status-fd", "1", "--verify", signature, payload)
    records = [line.split() for line in status.splitlines() if line.startswith(b"[GNUPG:] ")]
    valid = [row for row in records if row[1:2] == [b"VALIDSIG"]]
    require(len(valid) == 1 and len(valid[0]) == 12 and valid[0][2] == subkey.encode()
            and valid[0][10:] == [b"00", primary.encode()]
            and not any(row[1:2] in ([b"REVKEYSIG"], [b"EXPKEYSIG"], [b"EXPSIG"]) for row in records),
            "Expected exactly one valid detached signature from the required signing subkey")


def sign_detached(home, payload, signature, *, subkey, passphrase):
    """Use an already provisioned key. A passphrase is read only from stdin."""
    require(re.fullmatch(r"[0-9A-F]{40}", subkey) and isinstance(passphrase, bytes)
            and b"\n" not in passphrase and b"\r" not in passphrase,
            "Invalid signing subkey or passphrase input")
    require(not signature.exists() and not signature.is_symlink(), "Signature output already exists")
    gpg(home, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
        "--local-user", subkey + "!", "--output", signature, "--detach-sign", payload,
        input_data=passphrase + b"\n")


@dataclass(frozen=True)
class Entry:
    filename: str
    version: str
    architecture: str
    size: int
    sha256: str
    signature: bytes
    desc: bytes
    files: bytes


def archive_members(path, *, file_list):
    with path.open("rb") as source:
        require(path.stat().st_size <= MAX_COMPRESSED and source.read(4) == ZSTD_MAGIC,
                "Repository metadata must use zstd and fit the compressed byte limit")
    raw = read_native(["zstd", "-qdc", "--memory=128MB", "--", path], MAX_UNCOMPRESSED)
    entries = {}
    seen = set()
    expected = {"desc", "files"} if file_list else {"desc"}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                name = member.name.removeprefix("./")
                parts = name.split("/")
                require(name not in seen and len(parts) <= 2
                        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+:-]*", parts[0]),
                        "Unsafe or duplicate metadata archive member")
                seen.add(name)
                members = entries.setdefault(parts[0], {})
                require(len(entries) <= MAX_PACKAGES, "Too many packages in predecessor metadata")
                if len(parts) == 1:
                    require(member.isdir() and member.size == 0, "Expected metadata package directory")
                else:
                    require(parts[1] in expected and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                            and 0 < member.size <= MAX_COMPRESSED, "Unexpected metadata archive member")
                    with archive.extractfile(member) as source:
                        members[parts[1]] = source.read()
            padding = raw[archive.offset:]
            require(len(padding) >= 1024 and not any(padding), "Invalid metadata archive ending")
    except (tarfile.TarError, ValueError, OSError) as error:
        if isinstance(error, PreparationError):
            raise
        raise PreparationError("Malformed metadata tar archive") from None
    require(all(members.keys() == expected for members in entries.values()),
            "Incomplete metadata archive entry")
    return entries


def description(raw):
    try:
        text = raw.decode("utf-8")
        require(text.endswith("\n\n") and "\0" not in text and "\r" not in text,
                "Malformed database description")
        fields = {}
        for block in text[:-2].split("\n\n"):
            lines = block.split("\n")
            tag = lines[0]
            require(re.fullmatch(r"%[A-Z0-9]+%", tag) and tag not in fields and len(lines) > 1,
                    "Malformed or duplicate database field")
            fields[tag] = lines[1:]
        required = ("%NAME%", "%VERSION%", "%ARCH%", "%FILENAME%", "%CSIZE%", "%SHA256SUM%", "%PGPSIG%")
        require(all(len(fields.get(tag, ())) == 1 for tag in required),
                "Missing trusted fields in database description")
        name, version, arch, package_file, size, digest, pgpsig = (fields[tag][0] for tag in required)
        sig = base64.b64decode(pgpsig, validate=True)
        require(filename(name, version, arch) == package_file and SHA256.fullmatch(digest)
                and re.fullmatch(r"[1-9][0-9]{0,11}", size) and 0 < len(sig) <= MAX_SIGNATURE,
                "Invalid package filename, digest, size or signature in database")
        return name, version, arch, package_file, int(size), digest, sig
    except (UnicodeError, ValueError) as error:
        if isinstance(error, PreparationError):
            raise
        raise PreparationError("Malformed database description encoding") from None


def read_databases(directory):
    db = archive_members(directory / DATABASES[0], file_list=False)
    files = archive_members(directory / DATABASES[1], file_list=True)
    require(db.keys() == files.keys(), "Database and file-list archive memberships differ")
    result = {}
    for folder, members in db.items():
        desc = members["desc"]
        file_desc, listing = files[folder]["desc"], files[folder]["files"]
        require(desc == file_desc, "Database and file-list descriptions differ")
        name, version, arch, package_file, size, digest, sig = description(desc)
        require(name not in result and folder == f"{name}-{version}",
                "Duplicate package identity or inconsistent metadata directory")
        paths = listing.split(b"\n")
        listed = paths[1:-1]
        require(paths[0] == b"%FILES%" and not paths[-1]
                and len(set(listed)) == len(listed) and all(
                    b"\0" not in path and all(part not in {b"", b".", b".."}
                    for part in path.removesuffix(b"/").split(b"/")) for path in listed
                ), "Malformed package file-list entry")
        result[name] = Entry(package_file, version, arch, size, digest, sig, desc, listing)
    return result
