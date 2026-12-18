"""Compose read-only publisher admission, validation and signed local preparation."""

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from types import MappingProxyType

from package_fingerprint import git
from package_release_contract import CONTRACTS
from publication_admission import ApprovedSource, admit_publication
from publication_result import PublicationResult
from publisher_candidate import Candidate, PreparationError, extract_candidates, require
from publisher_metadata import (
    DATABASES, MAX_SIGNATURE, METADATA_FILES, METADATA_PATHS, PUBLIC_KEY, SIGNING_PRIMARY,
    SIGNING_SUBKEY, Entry, MetadataRevision, expect_head, gpg, metadata_head, read_databases, read_revision,
    save_revision, verify_signature,
)
from publisher_github import metadata_limit
from publisher_pool import Inventory, read_inventory, verify_pool


@dataclass(frozen=True)
class PreparedPublication:
    approved: ApprovedSource
    inventory: Inventory
    candidates: dict[str, Candidate]
    base: MetadataRevision
    predecessor_files: Mapping[str, bytes]
    successor_files: dict[str, bytes]
    predecessor_entries: dict[str, Entry]
    successor_entries: dict[str, Entry]


def signature_path(payload):
    return payload.with_name(payload.name + ".sig")


def verification_keyring(root, revision, directory, *, git_timeout=None):
    directory.mkdir(mode=0o700)
    options = {} if git_timeout is None else {"timeout": git_timeout}
    public_key = git(root, "show", f"{revision}:{PUBLIC_KEY}", **options).encode() + b"\n"
    gpg(directory, "--no-autostart", "--import", input_data=public_key)
    return partial(verify_signature, directory, subkey=SIGNING_SUBKEY, primary=SIGNING_PRIMARY)


def metadata_bytes(directory):
    files = {}
    for path, name in METADATA_PATHS.items():
        fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f"Not regular metadata: {path}")
            limit = metadata_limit(path)
            data = stream.read(limit + 1)
            require(0 < len(data) <= limit, f"Metadata exceeds size bounds: {path}")
            files[path] = data
    return files


def verify_metadata(directory, verify):
    for name in DATABASES:
        payload = directory / name
        signature = signature_path(payload)
        require(payload.is_file() and signature.is_file() and not payload.is_symlink()
                and not signature.is_symlink() and 0 < signature.stat().st_size <= MAX_SIGNATURE,
                "Missing or malformed regular metadata file or signature")
        verify(payload, signature)
    return read_databases(directory)


def assert_candidate_bytes(candidate):
    require(not candidate.path.is_symlink(), "Validated candidate must still be a regular package")
    with candidate.path.open("rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_size == candidate.size
                and hashlib.file_digest(stream, "sha256").hexdigest() == candidate.sha256,
                f"Validated candidate bytes changed: {candidate.path.name}")


def verify_successor(predecessor, successor, candidates, verify):
    require(successor.keys() == predecessor.keys() | candidates.keys(),
            "Successor has unauthorized additions or removals")
    for identity in predecessor.keys() - candidates.keys():
        require(successor[identity] == predecessor[identity],
                f"Successor modified unrelated package metadata: {identity}")
    for identity, candidate in candidates.items():
        entry = successor[identity]
        assert_candidate_bytes(candidate)
        sig = signature_path(candidate.path)
        verify(candidate.path, sig)
        with sig.open("rb") as source:
            embedded = source.read(MAX_SIGNATURE + 1)
        require((entry.filename, entry.version, entry.architecture, entry.size, entry.sha256, entry.signature)
                == (candidate.path.name, candidate.version, candidate.architecture,
                    candidate.size, candidate.sha256, embedded),
                f"Successor metadata does not match signed candidate: {identity}")


def build_successor(predecessor_dir, predecessor, candidates, directory, sign, verify):
    """Run native incremental repo-add after all read-only checks have passed."""
    directory.mkdir(mode=0o700)
    for candidate in candidates.values():
        assert_candidate_bytes(candidate)
        payload = candidate.path
        signature = signature_path(payload)
        sign(payload, signature)
    with tempfile.TemporaryDirectory(prefix="repo-add-", dir=directory.parent) as temporary:
        scratch = Path(temporary)
        for name in DATABASES:
            shutil.copyfile(predecessor_dir / name, scratch / f"{name}.tar.zst")
        try:
            subprocess.run(
                ["repo-add", "--include-sigs", scratch / f"{DATABASES[0]}.tar.zst",
                 *(candidate.path for candidate in candidates.values())],
                cwd=scratch, env={**os.environ, "TMPDIR": str(scratch)}, stdin=subprocess.DEVNULL,
                capture_output=True, check=True, timeout=600,
            )
            for name in DATABASES:
                archive = scratch / f"{name}.tar.zst"
                require(stat.S_ISREG(archive.lstat().st_mode), "repo-add did not produce a regular archive")
                archive.rename(directory / name)
        except (OSError, subprocess.SubprocessError):
            raise PreparationError("Native incremental repo-add failed") from None
    for name in DATABASES:
        payload = directory / name
        sign(payload, signature_path(payload))
    require({path.name for path in directory.iterdir()} == set(METADATA_FILES),
            "Successor must contain exactly four metadata files")
    successor = verify_metadata(directory, verify)
    verify_successor(predecessor, successor, candidates, verify)
    return successor


@contextmanager
def prepare_publication(api, public, *, root, package, inputs, selected_source,
                        artifact_id, archive, sign, gameshell=None, environ=None, result=None):
    """Yield verified local files while retaining the exact predecessor and ZIP."""
    result = PublicationResult() if result is None else result
    root = Path(root).resolve()
    with tempfile.TemporaryDirectory(prefix="packages-publisher-", dir="/tmp") as temporary:
        workspace = Path(temporary).resolve()
        require(not workspace.is_relative_to(root), "Publisher workspace must be outside the checkout")
        snapshot = workspace / "admitted.zip"
        result.reason = "admission_rejected"
        approved = admit_publication(
            api, root=root, package=package, inputs=inputs, selected_source=selected_source,
            artifact_id=artifact_id, archive=archive, environ=environ, snapshot=snapshot,
        )
        result.record_approved(approved)
        result.reason = "candidate_verification_failed"
        template = None
        if package == "noctalia-custom":
            template = git(root, "show", f"{approved.revision}:arch/{package}/PKGBUILD.in") + "\n"
        candidates = extract_candidates(
            approved, snapshot, workspace / "candidate", gameshell=gameshell, template=template
        )
        result.packages = {name: candidate.version for name, candidate in candidates.items()}
        result.reason = "predecessor_verification_failed"
        predecessor_dir = workspace / "predecessor"
        head = metadata_head(api)
        result.expected_head = result.predecessor = result.observed_head = head
        base = read_revision(api, head)
        predecessor_files = MappingProxyType(save_revision(public, base, predecessor_dir))
        keyring = workspace / "verification-keyring"
        verify = verification_keyring(root, approved.revision, keyring)
        predecessor = verify_metadata(predecessor_dir, verify)
        result.reason = "release_inventory_verification_failed"
        inventory = read_inventory(api)
        result.release_id = inventory.release_id
        verify_pool(inventory, predecessor, approved.package, candidates)
        result.reason = "predecessor_public_unconfirmed"
        result.public_head = head
        result.public_converged = public.converge(predecessor_files)
        expect_head(api, base.oid)
        if not result.public_converged:
            result.owner_attention = True
            raise PreparationError("Authoritative predecessor metadata has not converged publicly")
        result.reason = "successor_preparation_failed"
        successor = workspace / "successor"
        successor_entries = build_successor(predecessor_dir, predecessor, candidates, successor, sign, verify)
        successor_files = metadata_bytes(successor)
        result.reason = None
        yield PreparedPublication(
            approved, inventory, candidates, base,
            predecessor_files, successor_files, predecessor, successor_entries,
        )
