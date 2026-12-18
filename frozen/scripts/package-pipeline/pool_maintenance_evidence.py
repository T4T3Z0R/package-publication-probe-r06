"""Bounded metadata ancestry and local authentication for protected maintenance."""

import re
import tempfile
from pathlib import Path

from pool_history import authenticate_pair, read_signed_metadata
from publication_recovery import require_ancestor
from publisher_candidate import PreparationError
from publisher_github import MAINTENANCE_REVISION_LIMIT, METADATA_PATHS, metadata_limit
from publisher_metadata import read_revision, save_revision
from publisher_public import LEGACY_METADATA, MAINTENANCE_PAIR_BYTES, MAINTENANCE_PAIRS

SUPPORT_ASSETS = LEGACY_METADATA | {"SHA256SUMS", "t4t3z0r-package-signing.asc"}
TRANSITION = re.compile(r"(Publish|Restore) signed repository metadata \[packages-r02-[0-9a-f]{32}\]")


class EvidenceBlocked(PreparationError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def transition(revision):
    match = TRANSITION.fullmatch(revision.message.rstrip("\n"))
    return match[1] if match else None


class MetadataHistory:
    def __init__(self, api, public, verify, workspace):
        self.api = api
        self.public = public
        self.verify = verify
        self.workspace = workspace
        self.revisions = {}
        self.snapshots = {}

    def revision(self, oid):
        if oid not in self.revisions:
            if len(self.revisions) >= MAINTENANCE_REVISION_LIMIT:
                raise EvidenceBlocked("metadata_revision_limit")
            self.revisions[oid] = read_revision(self.api, oid)
        return self.revisions[oid]

    def parent(self, revision):
        if len(revision.parents) != 1 or revision.parents[0] == revision.oid:
            raise EvidenceBlocked("recovery_predecessor_unestablished")
        parent = self.revision(revision.parents[0])
        if parent.unrelated_tree() != revision.unrelated_tree():
            raise EvidenceBlocked("metadata_transition_changed_unrelated_paths")
        return parent

    def predecessor(self, current, files):
        """Trace a restoration to its exact source, then protect the previous state."""
        cursor = current
        seen = {cursor.oid}
        while transition(cursor) == "Restore":
            # A restoration's immediate parent is the superseded head.
            superseded = self.parent(cursor)
            if superseded.oid in seen:
                raise EvidenceBlocked("recovery_predecessor_unestablished")
            seen.add(superseded.oid)
            cursor = self.parent(superseded)
            while cursor.oid not in seen and not cursor.matches(files):
                if transition(cursor) is None:
                    raise EvidenceBlocked("restoration_source_unestablished")
                seen.add(cursor.oid)
                cursor = self.parent(cursor)
            if cursor.oid in seen:
                raise EvidenceBlocked("restoration_source_unestablished")
            seen.add(cursor.oid)
        if transition(cursor) != "Publish":
            raise EvidenceBlocked("recovery_predecessor_unestablished")
        predecessor = self.parent(cursor)
        if predecessor.oid in seen or predecessor.matches(files):
            raise EvidenceBlocked("recovery_predecessor_unestablished")
        return predecessor, cursor.oid if cursor.oid != current.oid else None

    def snapshot(self, revision, *, keep_files=False):
        if not keep_files and revision.oid in self.snapshots:
            return self.snapshots[revision.oid], None
        with tempfile.TemporaryDirectory(dir=self.workspace) as directory:
            path = Path(directory) / "metadata"
            files = save_revision(self.public, revision, path)
            verified = read_signed_metadata(path, self.verify, source=revision.oid)
        self.snapshots[revision.oid] = verified
        return verified, files if keep_files else None

    def approved_history(self, oid, head):
        require_ancestor(self.api, oid, head, recovery=False)
        return self.snapshot(self.revision(oid))[0]


def legacy_records(inventory):
    for name in sorted(LEGACY_METADATA):
        asset = inventory.assets.get(name)
        if (asset is None or asset.state != "uploaded" or asset.digest is None
                or not 0 < asset.size <= metadata_limit(name)):
            raise EvidenceBlocked("legacy_metadata_assets_unresolved")
        yield name, asset


def deliver(public, name, asset, directory=None):
    destination = None if directory is None else directory / name
    public.maintenance_asset(asset.public_url, name, asset.size, asset.digest.removeprefix("sha256:"),
                             destination=destination)


def legacy_snapshot(public, inventory, verify, workspace):
    with tempfile.TemporaryDirectory(dir=workspace) as directory:
        path = Path(directory)
        for name, asset in legacy_records(inventory):
            deliver(public, name, asset, path)
        return read_signed_metadata(path, verify, source=f"arch-repo:{inventory.release_id}:legacy")


def selected_unresolved(plan, family):
    return tuple(item for item in plan.unresolved_assets if item.family == family)


def direct_candidates(inventory, unresolved):
    names = sorted({item.asset.name.removesuffix(".sig") for item in unresolved
                    if item.reason == "authentication_required"})
    if len(names) > MAINTENANCE_PAIRS:
        raise EvidenceBlocked("historical_pair_limit")
    size = sum(inventory.assets[asset].size for name in names for asset in (name, name + ".sig"))
    if size > MAINTENANCE_PAIR_BYTES:
        raise EvidenceBlocked("historical_byte_limit")
    return names


def acquire_pair(public, inventory, name, verify, workspace):
    with tempfile.TemporaryDirectory(dir=workspace) as directory:
        path = Path(directory)
        signature = name + ".sig"
        deliver(public, name, inventory.assets[name], path)
        deliver(public, signature, inventory.assets[signature], path)
        return authenticate_pair(inventory, path / name, path / signature, verify)
