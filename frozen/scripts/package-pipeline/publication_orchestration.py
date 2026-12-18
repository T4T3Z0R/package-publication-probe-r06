"""Stage and publish one prepared family, or restore an exact signed revision."""

import hashlib
import json
import os
import secrets
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from publication_admission import AdmissionError, recheck_approved_source
from publication_preparation import prepare_publication
from publication_result import PublicationResult
from publisher_candidate import PreparationError, require
from publisher_github import (
    INVENTORY_READS, MAX_ASSET_BYTES, MAX_SIGNATURE, RESTORATION_READS,
    UPLOAD_LIMIT, BudgetError, GitHub, GraphQLApplicationError, HTTPError, PublisherAPIError,
)
from publisher_metadata import CompetingHead, expect_head, metadata_head, read_revision
from publisher_pool import ASSET_LIMIT, Asset, parse_asset, read_inventory, verify_retained
from publisher_public import PublicDeliveryError, PublicMetadata, asset_url_matches


OPERATION_ERRORS = (ValueError, PublisherAPIError, OSError, subprocess.SubprocessError)
FINAL_FORWARD_READS = INVENTORY_READS + 2  # inventory, metadata head, main


@dataclass(frozen=True)
class StagingFile:
    path: Path
    size: int
    digest: str

    def matches(self, asset):
        return (asset.state == "uploaded" and asset.size == self.size
                and asset.digest == f"sha256:{self.digest}"
                and asset_url_matches(asset.public_url, self.path.name))


class StagingError(PreparationError):
    def __init__(self, reason, *, preserve=False):
        super().__init__(reason)
        self.preserve = preserve


def staging_files(prepared):
    files = []
    for identity, candidate in prepared.candidates.items():
        entry = prepared.successor_entries[identity]
        require(entry.filename == candidate.path.name and (entry.size, entry.sha256) == (
            candidate.size, candidate.sha256,
        ), "Prepared metadata no longer identifies candidate bytes")
        files.extend((
            StagingFile(candidate.path, candidate.size, candidate.sha256),
            StagingFile(candidate.path.with_name(candidate.path.name + ".sig"), len(entry.signature),
                        hashlib.sha256(entry.signature).hexdigest()),
        ))
    require(0 < len(files) <= UPLOAD_LIMIT and len({item.path.name for item in files}) == len(files),
            "Prepared package and signature slots exceed limits or repeat")
    return files


def fixed_inventory(api, release_id, *, recovery=False):
    inventory = read_inventory(api, recovery=recovery)
    require(inventory.release_id == release_id, "Production arch-repo release changed")
    return inventory


def attempt_upload(api, public, release_id, item, occupied, staged, verified, remaining):
    name = item.path.name
    label = "packages-r02-" + secrets.token_hex(16)
    require(0 < item.size <= (MAX_SIGNATURE if name.endswith(".sig") else MAX_ASSET_BYTES),
            "Candidate asset exceeds upload byte limit")
    upload_error = None
    fd = os.open(item.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == item.size
                and hashlib.file_digest(stream, "sha256").hexdigest() == item.digest,
                "Prepared asset bytes changed before staging")
        stream.seek(0)
        try:
            record = api.upload_asset(release_id, name, stream, size=item.size, label=label)
            returned_name, asset = parse_asset(record)
            require(returned_name == name and asset.id not in occupied and asset.label == label
                    and item.matches(asset), "Upload response does not bind expected asset")
        except BudgetError:
            raise
        except (PublisherAPIError, PreparationError) as error:
            upload_error = error
    if upload_error is not None:
        if isinstance(upload_error, HTTPError) and upload_error.response.attempt.status == 422:
            raise StagingError("filename_collision") from None
        try:
            api.begin_upload_reconciliation()
            inventory = fixed_inventory(api, release_id)
        except OPERATION_ERRORS:
            raise StagingError("upload_unresolved", preserve=True) from None
        asset = inventory.assets.get(name)
        if asset is None:
            raise StagingError("upload_absent") from None
        if asset.id in occupied or asset.label != label:
            reason = "upload_incomplete_starter" if asset.state == "starter" else "upload_unresolved"
            raise StagingError(reason, preserve=True) from None
        if not item.matches(asset):
            staged[name] = asset  # The write-specific label established ownership.
            reason = "upload_incomplete_starter" if asset.state == "starter" else "upload_invalid_staging"
            raise StagingError(reason) from None

    # An exact receipt or write-specific label and immutable asset record bind ownership.
    staged[name] = asset
    occupied.add(asset.id)
    try:
        public.verify_asset(asset.public_url, name, item.size, item.digest)
    except PublicDeliveryError as error:
        raise StagingError(f"asset_delivery_{error.kind}") from None
    verified.append(name)
    if upload_error is not None:
        api.resume_after_verified_upload(rest_attempts=remaining + FINAL_FORWARD_READS)


def rejected_without_commit(error):
    if isinstance(error, BudgetError):
        return True  # Refused locally before transmission.
    if isinstance(error, HTTPError):
        return error.response.attempt.status in {400, 401, 403, 404, 422}
    if isinstance(error, GraphQLApplicationError):
        payload = error.response.json_object()
        data = payload.get("data")
        return (data in (None, {"createCommitOnBranch": None}) and all(
            item.get("type") in {"STALE_DATA", "FORBIDDEN", "NOT_FOUND", "UNPROCESSABLE"}
            for item in payload["errors"]
        ))
    return False


def publication_receipt(prepared):
    approved = prepared.approved
    return json.dumps({
        "schema": "packages-publication-v1",
        "package": approved.package,
        "infrastructure_revision": approved.revision,
        "selected_source": approved.selected_source,
        "source_tag_object": approved.source_tag_object,
        "source_commit": approved.source_commit,
        "run_id": approved.run_id,
        "run_attempt": approved.run_attempt,
        "artifact_id": approved.artifact_id,
        "artifact_digest": approved.artifact_digest,
        "packages": {candidate.path.name: candidate.sha256
                     for candidate in prepared.candidates.values()},
    }, sort_keys=True, separators=(",", ":"))


def attempt_commit(api, operation, base, files, *, provenance=None):
    """Read the authoritative outcome once, regardless of the mutation reply."""
    action = "Publish" if operation == "successor" else "Restore"
    message = f"{action} signed repository metadata [packages-r02-{secrets.token_hex(16)}]"
    if provenance is not None:
        message += "\n\n" + provenance
    receipt = None
    rejected = False
    try:
        receipt = api.commit_metadata(operation, expected_head=base.oid, message=message, additions=files.items())
    except PublisherAPIError as error:
        rejected = rejected_without_commit(error)
    observed = None
    try:
        observed = metadata_head(api, recovery=True)
        if observed == base.oid:
            return ("unchanged" if rejected else "unresolved"), observed, None
        if receipt is not None and observed != receipt:
            return "competing", observed, None
        revision = read_revision(api, observed, recovery=True)
        rechecked = metadata_head(api, recovery=True)
        if rechecked != observed:
            return "competing", rechecked, None
        if (revision.parents != (base.oid,) or revision.message.rstrip("\n") != message
                or revision.unrelated_tree() != base.unrelated_tree()):
            return "competing", observed, None
        return ("verified" if revision.matches(files) else "invalid"), observed, revision
    except OPERATION_ERRORS:
        return "unresolved", observed, None


def confirm_public(api, public, result, revision, files):
    result.public_head = revision.oid
    try:
        result.public_converged = public.converge(files)
        expect_head(api, revision.oid, recovery=True)
    except CompetingHead as error:
        result.observed_head = error.observed
        return "competing"
    except OPERATION_ERRORS:
        return "unresolved"
    return "verified" if result.public_converged else "unconfirmed"


def cleanup_staging(api, result, head, release_id, staged, referenced):
    """Delete only exact owned asset IDs while known signed metadata is authoritative."""
    issued = set()
    head_confirmed = False
    try:
        if staged:
            api.require_recovery(rest_attempts=2 + 2 * INVENTORY_READS + 2 * len(staged))
        expect_head(api, head, recovery=True)
        head_confirmed = True
        result.observed_head = head
        if not staged:
            return
        inventory = fixed_inventory(api, release_id, recovery=True)
        require(all(name not in referenced and inventory.assets.get(name) in (asset, None)
                    for name, asset in staged.items()), "Staging cleanup identities changed or are referenced")
        # An ID with a different name must be preserved too.
        inventory_ids = {asset.id: name for name, asset in inventory.assets.items()}
        require(all(inventory_ids.get(asset.id, name) == name for name, asset in staged.items()),
                "Staging cleanup asset was renamed")
        for name, asset in staged.items():
            if name not in inventory.assets:
                continue
            expect_head(api, head, recovery=True)
            issued.add(asset.id)
            try:
                api.delete_staged_asset(asset.id)
            except PublisherAPIError:
                pass  # Reconcile deletion once with inventory, including a lost reply.
        after = fixed_inventory(api, release_id, recovery=True)
        expect_head(api, head, recovery=True)
        remaining = {asset.id for asset in after.assets.values()}
        result.cleanup_removed = sorted(issued - remaining)
        result.cleanup_unverified = sorted({asset.id for asset in staged.values()} & remaining)
        result.cleanup = "failed" if result.cleanup_unverified else "verified"
    except CompetingHead as error:
        result.outcome = "unexpected_competing_state"
        result.reason = result.reason or "cleanup_head_changed"
        result.observed_head = error.observed
        result.cleanup = "stopped"
        result.cleanup_unverified = sorted(asset.id for asset in staged.values())
    except OPERATION_ERRORS:
        result.cleanup = "failed"
        result.cleanup_unverified = sorted(asset.id for asset in staged.values())
        if not head_confirmed:
            result.outcome = "unresolved"
    if result.cleanup in {"failed", "stopped"}:
        result.owner_attention = True


def restore_metadata(api, public, result, base, files, *, operator=False):
    operation = "operator_restoration" if operator else "restoration"
    state, head, revision = attempt_commit(api, operation, base, files)
    result.observed_head = head
    if state == "verified":
        result.restored = revision.oid
        state = confirm_public(api, public, result, revision, files)
    result.outcome, result.recovery = {
        "verified": ("predecessor_restored", "verified"),
        "unconfirmed": ("restoration_unconfirmed", "unconfirmed"),
        "unchanged": ("restoration_failed", "failed"),
        "invalid": ("restoration_failed", "failed"),
        "unresolved": ("restoration_unconfirmed", "unconfirmed"),
        "competing": ("unexpected_competing_state", "unconfirmed"),
    }[state]
    result.reason = None if state == "verified" else f"restoration_{state}"
    result.owner_attention = state != "verified"
    return state == "verified"


def publish_prepared(api, public, prepared, result):
    result.record_approved(prepared.approved)
    result.expected_head = result.predecessor = prepared.base.oid
    result.release_id = prepared.inventory.release_id
    result.packages = {name: candidate.version for name, candidate in prepared.candidates.items()}
    staged: dict[str, Asset] = {}
    head = prepared.base.oid
    inventory_id = result.release_id
    referenced = {name for entry in prepared.predecessor_entries.values()
                  for name in (entry.filename, entry.filename + ".sig")}
    try:
        files = staging_files(prepared)
        api.require_forward(rest_attempts=2 + INVENTORY_READS + len(files) + FINAL_FORWARD_READS)
        result.public_head = head
        result.public_converged = public.check_branch(prepared.predecessor_files)
        if not result.public_converged:
            raise StagingError("predecessor_public_unconfirmed")
        inventory = fixed_inventory(api, inventory_id)
        verify_retained(inventory, prepared.predecessor_entries)
        if any(item.path.name in inventory.assets for item in files):
            raise StagingError("filename_collision")
        require(len(inventory.assets) + len(files) <= ASSET_LIMIT, "Insufficient staging asset capacity")
        occupied = {asset.id for snapshot in (prepared.inventory, inventory) for asset in snapshot.assets.values()}
        expect_head(api, head)
        result.observed_head = head
        recheck_approved_source(api, prepared.approved)
        for index, item in enumerate(files):
            attempt_upload(api, public, inventory_id, item, occupied, staged,
                           result.public_verified_assets, len(files) - index - 1)
        inventory = fixed_inventory(api, inventory_id)
        verify_retained(inventory, prepared.predecessor_entries)
        require(all(inventory.assets.get(name) == asset for name, asset in staged.items()),
                "Verified staging assets changed before metadata publication")
        expect_head(api, head)
        recheck_approved_source(api, prepared.approved)
    except CompetingHead as error:
        result.outcome, result.observed_head = "unexpected_competing_state", error.observed
        result.reason = "metadata_head_changed"
        result.cleanup = "preserved" if staged else "not_needed"
        result.owner_attention = True
        return
    except OPERATION_ERRORS as error:
        result.outcome = "staging_failed_predecessor_preserved"
        if isinstance(error, StagingError):
            result.reason = str(error)
        elif isinstance(error, AdmissionError):
            result.reason = "approved_main_changed"
        elif isinstance(error, BudgetError):
            result.reason = "staging_capacity_unavailable"
        else:
            result.reason = "staging_precondition_failed"
        result.owner_attention = result.reason == "predecessor_public_unconfirmed"
        if isinstance(error, StagingError) and error.preserve:
            result.cleanup, result.owner_attention = "preserved", True
            try:
                expect_head(api, head, recovery=True)
                result.observed_head = head
            except CompetingHead as competing:
                result.outcome, result.observed_head = "unexpected_competing_state", competing.observed
            except OPERATION_ERRORS:
                result.outcome = "unresolved"
        else:
            cleanup_staging(api, result, head, inventory_id, staged, referenced)
        return
    finally:
        result.confirmed_assets = {name: asset.id for name, asset in staged.items()}

    # Convergence of the predecessor says nothing about delivery of the new revision.
    result.public_head = None
    result.public_converged = None
    state, observed, revision = attempt_commit(
        api, "successor", prepared.base, prepared.successor_files,
        provenance=publication_receipt(prepared),
    )
    result.observed_head = observed
    if revision is not None:
        result.successor = revision.oid
    if state == "unchanged":
        result.outcome, result.reason = "commit_rejected_predecessor_preserved", "successor_rejected"
        cleanup_staging(api, result, head, inventory_id, staged, referenced)
        return
    if state == "invalid":
        result.cleanup = "preserved"
        result.recovery = "failed"
        try:
            api.require_recovery(rest_attempts=RESTORATION_READS)
            # Preparation already authenticated the immutable bytes and decoded
            # entries. Check that the corresponding release assets still exist.
            verify_retained(fixed_inventory(api, inventory_id, recovery=True), prepared.predecessor_entries)
            expect_head(api, revision.oid, recovery=True)
        except CompetingHead as error:
            result.outcome, result.observed_head = "unexpected_competing_state", error.observed
            result.reason, result.owner_attention = "restoration_head_changed", True
            return
        except OPERATION_ERRORS:
            result.outcome, result.reason = "restoration_failed", "restoration_precondition"
            result.owner_attention = True
            return
        if restore_metadata(api, public, result, revision, prepared.predecessor_files):
            cleanup_staging(api, result, result.restored, inventory_id, staged, referenced)
        return
    if state == "verified":
        state = confirm_public(api, public, result, revision, prepared.successor_files)
        if state == "unresolved":
            state = "unconfirmed"
    result.outcome = {
        "verified": "published", "unconfirmed": "committed_but_unconfirmed",
        "competing": "unexpected_competing_state", "unresolved": "unresolved",
    }[state]
    if state != "verified":
        result.reason = f"successor_{state}"
        result.cleanup, result.owner_attention = "preserved", True


def publish(api=None, public=None, *, environ=None, **preparation):
    """Run admission through completion with one authenticated and one public reader."""
    environ = os.environ if environ is None else environ
    public = public if public is not None else PublicMetadata()
    result = PublicationResult.for_execution(environ, package=preparation.get("package"))
    completed = False
    try:
        if api is None:
            result.reason = "publisher_token_unavailable"
            api = GitHub()
            result.reason = None
        with prepare_publication(api, public, environ=environ, result=result, **preparation) as prepared:
            publish_prepared(api, public, prepared, result)
            completed = True
    except CompetingHead as error:
        result.expected_head = result.predecessor = error.expected
        result.outcome, result.observed_head = "unexpected_competing_state", error.observed
        result.reason = "metadata_head_changed"
        result.owner_attention = True
    except OPERATION_ERRORS:
        result.reason = result.reason or ("workspace_cleanup_failed" if completed else "preparation_failed")
    result.requests = (api.report() if api is not None else {}) | public.report()
    return result


def run_publisher(*, output, **publication):
    """Write one result and return the candidate publication exit code."""
    result = publish(**publication)
    result.write(output)
    return 0 if result.publication_verified else 1
