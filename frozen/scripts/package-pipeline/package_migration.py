"""Authenticate and copy one owner-approved snapshot of the legacy package history."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from contextlib import suppress
from dataclasses import asdict, dataclass, field
from pathlib import Path

from package_fingerprint import git
from package_migration_admission import GIT_TIMEOUT, active_job, admit_migration, verify_quiescence
from package_migration_transport import (
    COPY_READS, DESTINATION_ID, FULL_READS, HISTORY_BYTES, HISTORY_PREFIX, METADATA_REFS,
    RECONCILE_READS, MigrationGitHub, MigrationPublic,
)
from package_release_contract import CONTRACTS
from pool_history import asset_identity, authenticate_pair, match_assets
from pool_maintenance_evidence import SUPPORT_ASSETS, deliver, legacy_records, legacy_snapshot
from publication_admission import AdmissionError, check_main, require
from publication_preparation import verification_keyring
from publisher_candidate import PACKAGE_SUFFIX
from publisher_github import RELEASE_TAG, UPLOAD_LIMIT, BudgetError, PublisherAPIError
from publisher_metadata import PUBLIC_KEY
from publisher_pool import ASSET_LIMIT, Inventory, parse_asset, read_inventory
from publisher_public import asset_url_matches

KEY_BYTES = 64 * 1024


class Stopped(ValueError):
    def __init__(self, outcome, reason):
        self.outcome = outcome
        self.reason = reason


@dataclass
class MigrationResult:
    outcome: str = "admission_failed"
    reason: str = "migration_admission_rejected"
    mode: str | None = None
    approved_revision: str | None = None
    run_id: int | None = None
    run_attempt: int | None = None
    job_id: int | None = None
    approved_inventory_sha256: str | None = None
    observed_inventory_sha256: str | None = None
    destination_release_id: int = DESTINATION_ID
    plan: dict | None = None
    already_present: dict = field(default_factory=dict)
    confirmed_copies: dict = field(default_factory=dict)
    remaining: list = field(default_factory=list)
    unresolved: dict | None = None
    quiesced_writers: dict = field(default_factory=dict)
    requests: dict = field(default_factory=dict)

    @property
    def verified(self):
        return self.outcome in {"verified_completion", "already_migrated", "inspection"}

    def write(self, output):
        output.write(json.dumps(asdict(self) | {"migration_verified": self.verified}, sort_keys=True) + "\n")
        output.flush()


def record(name, asset):
    if asset is not None:
        return {key: value for key, value in asdict(asset_identity(name, asset)).items() if key != "label"}
    return None


def canonical_inventory(sources, dest):
    def encode(inventory):
        return [inventory.release_id, {name: asdict(asset) for name, asset in inventory.assets.items()}]

    evidence = {"sources": {tag: encode(inv) for tag, inv in sources.items()}, "destination": encode(dest)}
    return json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()


def inventory_digest(sources, dest):
    return hashlib.sha256(canonical_inventory(sources, dest)).hexdigest()


class Migration:
    def __init__(self, api, public, approved, result, root):
        self.api = api
        self.public = public
        self.approved = approved
        self.result = result
        self.root = root
        self.sources = {}
        self.expected = {}
        self.selected = {}

    def destination(self):
        inventory = read_inventory(self.api)
        require(inventory.release_id == DESTINATION_ID, "Unexpected migration destination")
        return inventory

    def source_snapshot(self, *, compare=False):
        releases = self.api.source_releases()
        if compare and releases != {tag: inv.release_id for tag, inv in self.sources.items()}:
            tag = next(tag for tag in sorted(releases.keys() | self.sources.keys())
                       if tag not in self.sources or releases.get(tag) != self.sources[tag].release_id)
            self.result.unresolved = {"tag": tag, "observed_release_id": releases.get(tag),
                                      "expected_release_id": self.sources[tag].release_id
                                      if tag in self.sources else None}
            raise Stopped("competing_state", "historical_releases_changed")
        snapshots = {}
        for tag in sorted(releases):
            inventory = self.api.source_inventory(tag)
            if compare:
                self.check_inventory(tag, releases[tag], self.sources[tag].assets, inventory.assets)
            snapshots[tag] = inventory
        return snapshots

    def check_inventory(self, tag, identity, expected, observed):
        if expected != observed:
            name = next(name for name in sorted(expected.keys() | observed.keys())
                        if expected.get(name) != observed.get(name))
            change = {"tag": tag, "release_id": identity, "name": name,
                      "expected": record(name, expected.get(name)), "observed": record(name, observed.get(name))}
            if self.result.unresolved is None:
                self.result.unresolved = change
            else:
                self.result.unresolved["competing_asset"] = change
            raise Stopped("competing_state", "release_inventory_changed")

    def transition(self, *, writer_checks=False):
        if writer_checks:
            approved = self.approved
            try:
                require(active_job(self.api.get, approved.revision, approved.run_id, approved.attempt)
                        == approved.job_id, "Migration job changed")
                writers = verify_quiescence(self.api)
                require(not self.result.quiesced_writers or writers == self.result.quiesced_writers,
                        "Legacy writer registration changed")
                self.result.quiesced_writers = writers
            except AdmissionError:
                raise Stopped("precondition_failed", "migration_job_or_legacy_writers_unverified") from None
        try:
            check_main(self.api.get, self.approved.revision)
        except AdmissionError:
            raise Stopped("competing_state", "main_revision_changed") from None
        response = self.api.get_response(METADATA_REFS)
        if response.links or response.json_value() != []:
            raise Stopped("competing_state", "pre_bootstrap_metadata_state_unverified")

    def check_legacy(self, inventory, snapshot):
        for package in snapshot.packages:
            retained = match_assets(inventory, package)
            if retained is None or len(retained) != 2:
                for name, size, digest in package.expected_assets():
                    actual = inventory.assets.get(name)
                    if actual is None or (actual.state, actual.size, actual.digest) != (
                            "uploaded", size, "sha256:" + digest):
                        self.result.unresolved = {"release_id": inventory.release_id, "name": name,
                                                  "observed": record(name, actual)}
                        break
                raise Stopped("precondition_failed", "legacy_package_reference_unverified")

    def check_public_legacy(self, inventory):
        for name, asset in legacy_records(inventory):
            self.result.unresolved = {"release_id": inventory.release_id, "asset": record(name, asset)}
            deliver(self.public, name, asset)
        self.result.unresolved = None

    def authenticate(self, workspace, verify):
        count = sum(len(inv.assets) for inv in self.sources.values())
        size = sum(asset.size for inv in self.sources.values() for asset in inv.assets.values())
        require(0 < count <= UPLOAD_LIMIT and 0 < size <= HISTORY_BYTES,
                "Historical inventory exceeds the migration batch or byte limit")
        pairs = []
        generations = defaultdict(set)
        for tag, inventory in self.sources.items():
            directory = workspace / tag
            directory.mkdir(mode=0o700)
            expected_name = tag.removeprefix(HISTORY_PREFIX)
            for name, asset in sorted(inventory.assets.items()):
                self.result.unresolved = {"tag": tag, "release_id": inventory.release_id,
                                          "asset": record(name, asset)}
                archive = name.removesuffix(".sig")
                require(archive.endswith(PACKAGE_SUFFIX)
                        and archive in inventory.assets and archive + ".sig" in inventory.assets,
                        "Incomplete original historical pair")
            for name, asset in sorted(inventory.assets.items()):
                if name.endswith(".sig"):
                    continue
                signature = name + ".sig"
                for part in (name, signature):
                    original = inventory.assets[part]
                    self.result.unresolved = {"tag": tag, "release_id": inventory.release_id,
                                              "asset": record(part, original)}
                    self.public.original(tag, part, original, destination=directory / part)
                self.result.unresolved = {"tag": tag, "release_id": inventory.release_id,
                                          "assets": [record(part, inventory.assets[part])
                                                     for part in (name, signature)]}
                pair = authenticate_pair(inventory, directory / name, directory / signature, verify)
                require(pair.package.name == expected_name, "Package identity differs from its historical tag")
                generation = (pair.package.family, pair.package.version)
                generations[generation].add(pair.package.name)
                pairs.append((tag, pair))
        for (family, version), names in generations.items():
            if not set(CONTRACTS[family].required) <= names:
                self.result.unresolved = {"family": family, "version": version,
                                          "missing_required": sorted(set(CONTRACTS[family].required) - names)}
                raise Stopped("precondition_failed", "incompatible_historical_family")
        self.result.unresolved = None
        return sorted(pairs, key=lambda entry: (
            entry[1].package.family, entry[1].package.version, entry[1].package.name
        ))

    @staticmethod
    def matches(source, dest):
        return (dest is not None and (dest.state, dest.size, dest.digest)
                == ("uploaded", source.size, source.digest)
                and asset_url_matches(dest.public_url, source.name))

    def plan(self, inventory, legacy, pairs, digest, workspace):
        candidates = []
        missing = []
        for tag, pair in pairs:
            for asset in pair.assets:
                name = asset.name
                require(name not in self.selected, "Conflicting original filenames")
                self.selected[name] = asset
                dest = inventory.assets.get(name)
                candidates.append({"source_tag": tag, "source_release_id": pair.release_id,
                                   "source_asset": record(name, asset), "destination_name": name,
                                   "destination_asset": record(name, dest),
                                   "package": asdict(pair.package) | {"family": pair.package.family}})
                if dest is None:
                    missing.append((tag, asset, workspace / tag / name))
        self.result.plan = {
            "approved_revision": self.approved.revision, "inventory_sha256": digest,
            "metadata_state": "pre_bootstrap", "destination_release_id": inventory.release_id,
            "sources": [{"tag": tag, "release_id": inv.release_id, "asset_count": len(inv.assets)}
                        for tag, inv in self.sources.items()],
            "candidates": candidates,
            "capacity": {"occupied": len(inventory.assets), "missing": len(missing), "ceiling": ASSET_LIMIT},
            "legacy_reference_count": len(legacy.packages),
            "support_assets": [record(name, inventory.assets[name]) for name in sorted(SUPPORT_ASSETS)],
        }
        self.result.remaining = [asset.name for _, asset, _ in missing]
        for name, source in self.selected.items():
            dest = inventory.assets.get(name)
            if dest is not None:
                self.result.unresolved = {"source": record(name, source), "destination": record(name, dest)}
                if not self.matches(source, dest):
                    raise Stopped("blocked", "destination_filename_collision")
                self.public.original(RELEASE_TAG, name, dest)
                self.result.already_present[name] = record(name, dest)
        self.result.unresolved = None
        if len(inventory.assets) + len(missing) > ASSET_LIMIT:
            raise Stopped("blocked", "destination_capacity_exhausted")
        return missing

    def verify_state(self, *, writer_checks):
        self.source_snapshot(compare=True)
        self.check_inventory(RELEASE_TAG, DESTINATION_ID, self.expected, self.destination().assets)
        self.transition(writer_checks=writer_checks)

    def copy_one(self, tag, source, path):
        self.api.require_budget(COPY_READS + RECONCILE_READS + FULL_READS)
        name = source.name
        try:
            inventory = self.api.source_inventory(tag, recheck=True)
        except ValueError:
            self.result.unresolved = {"tag": tag, "release_id": self.sources[tag].release_id,
                                      "asset": record(name, source)}
            raise Stopped("competing_state", "historical_release_unverified") from None
        self.check_inventory(tag, inventory.release_id, self.sources[tag].assets, inventory.assets)
        self.check_inventory(RELEASE_TAG, DESTINATION_ID, self.expected, self.destination().assets)
        self.transition(writer_checks=True)
        self.result.unresolved = {"source_tag": tag, "source_release_id": inventory.release_id,
                                  "source": record(name, source), "destination": None}
        occupied = {asset.id for asset in self.expected.values()} | {
            asset.id for inventory in self.sources.values() for asset in inventory.assets.values()
        }
        reconciled = False
        self.result.reason = "upload_pending"
        try:
            receipt = self.api.copy_asset(source, path)
            returned_name, dest = parse_asset(receipt)
            if returned_name != name or dest.id in occupied or not self.matches(source, dest):
                raise ValueError("Unexpected upload result")
        except (BudgetError, AdmissionError):
            self.result.unresolved = None
            raise
        except (PublisherAPIError, ValueError):
            self.result.reason = "upload_response_unresolved"
            actual = self.destination().assets
            dest = actual.get(name)
            self.result.unresolved["destination"] = record(name, dest)
            self.check_inventory(RELEASE_TAG, DESTINATION_ID, self.expected,
                                 {key: asset for key, asset in actual.items() if key != name})
            if dest is None:
                raise Stopped("uncertain", "upload_asset_absent")
            if dest.id in occupied or not self.matches(source, dest):
                raise Stopped("uncertain", "upload_starter" if dest.state == "starter" else "upload_asset_conflict")
            reconciled = True
        self.result.unresolved["destination"] = record(name, dest)
        self.result.reason = "uploaded_public_bytes_unverified"
        self.public.original(RELEASE_TAG, name, dest)
        self.expected[name] = dest
        self.result.confirmed_copies[name] = record(name, dest) | {"reconciled": reconciled}
        self.result.remaining.remove(name)
        self.result.unresolved = None
        return reconciled

    def execute(self, workspace, plan_output, inventory_output):
        result = self.result
        self.transition()
        result.reason = "historical_inventory_unverified"
        self.sources = self.source_snapshot()
        result.reason = "destination_inventory_unverified"
        inventory = self.destination()
        self.expected = dict(inventory.assets)
        canonical = canonical_inventory(self.sources, inventory)
        digest = hashlib.sha256(canonical).hexdigest()
        result.observed_inventory_sha256 = digest
        if self.approved.copy and digest != self.approved.inventory_sha256:
            raise Stopped("precondition_failed", "approved_inventory_changed")
        result.reason = "legacy_support_unverified"
        for name in sorted(SUPPORT_ASSETS):
            asset = inventory.assets.get(name)
            result.unresolved = {"release_id": inventory.release_id, "name": name,
                                 "observed": record(name, asset)}
            require(asset is not None and asset.state == "uploaded" and asset.digest is not None,
                    "Required legacy support is missing or incomplete")
        result.unresolved = None
        result.reason = "verification_key_unavailable"
        key = f"{self.approved.revision}:{PUBLIC_KEY}"
        require(0 < int(git(self.root, "cat-file", "-s", key, timeout=GIT_TIMEOUT)) <= KEY_BYTES,
                "Verification key exceeds the public key input limit")
        verify = verification_keyring(root=self.root, revision=self.approved.revision,
                                      directory=workspace / "verification-keyring", git_timeout=GIT_TIMEOUT)
        result.reason = "legacy_signed_metadata_unverified"
        legacy = legacy_snapshot(self.public, inventory, verify, workspace)
        require(bool(legacy.packages), "Empty signed legacy metadata")
        self.check_legacy(inventory, legacy)
        result.reason = "original_package_authentication_failed"
        pairs = self.authenticate(workspace, verify)
        result.reason = "destination_plan_unverified"
        missing = self.plan(inventory, legacy, pairs, digest, workspace)
        if plan_output is not None:
            plan_output.write(json.dumps(result.plan, sort_keys=True) + "\n")
            plan_output.flush()

        if self.approved.copy and missing:
            result.reason = "migration_preflight_failed"
            self.check_public_legacy(inventory)
            self.verify_state(writer_checks=True)
            self.api.arm_copy(asset for _, asset, _ in missing)
            for tag, asset, path in missing:
                result.reason = "mutation_preconditions_unverified"
                if self.copy_one(tag, asset, path):
                    break

        result.reason = "final_verification_failed"
        final = Inventory(inventory.release_id, self.expected)
        self.check_public_legacy(final)
        self.check_legacy(final, legacy)
        for name in self.selected:
            if name in final.assets:
                asset = final.assets[name]
                result.unresolved = {"release_id": final.release_id, "asset": record(name, asset)}
                self.public.original(RELEASE_TAG, name, asset)
        result.unresolved = None
        self.verify_state(writer_checks=self.approved.copy)
        if not self.approved.copy:
            result.outcome, result.reason = "inspection", "inspection_verified"
            if inventory_output is not None and all(
                asset.public_url is None or asset_url_matches(asset.public_url, name, tag=tag)
                for tag, release in (*self.sources.items(), (RELEASE_TAG, inventory))
                for name, asset in release.assets.items()
            ):
                # Export the admitted bytes only. Reporting must preserve the inspection outcome.
                with suppress(OSError):
                    inventory_output.write(canonical)
                    inventory_output.flush()
        elif result.remaining:
            result.outcome, result.reason = "partial_migration", "reconciled_upload_stopped_batch"
        elif result.confirmed_copies:
            result.outcome, result.reason = "verified_completion", "all_original_assets_verified"
        else:
            result.outcome, result.reason = "already_migrated", "all_original_assets_already_present"


def run_migration(*, root, inputs, output=None, plan_output=None, inventory_output=None):
    """Run one isolated protected migration or inspection and return its exit code."""
    if output is None:
        output = sys.stdout
    result = MigrationResult()
    api = public = None
    try:
        api = MigrationGitHub()
        public = MigrationPublic()
        root = Path(root).resolve()
        approved = admit_migration(api, root, inputs, os.environ)
        result.mode = "copy" if approved.copy else "inspect"
        result.approved_revision = approved.revision
        result.approved_inventory_sha256 = approved.inventory_sha256
        result.run_id, result.run_attempt, result.job_id = approved.run_id, approved.attempt, approved.job_id
        result.outcome, result.reason = "precondition_failed", "private_workspace_unavailable"
        migration = Migration(api, public, approved, result, root)
        with tempfile.TemporaryDirectory(prefix="package-history-migration-") as directory:
            migration.execute(Path(directory), plan_output, inventory_output)
    except Stopped as error:
        result.outcome, result.reason = error.outcome, error.reason
    except (PublisherAPIError, ValueError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        upload_pending = result.reason in {"upload_pending", "upload_response_unresolved",
                                           "uploaded_public_bytes_unverified"}
        if isinstance(error, KeyboardInterrupt):
            result.reason = "execution_interrupted"
        elif isinstance(error, BudgetError):
            result.reason = "local_rest_budget_exhausted"
        if upload_pending and result.unresolved is not None:
            result.outcome = "uncertain"
        elif result.confirmed_copies:
            result.outcome = "partial_migration"
        elif result.reason == "destination_plan_unverified" and result.unresolved:
            result.outcome = "blocked"
    finally:
        result.requests = (api.report() if api is not None else {}) | (public.report() if public is not None else {})
        result.write(output)
    return 0 if result.verified else 1
