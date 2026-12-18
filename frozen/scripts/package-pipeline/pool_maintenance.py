"""Execute one protected package-pool maintenance plan."""

import json
import os
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from package_fingerprint import git
from pool_history import asset_identity
from pool_maintenance_admission import GIT_TIMEOUT, admit_maintenance
from pool_maintenance_evidence import (
    SUPPORT_ASSETS, EvidenceBlocked, MetadataHistory, acquire_pair, deliver, direct_candidates,
    legacy_records, legacy_snapshot, selected_unresolved,
)
from pool_retention import load_policy, plan_retention, protected_packages
from publication_admission import check_main
from publication_preparation import verification_keyring
from publisher_github import (
    MAINTENANCE_CHECK_READS, MAINTENANCE_PER_DELETE, MAINTENANCE_REVISION_LIMIT,
    BudgetError, GitHub, PublisherAPIError,
)
from publisher_metadata import CompetingHead, expect_head
from publisher_pool import ASSET_LIMIT, Inventory, read_inventory
from publisher_public import PublicDeliveryError, PublicMetadata

OPERATION_ERRORS = (ValueError, OSError, subprocess.SubprocessError, PublisherAPIError)


class CompetingInventory(ValueError):
    pass


def asset_record(asset):
    return {"id": asset.id, "name": asset.name, "size": asset.size,
            "digest": asset.digest, "state": asset.state}


def generation_record(generation):
    return asdict(generation) | {"assets": [asset_record(asset) for asset in generation.assets]}


@dataclass
class MaintenanceResult:
    operation: str = "pool_maintenance"
    outcome: str = "admission_failed"
    reason: str = "maintenance_admission_rejected"
    mode: str | None = None
    family: str | None = None
    approved_revision: str | None = None
    expected_head: str | None = None
    observed_head: str | None = None
    predecessor: str | None = None
    restoration_source: str | None = None
    run_id: int | None = None
    run_attempt: int | None = None
    release_id: int | None = None
    plan: dict | None = None
    capacity: dict | None = None
    support_assets: list = field(default_factory=list)
    historical_revisions: list = field(default_factory=list)
    history_stop: str | None = None
    deleted: list = field(default_factory=list)
    remaining: list = field(default_factory=list)
    uncertain: list = field(default_factory=list)
    conflicting: list = field(default_factory=list)
    evidence_asset: dict | None = None
    owner_attention: bool = True
    requests: dict = field(default_factory=dict)

    @property
    def verified(self):
        return self.outcome in {"verified_completion", "verified_noop"}

    def record_inventory(self, inventory):
        self.capacity = {"release_id": inventory.release_id, "assets": len(inventory.assets),
                         "ceiling": ASSET_LIMIT, "free": ASSET_LIMIT - len(inventory.assets)}

    def record_plan(self, plan):
        self.plan = {
            "release_id": plan.release_id, "expected_head": self.expected_head, "family": self.family,
            "restoration_source": self.restoration_source,
            "protection_sources": dict(plan.protection_sources),
            "protected_assets": [asset_record(asset) for asset in plan.protected_assets],
            "generations": [generation_record(generation) for generation in plan.generations],
            "eligible_versions": [generation.version for generation in plan.eligible],
            "batch": [generation_record(generation) for generation in plan.batch],
            "unresolved": [asset_record(item.asset) | {"family": item.family, "reason": item.reason}
                           for item in plan.unresolved_assets if item.asset.name not in SUPPORT_ASSETS],
            "batch_limit": plan.batch_limit, "capacity": asdict(plan.capacity),
        }

    def confirm(self, asset):
        self.deleted.append(asset_record(asset))
        self.remaining.remove(asset_record(asset))

    def write(self, output):
        notification = {
            "title": "Package pool maintenance",
            "message": f"{self.family or 'Package pool'} {self.outcome.replace('_', ' ')}. "
                       f"{len(self.deleted)} confirmed deletions. "
                       f"Owner attention {'required' if self.owner_attention else 'none'}.",
        }
        output.write(json.dumps(asdict(self) | {"maintenance_verified": self.verified,
                                               "notification": notification}, sort_keys=True) + "\n")


def assess(policy, inventory, approved, protection, history, predecessor, result):
    historical = []
    direct = []

    def plan():
        return plan_retention(policy, inventory, **protection, family=approved.family,
                              historical=historical, direct=direct)

    current_plan = plan()
    result.record_plan(current_plan)
    if approved.historical_revisions:
        result.reason = "approved_historical_revision_unverified"
        if len(history.revisions.keys() | approved.historical_revisions) > MAINTENANCE_REVISION_LIMIT:
            raise EvidenceBlocked("metadata_revision_limit")
        for oid in approved.historical_revisions:
            historical.append(history.approved_history(oid, approved.head))
            result.historical_revisions.append(oid)
        current_plan = plan()
        result.record_plan(current_plan)
    if not selected_unresolved(current_plan, approved.family):
        return current_plan
    cursor = predecessor
    visited = set()
    while selected_unresolved(current_plan, approved.family) and len(cursor.parents) == 1:
        try:
            if cursor.oid in visited:
                raise EvidenceBlocked("historical_ancestry_repeated")
            visited.add(cursor.oid)
            cursor = history.parent(cursor)
            snapshot, _ = history.snapshot(cursor)
        except EvidenceBlocked as error:
            result.history_stop = error.reason
            break
        except BudgetError:
            raise
        except OPERATION_ERRORS:
            result.history_stop = "historical_snapshot_unverified"
            break
        if cursor.oid not in result.historical_revisions:
            historical.append(snapshot)
            result.historical_revisions.append(cursor.oid)
            current_plan = plan()
            result.record_plan(current_plan)

    unresolved = selected_unresolved(current_plan, approved.family)
    result.record_plan(current_plan)
    if any(item.reason != "authentication_required" for item in unresolved):
        raise EvidenceBlocked("unresolved_family_assets")
    try:
        for name in direct_candidates(inventory, unresolved):
            result.evidence_asset = asset_record(asset_identity(name, inventory.assets[name]))
            direct.append(acquire_pair(history.public, inventory, name, history.verify, history.workspace))
    except PublicDeliveryError as error:
        raise EvidenceBlocked(f"historical_delivery_{error.kind}") from None
    except EvidenceBlocked:
        raise
    except OPERATION_ERRORS:
        raise EvidenceBlocked("historical_pair_unverified") from None
    finally:
        if direct:
            current_plan = plan()
            result.record_plan(current_plan)
    result.evidence_asset = None
    return current_plan


def verify_inventory(api, result, expected, *, observed=None):
    observed = read_inventory(api) if observed is None else observed
    result.record_inventory(observed)
    if observed != expected:
        result.conflicting = [
            {"name": name,
             "expected": asset_record(asset_identity(name, expected.assets[name])) if name in expected.assets else None,
             "observed": asset_record(asset_identity(name, observed.assets[name])) if name in observed.assets else None}
            for name in sorted(expected.assets.keys() | observed.assets.keys())
            if expected.assets.get(name) != observed.assets.get(name)
        ]
        raise CompetingInventory("Release inventory changed")
    return observed


def verify_state(api, public, result, approved, files, expected, protection, *, observed=None):
    inventory = verify_inventory(api, result, expected, observed=observed)
    protected_packages(inventory, **protection)
    if not public.check_branch(files):
        raise EvidenceBlocked("public_metadata_unconfirmed")
    for name, asset in legacy_records(inventory):
        deliver(public, name, asset)
    check_main(api.get, approved.revision)
    expect_head(api, approved.head)


def execute_batch(api, public, result, approved, files, inventory, protection, plan, plan_output):
    targets = tuple(asset for generation in plan.batch for asset in generation.assets)
    protected_names = SUPPORT_ASSETS | {asset.name for asset in plan.protected_assets}
    if (plan.release_id != inventory.release_id or len({target.id for target in targets}) != len(targets)
            or any(target.name in protected_names or target.name not in inventory.assets
                   or asset_identity(target.name, inventory.assets[target.name]) != target for target in targets)):
        raise EvidenceBlocked("planned_asset_identity_unverified")
    result.remaining = [asset_record(asset) for asset in targets]
    if plan_output is not None:
        plan_output.write(json.dumps(result.plan, sort_keys=True) + "\n")
        plan_output.flush()

    result.reason = "maintenance_preflight_failed"
    reserve = MAINTENANCE_CHECK_READS
    if approved.delete and targets:
        reserve += MAINTENANCE_CHECK_READS + MAINTENANCE_PER_DELETE * len(targets)
    api.require_maintenance(reserve)
    verify_state(api, public, result, approved, files, inventory, protection)
    if not approved.delete or not targets:
        result.outcome = "verified_noop"
        result.reason = "inspection_only" if not approved.delete else "no_eligible_assets"
        return

    api.arm_maintenance(asset.id for asset in targets)
    expected = inventory
    for target in targets:
        result.reason = "deletion_precondition_failed"
        api.require_maintenance(MAINTENANCE_PER_DELETE + MAINTENANCE_CHECK_READS)
        verify_inventory(api, result, expected)
        expect_head(api, approved.head)
        after = Inventory(expected.release_id, {name: asset for name, asset in expected.assets.items()
                                               if name != target.name})
        try:
            api.delete_maintenance_asset(target.id)
        except BudgetError:
            raise
        except PublisherAPIError:
            result.reason = "ambiguous_deletion_unresolved"
            result.uncertain = [asset_record(target)]
            observed = read_inventory(api)
            result.record_inventory(observed)
            if observed == expected:
                expect_head(api, approved.head)
                raise EvidenceBlocked("ambiguous_deletion_unresolved") from None
            verify_inventory(api, result, after, observed=observed)
            result.confirm(target)
            result.uncertain.clear()
            result.reason = "maintenance_final_verification_failed"
            verify_state(api, public, result, approved, files, after, protection, observed=observed)
            if result.remaining:
                raise EvidenceBlocked("ambiguous_deletion_reconciled_batch_stopped") from None
            break
        result.confirm(target)
        expected = after
    else:
        result.reason = "maintenance_final_verification_failed"
        verify_state(api, public, result, approved, files, expected, protection)
    result.outcome = "verified_completion"
    result.reason = "batch_verified"


def maintain_pool(*, root, inputs, environ=None, api=None, public=None, plan_output=None):
    """Plan and optionally delete one fixed batch under fresh protected admission."""
    result = MaintenanceResult()
    environ = os.environ if environ is None else environ
    try:
        api = GitHub(maintenance=True) if api is None else api
        public = PublicMetadata(maintenance=True) if public is None else public
        root = Path(root).resolve()
        approved = admit_maintenance(api, root, inputs, environ)
        result.outcome = "precondition_failed"
        result.family, result.mode = approved.family, "delete" if approved.delete else "inspect"
        result.approved_revision, result.expected_head = approved.revision, approved.head
        result.run_id, result.run_attempt = approved.run_id, approved.run_attempt
        with tempfile.TemporaryDirectory(prefix="packages-maintenance-", dir="/tmp") as scratch:
            workspace = Path(scratch)
            result.reason = "maintenance_policy_or_keyring_unverified"
            policy_path = workspace / "retention.json"
            policy_path.write_text(git(root, "show", f"{approved.revision}:arch/packages/retention.json",
                                       timeout=GIT_TIMEOUT))
            policy = load_policy(policy_path)
            verify = verification_keyring(root, approved.revision, workspace / "public-keyring",
                                          git_timeout=GIT_TIMEOUT)
            history = MetadataHistory(api, public, verify, workspace)
            result.reason = "current_metadata_unverified"
            expect_head(api, approved.head)
            result.observed_head = approved.head
            revision = history.revision(approved.head)
            current, files = history.snapshot(revision, keep_files=True)
            if not public.converge(files):
                raise EvidenceBlocked("current_public_metadata_unconfirmed")
            result.reason = "recovery_predecessor_unverified"
            predecessor, result.restoration_source = history.predecessor(revision, files)
            result.predecessor = predecessor.oid
            previous, _ = history.snapshot(predecessor)
            result.reason = "release_inventory_unverified"
            inventory = read_inventory(api)
            result.release_id = inventory.release_id
            result.record_inventory(inventory)
            result.support_assets = [asset_record(asset_identity(name, inventory.assets[name]))
                                     for name in sorted(SUPPORT_ASSETS & inventory.assets.keys())]
            result.reason = "legacy_metadata_unverified"
            legacy = legacy_snapshot(public, inventory, verify, workspace)
            protection = dict(current=current, predecessor=previous, legacy_enabled=True, legacy=legacy)
            result.reason = "protection_references_unverified"
            protected_packages(inventory, **protection)
            result.reason = "historical_evidence_unverified"
            plan = assess(policy, inventory, approved, protection, history, predecessor, result)
            result.record_plan(plan)
            if selected_unresolved(plan, approved.family):
                raise EvidenceBlocked("unresolved_family_assets")
            if any(generation.version_equivalent for generation in plan.generations):
                raise EvidenceBlocked("ambiguous_family_versions")
            if not any(generation.status == "active" for generation in plan.generations):
                raise EvidenceBlocked("active_family_unestablished")
            execute_batch(api, public, result, approved, files, inventory, protection, plan, plan_output)
    except (CompetingHead, CompetingInventory) as error:
        result.outcome = "unexpected_competing_state"
        if isinstance(error, CompetingHead):
            result.observed_head = error.observed
            result.reason = "metadata_head_changed"
        else:
            result.reason = "release_inventory_changed"
    except (EvidenceBlocked, BudgetError) as error:
        if result.outcome != "admission_failed":
            result.outcome = "partial_maintenance" if result.deleted else "blocked"
        result.reason = error.reason if isinstance(error, EvidenceBlocked) else "api_budget_exhausted"
    except OPERATION_ERRORS:
        if result.deleted:
            result.outcome = "partial_maintenance"
        elif result.uncertain:
            result.outcome = "blocked"
    result.owner_attention = not result.verified or bool(result.plan and result.plan["unresolved"])
    result.requests = (api.report() if api is not None else {}) | (public.report() if public is not None else {})
    return result


def run_maintenance(*, output, **options):
    result = maintain_pool(**options)
    result.write(output)
    return 0 if result.verified else 1
