"""Plan read-only retention for authenticated generations in the unified package pool."""

import json
from collections import defaultdict
from dataclasses import dataclass
from functools import cache, cmp_to_key
from types import MappingProxyType

from package_release_contract import CONTRACTS
from pool_history import (
    FAMILY_BY_PACKAGE, AssetIdentity, AuthenticatedPair, PackageIdentity, VerifiedMetadata,
    asset_family, asset_identity, match_assets, validate_inventory,
)
from publisher_candidate import require
from publisher_github import MAX_ASSET_BYTES, MAX_SIGNATURE
from publisher_pool import ASSET_LIMIT, vercmp

BATCH_LIMIT = 12


@dataclass(frozen=True)
class RetentionPolicy:
    previous: MappingProxyType
    nominal_historical_versions: int
    nominal_assets: int


def validate_policy(data):
    fields = {"schema_version", "default_previous_versions", "previous_versions"}
    require(isinstance(data, dict) and data.keys() == fields
            and type(data["schema_version"]) is int and data["schema_version"] == 1,
            "Unsupported retention policy schema")
    counts = data["previous_versions"]
    require(sum(len(spec.required) + len(spec.optional) for spec in CONTRACTS.values())
            == len(FAMILY_BY_PACKAGE) and all(family in spec.required for family, spec in CONTRACTS.items()),
            "Inconsistent package family registry")
    require(isinstance(counts, dict) and counts.keys() == FAMILY_BY_PACKAGE.keys(),
            "Retention policy must cover exactly the registered package identities")
    require(all(type(count) is int and count >= 0
                for count in (*counts.values(), data["default_previous_versions"])),
            "Retention allowances must be nonnegative integers")
    previous = {}
    for family, contract in sorted(CONTRACTS.items()):
        allowances = {counts[name] for name in contract.required + contract.optional}
        require(len(allowances) == 1, f"Conflicting retention allowances for {family}")
        previous[family], = allowances
    historical = sum(counts.values())
    return RetentionPolicy(MappingProxyType(previous), historical, 2 * (len(counts) + historical))


def load_policy(path):
    def unique_fields(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs), "Duplicate retention policy field")
        return fields

    return validate_policy(json.loads(path.read_text(), object_pairs_hook=unique_fields))


@dataclass(frozen=True)
class Generation:
    family: str
    version: str
    status: str
    packages: tuple[PackageIdentity, ...]
    assets: tuple[AssetIdentity, ...]
    missing_required: tuple[str, ...]
    missing_assets: tuple[str, ...]
    protection: tuple[str, ...]
    version_equivalent: bool


@dataclass(frozen=True)
class UnresolvedAsset:
    asset: AssetIdentity
    family: str | None
    reason: str


@dataclass(frozen=True)
class Capacity:
    assets: int
    ceiling: int
    free: int
    free_after_batch: int
    nominal_assets: int


@dataclass(frozen=True)
class RetentionPlan:
    release_id: int
    retention_allowances: tuple[tuple[str, int], ...]
    protection_sources: tuple[tuple[str, str], ...]
    generations: tuple[Generation, ...]
    protected_assets: tuple[AssetIdentity, ...]
    unresolved_assets: tuple[UnresolvedAsset, ...]
    unassessed_assets: tuple[AssetIdentity, ...]
    eligible: tuple[Generation, ...]
    batch: tuple[Generation, ...]
    batch_limit: int
    capacity: Capacity


def metadata_groups(snapshot):
    require(isinstance(snapshot, VerifiedMetadata) and isinstance(snapshot.source, str)
            and snapshot.source and len(snapshot.packages) <= len(FAMILY_BY_PACKAGE)
            and len({package.name for package in snapshot.packages}) == len(snapshot.packages),
            "Expected verified signed metadata with unique registered package identities")
    groups = defaultdict(list)
    for package in snapshot.packages:
        groups[package.family, package.version].append(package)
    return groups


def protected_packages(inventory, current, predecessor, legacy, legacy_enabled):
    require(type(legacy_enabled) is bool and (legacy is not None) == legacy_enabled,
            "Expected verified legacy protection exactly when enabled")
    sources = [("current", current), ("predecessor", predecessor)]
    if legacy_enabled:
        sources.append(("legacy", legacy))
    active = {}
    packages = {}
    revisions = {}
    roles = defaultdict(set)
    for role, snapshot in sources:
        groups = metadata_groups(snapshot)
        records = frozenset(snapshot.packages)
        require(revisions.setdefault(snapshot.source, records) == records,
                "Contradictory signed metadata for one protection source")
        require(len({family for family, _ in groups}) == len(groups),
                f"Incompatible family versions in {role} metadata")
        for (family, version), members in groups.items():
            if role == "current":
                require(set(CONTRACTS[family].required) <= {package.name for package in members},
                        f"Incomplete active family: {family}")
                active[family] = version
            for package in members:
                require(packages.setdefault(package.filename, package) == package,
                        f"Contradictory protected package identity: {package.filename}")
                assets = match_assets(inventory, package)
                require(assets is not None and len(assets) == 2,
                        f"Unresolved {role} package or signature: {package.filename}")
                roles[package].add(role)
    return active, roles, tuple((role, snapshot.source) for role, snapshot in sources)


def historical_packages(inventory, families, direct, historical):
    records = set()
    for pair in direct:
        require(isinstance(pair, AuthenticatedPair) and pair.release_id == inventory.release_id
                and len(pair.assets) == 2 and match_assets(inventory, pair.package) == pair.assets,
                "Direct authentication differs from the supplied release inventory")
        require(pair.package.family in families, "Direct authentication is outside the planning scope")
        records.add(pair.package)
    for snapshot in historical:
        for (family, _), packages in metadata_groups(snapshot).items():
            if family not in families:
                continue
            matched = [(package, match_assets(inventory, package)) for package in packages]
            if any(assets for _, assets in matched):
                # Keep evidence of a missing required member only when the same signed
                # generation identifies at least one exact survivor.
                records.update(package for package, assets in matched
                               if assets or assets == () and package.name in CONTRACTS[family].required)
    return records


def unresolved_reason(inventory, asset):
    if asset.state != "uploaded":
        return "not_uploaded"
    if asset.digest is None:
        return "missing_sha256"
    signature = asset.name.endswith(".sig")
    other = inventory.assets.get(asset.name.removesuffix(".sig") if signature else asset.name + ".sig")
    if other is None:
        return "unverified_remainder"
    if not (other.state == "uploaded" and other.digest is not None
            and asset.size <= (MAX_SIGNATURE if signature else MAX_ASSET_BYTES)
            and other.size <= (MAX_ASSET_BYTES if signature else MAX_SIGNATURE)):
        return "unusable_pair"
    return "authentication_required"


def family_generations(family, groups, active, keep, protection, blocked, collisions, compare):
    versions = sorted(sorted(groups), key=cmp_to_key(compare))
    equivalent = {
        version
        for left, right in zip(versions, versions[1:])
        if compare(left, right) == 0
        for version in (left, right)
    }
    required = set(CONTRACTS[family].required)
    generations = []
    newer_complete = 0
    for version in reversed(versions):
        members = groups[version]
        packages = tuple(sorted(members, key=lambda item: (
            item.name, item.size, item.sha256, item.signature_size, item.signature_sha256,
        )))
        assets = tuple(sorted({asset for package in packages for asset in members[package]},
                              key=lambda asset: asset.name))
        roles = tuple(sorted({role for package in packages for role in protection.get(package, ())}))
        missing_required = tuple(sorted(required - {item.name for item in packages if len(members[item]) == 2}))
        missing_assets = tuple(sorted({
            name for package in packages for name, _, _ in package.expected_assets()
        } - {asset.name for asset in assets}))
        complete = not missing_required and not missing_assets
        ambiguous = version in equivalent or any(package.filename in collisions for package in packages)
        order = None
        if active is not None:
            order = 0 if version == active else compare(version, active)
        if version == active:
            status = "active"
        elif roles:
            status = "protected"
        elif ambiguous:
            status = "ambiguous"
        elif order is None or order > 0:
            status = "no_active_version" if order is None else "newer_than_active"
        elif complete and newer_complete < keep:
            status = "retained"
        elif blocked or equivalent:
            status = "held" if complete else "incomplete"
        elif complete:
            status = "expired"
        elif (newer_complete >= keep and assets
              and required <= {package.name for package in packages}):
            status = "expired_remainder"
        else:
            status = "incomplete"
        if order == -1 and complete and not ambiguous:
            newer_complete += 1
        generations.append(Generation(family, version, status, packages, assets, missing_required,
                                      missing_assets, roles, version in equivalent))
    return tuple(reversed(generations))


def plan_retention(policy, inventory, *, current, predecessor, legacy_enabled, legacy=None,
                   direct=(), historical=(), family=None, batch_limit=BATCH_LIMIT):
    """Compute eligibility against one complete inventory and explicit signed protection sources."""
    validate_inventory(inventory)
    require(family is None or family in CONTRACTS, "Unknown retention family")
    require(type(batch_limit) is int and 0 <= batch_limit <= BATCH_LIMIT, "Invalid retention batch limit")
    require(len(direct) <= ASSET_LIMIT // 2 and len(historical) <= ASSET_LIMIT,
            "Historical authentication evidence exceeds inventory bounds")
    families = tuple(sorted(CONTRACTS)) if family is None else (family,)
    active, protection, sources = protected_packages(inventory, current, predecessor, legacy, legacy_enabled)
    records = historical_packages(inventory, families, direct, historical) | protection.keys()
    by_filename = defaultdict(set)
    for package in records:
        by_filename[package.filename].add(package)
    collisions = {name for name, packages in by_filename.items() if len(packages) > 1}
    ambiguous_assets = collisions | {name + ".sig" for name in collisions}
    protected = set()
    claimed = set()
    groups = defaultdict(lambda: defaultdict(dict))
    for package in records:
        assets = match_assets(inventory, package)
        claimed.update(asset.name for asset in assets)
        if package in protection:
            protected.update(assets)
        if package.family in families:
            groups[package.family][package.version][package] = assets

    unresolved = []
    unassessed = []
    blocked = set()
    for name, record in sorted(inventory.assets.items()):
        asset = asset_identity(name, record)
        owner = asset_family(name)
        if name in ambiguous_assets:
            reason = "filename_collision"
        elif name in claimed:
            continue
        elif owner is None:
            reason = "unrecognized_asset"
        elif owner not in families:
            unassessed.append(asset)
            continue
        else:
            reason = unresolved_reason(inventory, asset)
        unresolved.append(UnresolvedAsset(asset, owner, reason))
        blocked.add(owner)

    compare = cache(vercmp)
    generations = tuple(
        generation
        for owner in families
        for generation in family_generations(owner, groups[owner], active.get(owner), policy.previous[owner],
                                             protection, owner in blocked, collisions, compare)
    )
    for generation in generations:
        if generation.protection:
            protected.update(generation.assets)
    eligible = tuple(generation for generation in generations
                     if generation.status in {"expired", "expired_remainder"})
    batch = []
    remaining = batch_limit
    for generation in eligible:
        if len(generation.assets) <= remaining:
            batch.append(generation)
            remaining -= len(generation.assets)

    count = len(inventory.assets)
    free = ASSET_LIMIT - count
    capacity = Capacity(count, ASSET_LIMIT, free, free + batch_limit - remaining, policy.nominal_assets)
    allowances = tuple((owner, policy.previous[owner]) for owner in families)
    return RetentionPlan(inventory.release_id, allowances, sources, generations,
                         tuple(sorted(protected, key=lambda asset: asset.name)), tuple(unresolved),
                         tuple(unassessed), eligible, tuple(batch), batch_limit, capacity)
