"""Authenticate local package-pool evidence using the R02 publisher checks."""

import hashlib
import os
import re
import stat
from dataclasses import dataclass

from package_release_contract import CONTRACTS
from publication_preparation import signature_path, verify_metadata
from publisher_candidate import PACKAGE_SUFFIX, SHA256, filename, package_info, require
from publisher_github import MAX_ASSET_BYTES, MAX_SIGNATURE
from publisher_pool import ASSET_LIMIT, Asset, Inventory

FAMILY_BY_PACKAGE = {
    name: family
    for family, contract in CONTRACTS.items()
    for name in contract.required + contract.optional
}


@dataclass(frozen=True)
class PackageIdentity:
    name: str
    version: str
    architecture: str
    filename: str
    size: int
    sha256: str
    signature_size: int
    signature_sha256: str

    @property
    def family(self):
        return FAMILY_BY_PACKAGE[self.name]

    def expected_assets(self):
        return (
            (self.filename, self.size, self.sha256),
            (self.filename + ".sig", self.signature_size, self.signature_sha256),
        )


@dataclass(frozen=True)
class AssetIdentity:
    name: str
    id: int
    size: int
    digest: str | None
    state: str
    label: str | None


@dataclass(frozen=True)
class AuthenticatedPair:
    release_id: int
    package: PackageIdentity
    assets: tuple[AssetIdentity, AssetIdentity]


@dataclass(frozen=True)
class VerifiedMetadata:
    source: str
    packages: tuple[PackageIdentity, ...]


def package_identity(name, version, arch, archive, size, digest, sig_size, sig_digest):
    family = FAMILY_BY_PACKAGE.get(name)
    require(family is not None and arch == CONTRACTS[family].architecture,
            f"Unregistered package or architecture: {name}")
    require(filename(name, version, arch) == archive,
            f"Authenticated package metadata disagrees with filename: {archive}")
    require(0 < size <= MAX_ASSET_BYTES and 0 < sig_size <= MAX_SIGNATURE
            and SHA256.fullmatch(digest) and SHA256.fullmatch(sig_digest),
            f"Invalid authenticated size or SHA-256: {archive}")
    return PackageIdentity(name, version, arch, archive, size, digest, sig_size, sig_digest)


def read_signed_metadata(directory, verify, *, source):
    """Read a privately staged DB and file list verified with the R02 public keyring."""
    entries = verify_metadata(directory, verify)
    return VerifiedMetadata(source, tuple(
        package_identity(name, entry.version, entry.architecture, entry.filename, entry.size,
                         entry.sha256, len(entry.signature), hashlib.sha256(entry.signature).hexdigest())
        for name, entry in sorted(entries.items())
    ))


def validate_inventory(inventory):
    """Validate the records of one complete, authoritative R02 inventory."""
    require(isinstance(inventory, Inventory) and type(inventory.release_id) is int
            and inventory.release_id > 0 and isinstance(inventory.assets, dict),
            "Expected a complete release inventory")
    require(len(inventory.assets) <= ASSET_LIMIT, "Release exceeds the 300-asset ceiling")
    ids = set()
    for name, asset in inventory.assets.items():
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9._+-]+", name)
                and isinstance(asset, Asset) and type(asset.id) is int and asset.id > 0
                and asset.id not in ids and type(asset.size) is int
                and ((asset.state == "uploaded" and asset.size > 0)
                     or (asset.state == "starter" and asset.size >= 0))
                and (asset.digest is None or isinstance(asset.digest, str)
                     and re.fullmatch(r"sha256:[0-9a-f]{64}", asset.digest))
                and (asset.label is None or isinstance(asset.label, str)),
                "Malformed or duplicate release asset identity")
        ids.add(asset.id)


def asset_family(name):
    """Route a candidate filename to a family for inspection, without inferring a version."""
    archive = name.removesuffix(".sig")
    if archive.endswith(PACKAGE_SUFFIX):
        parts = archive.removesuffix(PACKAGE_SUFFIX).rsplit("-", 3)
        if len(parts) == 4:
            return FAMILY_BY_PACKAGE.get(parts[0])
    return None


def asset_identity(name, asset):
    return AssetIdentity(name, asset.id, asset.size, asset.digest, asset.state, asset.label)


def match_assets(inventory, package):
    """Return exact survivors in pair order, or None if a present record conflicts."""
    matched = []
    for name, size, digest in package.expected_assets():
        asset = inventory.assets.get(name)
        if asset is not None:
            if (asset.state, asset.size, asset.digest) != ("uploaded", size, "sha256:" + digest):
                return None
            matched.append(asset_identity(name, asset))
    return tuple(matched)


def checked_file_digest(path, asset, limit):
    require(asset is not None and asset.state == "uploaded" and asset.digest is not None
            and 0 < asset.size <= limit, f"No usable inventory record for {path.name}")
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == asset.size,
                f"Local asset size or file type differs: {path.name}")
        remaining = asset.size
        while remaining:
            block = stream.read(min(1024 * 1024, remaining))
            require(block, f"Local asset is truncated: {path.name}")
            digest.update(block)
            remaining -= len(block)
        require(not stream.read(1), f"Local asset exceeds inventory size: {path.name}")
    value = digest.hexdigest()
    require(asset.digest == "sha256:" + value, f"Local asset SHA-256 differs: {path.name}")
    return value


def authenticate_pair(inventory, archive, signature, verify):
    """Authenticate a complete pair acquired into stable, private local files."""
    validate_inventory(inventory)
    require(asset_family(archive.name) is not None and signature.name == signature_path(archive).name,
            "Expected an exact registered package and detached signature association")
    asset = inventory.assets.get(archive.name)
    sig_asset = inventory.assets.get(signature.name)
    digest = checked_file_digest(archive, asset, MAX_ASSET_BYTES)
    sig_digest = checked_file_digest(signature, sig_asset, MAX_SIGNATURE)
    verify(archive, signature)
    _, name, version, arch = package_info(archive)
    package = package_identity(name, version, arch, archive.name, asset.size, digest,
                               sig_asset.size, sig_digest)
    return AuthenticatedPair(inventory.release_id, package, match_assets(inventory, package))
