"""Bounded release inventory and candidate admission against signed repository state."""

import hashlib
import re
import subprocess
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

from package_release_contract import CONTRACTS
from publication_admission import REPOSITORY_ID
from publisher_candidate import PreparationError, require
from publisher_github import API, RELEASE_LOOKUP, RELEASE_TAG, REPO_PATH

ASSET_LIMIT = 300
PER_PAGE = 100


@dataclass(frozen=True)
class Asset:
    id: int
    size: int
    digest: str | None
    state: str = "uploaded"
    label: str | None = None
    public_url: str | None = None


@dataclass(frozen=True)
class Inventory:
    release_id: int
    assets: dict[str, Asset]


def next_asset_page(links, page, release_id):
    relations = {}
    for header in links:
        for item in header.split(","):
            match = re.fullmatch(r'\s*<([^>]+)>;\s*rel="(next|prev|first|last)"\s*', item)
            require(match is not None, "Malformed release asset pagination")
            url, relation = match.groups()
            target = urlsplit(url)
            query = parse_qs(target.query, keep_blank_values=True)
            pages = query.get("page", [])
            require(target.scheme == "https" and target.netloc == "api.github.com"
                    and target.path in {
                        f"/{REPO_PATH}/releases/{release_id}/assets",
                        f"/repositories/{REPOSITORY_ID}/releases/{release_id}/assets",
                    } and not target.fragment and set(query) == {"per_page", "page"}
                    and query["per_page"] == [str(PER_PAGE)] and len(pages) == 1
                    and re.fullmatch(r"[1-9][0-9]{0,9}", pages[0]) and relation not in relations,
                    "Unexpected release asset pagination target")
            relations[relation] = int(pages[0])
    upcoming = relations.get("next")
    require(upcoming in (None, page + 1) and ("last" not in relations
            or relations["last"] >= page and (relations["last"] == page) == (upcoming is None)),
            "Incomplete release asset pagination")
    require(max(page, *relations.values(), 0) <= ASSET_LIMIT // PER_PAGE,
            "Release exceeds the 300-asset inspection ceiling")
    return upcoming is not None


def parse_asset(record):
    require(isinstance(record, dict), "Malformed release asset record")
    name, identity, size, digest, state, label, public_url = (
        record.get(key) for key in ("name", "id", "size", "digest", "state", "label", "browser_download_url")
    )
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9._+-]+", name)
            and type(identity) is int and identity > 0 and type(size) is int
            and ((state == "uploaded" and size > 0) or (state == "starter" and size >= 0))
            and record.get("url") == f"{API}/{REPO_PATH}/releases/assets/{identity}"
            and (digest is None or isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest))
            and (label is None or isinstance(label, str))
            and (public_url is None or isinstance(public_url, str)),
            "Duplicate or incomplete release asset record")
    return name, Asset(identity, size, digest, state, label, public_url)


def read_inventory(api, *, recovery=False):
    """Inspect the fixed release in at most one lookup and three asset pages."""
    release = api.get(RELEASE_LOOKUP, recovery=recovery)
    release_id = release_identity(release, RELEASE_TAG)
    return read_release_assets(api, release_id, recovery=recovery)


def release_identity(release, tag):
    release_id = release.get("id")
    require(type(release_id) is int and release_id > 0 and release.get("tag_name") == tag
            and release.get("draft") is False, "Unexpected production release")
    release_url = f"{API}/{REPO_PATH}/releases/{release_id}"
    require(release.get("url") == release_url and release.get("assets_url") == release_url + "/assets",
            "Release inventory is outside the production repository")
    return release_id


def read_release_assets(api, release_id, *, recovery=False, max_pages=ASSET_LIMIT // PER_PAGE):
    assets = {}
    asset_ids = set()
    for page in range(1, max_pages + 1):
        endpoint = f"{REPO_PATH}/releases/{release_id}/assets?per_page={PER_PAGE}&page={page}"
        response = api.get_response(endpoint, recovery=recovery)
        records = response.json_value()
        more = next_asset_page(response.links, page, release_id)
        require(isinstance(records, list) and len(records) <= PER_PAGE
                and (not more or len(records) == PER_PAGE) and (page == 1 or records),
                "Incomplete release asset page")
        for record in records:
            name, asset = parse_asset(record)
            require(name not in assets and asset.id not in asset_ids,
                    "Duplicate or incomplete release asset record")
            assets[name] = asset
            asset_ids.add(asset.id)
        if not more:
            return Inventory(release_id, assets)
    raise PreparationError("Release asset inventory exceeded pagination limit")


def vercmp(left, right):
    try:
        comparison = subprocess.run(
            ["vercmp", left, right], capture_output=True, text=True, check=True, timeout=15
        ).stdout.strip()
        require(comparison in ("-1", "0", "1"), "Unexpected native vercmp result")
        return int(comparison)
    except (OSError, subprocess.SubprocessError):
        raise PreparationError("Native vercmp is required for version ordering") from None


def verify_retained(inventory, entries):
    for entry in entries.values():
        for name, size, digest in (
            (entry.filename, entry.size, entry.sha256),
            (entry.filename + ".sig", len(entry.signature), hashlib.sha256(entry.signature).hexdigest()),
        ):
            asset = inventory.assets.get(name)
            require(asset is not None, f"Missing predecessor release asset: {name}")
            require(asset.state == "uploaded", f"Incomplete predecessor release asset: {name}")
            require(asset.size == size, f"Predecessor release asset size differs: {name}")
            require(asset.digest is not None, f"Unresolved predecessor asset SHA-256: {name}")
            require(asset.digest == f"sha256:{digest}", f"Predecessor release asset digest differs: {name}")


def verify_pool(inventory, predecessor, family, candidates):
    verify_retained(inventory, predecessor)
    contract = CONTRACTS[family]
    required = set(contract.required) | (set(contract.optional) & predecessor.keys())
    require(required <= candidates.keys(), "Missing required or already-published optional family member")
    require(candidates.keys() <= set(contract.required + contract.optional)
            and len({item.version for item in candidates.values()}) == 1,
            "Incompatible candidate family identities or versions")
    for identity, candidate in candidates.items():
        filename = candidate.path.name
        require(filename not in inventory.assets and filename + ".sig" not in inventory.assets,
                f"Candidate filename collision: {filename}")
        previous = predecessor.get(identity)
        if previous is not None:
            require(vercmp(candidate.version, previous.version) > 0,
                    f"Candidate version does not increase: {identity}")
    require(len(inventory.assets) + 2 * len(candidates) <= ASSET_LIMIT, "Insufficient release asset capacity")
