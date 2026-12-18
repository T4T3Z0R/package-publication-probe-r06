"""Bounded GitHub reads and exact original-byte uploads for R03-D."""

import re

from pool_history import FAMILY_BY_PACKAGE, AssetIdentity, asset_family
from publication_admission import verified_candidate_archive
from publisher_candidate import SHA256, require
from publisher_github import (
    API, INVENTORY_READS, MAIN_REF, MAX_SIGNATURE, RELEASE_LOOKUP, RELEASE_TAG, REPO_PATH,
    UPLOAD_LIMIT, BudgetError, GitHub,
)
from publisher_pool import read_release_assets, release_identity
from publisher_public import ASSET_TIMEOUT, METADATA_TIMEOUT, PublicMetadata, asset_url_matches

DESTINATION_ID = 377187874
HISTORY_PREFIX = "arch-history-"
HISTORY_LIMIT = 20
HISTORY_BYTES = 256 * 1024**2
RELEASES = f"{REPO_PATH}/releases?per_page=100&page=1"
WORKFLOWS = f"{REPO_PATH}/actions/workflows?per_page=100&page=1"
ACTIVE_STATES = ("queued", "in_progress", "waiting", "pending", "requested")
ACTIVE_RUNS = tuple(f"{REPO_PATH}/actions/runs?status={state}&per_page=100&page=1"
                    for state in ACTIVE_STATES)
METADATA_REFS = f"{REPO_PATH}/git/matching-refs/heads/repo-metadata"
ATTEMPT = re.compile(rf"{REPO_PATH}/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*"
                     r"(?:/jobs\?per_page=100&page=1)?")

SOURCE_READS = 1 + HISTORY_LIMIT
TRANSITION_READS = 2 + 2 + 1 + len(ACTIVE_RUNS)  # Main, ref, attempt, job, workflows, active runs.
INITIAL_READS = SOURCE_READS + INVENTORY_READS + 2
FULL_READS = SOURCE_READS + INVENTORY_READS + TRANSITION_READS
COPY_READS = 2 + INVENTORY_READS + TRANSITION_READS + 1
RECONCILE_READS = INVENTORY_READS
REST_LIMIT = 3 + INITIAL_READS + 2 * FULL_READS + UPLOAD_LIMIT * COPY_READS + RECONCILE_READS


class MigrationGitHub(GitHub):
    def __init__(self, *, opener=None):
        super().__init__(opener=opener)
        self._rest_limit = REST_LIMIT
        self._source_ids = {}
        self._attempt_endpoints = set()
        self._copy_allowed = False
        self._batch = None

    def admission_get(self, endpoint):
        if endpoint != MAIN_REF and ATTEMPT.fullmatch(endpoint) is None:
            raise ValueError("Unauthorized migration admission endpoint")
        result = super().admission_get(endpoint)
        if endpoint != MAIN_REF:
            self._attempt_endpoints.add(endpoint)
        return result

    def admit_capacity(self, *, copy):
        self._admit_capacity(rest_attempts=INITIAL_READS)
        self._copy_allowed = copy is True

    def require_forward(self, **kwargs):
        raise BudgetError("Migration cannot publish")

    def require_recovery(self, **kwargs):
        raise BudgetError("Migration cannot restore or delete assets")

    def require_budget(self, attempts):
        if not self._admitted:
            raise BudgetError("Migration admission required")
        self._require_rest(attempts)

    def get_response(self, endpoint, *, recovery=False):
        dest_pages = {f"{REPO_PATH}/releases/{DESTINATION_ID}/assets?per_page=100&page={page}"
                      for page in range(1, INVENTORY_READS)}
        source_pages = {f"{REPO_PATH}/releases/{identity}/assets?per_page=100&page=1"
                        for identity in self._source_ids.values()}
        source_tags = {f"{REPO_PATH}/releases/tags/{tag}" for tag in self._source_ids}
        if recovery or endpoint not in (
                {MAIN_REF, METADATA_REFS, RELEASE_LOOKUP, RELEASES, WORKFLOWS, *ACTIVE_RUNS}
                | self._attempt_endpoints | dest_pages | source_pages | source_tags):
            raise ValueError("Unauthorized migration read")
        self.require_budget(1)
        return self._request("rest", "GET", f"{API}/{endpoint}")

    def source_releases(self):
        response = self.get_response(RELEASES)
        records = response.json_value()
        require(not response.links and isinstance(records, list) and len(records) < 100,
                "Release discovery exceeds one complete page")
        releases = {}
        ids = {DESTINATION_ID}
        for record in records:
            require(isinstance(record, dict) and isinstance(record.get("tag_name"), str),
                    "Malformed release listing")
            tag = record["tag_name"]
            if not tag.startswith(HISTORY_PREFIX):
                continue
            require(tag.removeprefix(HISTORY_PREFIX) in FAMILY_BY_PACKAGE,
                    "Unexpected historical release tag")
            identity = release_identity(record, tag)
            require(tag not in releases and identity not in ids, "Duplicate historical release identity")
            releases[tag] = identity
            ids.add(identity)
        require(0 < len(releases) <= HISTORY_LIMIT, "Historical release count out of bounds")
        self._source_ids = releases
        return releases

    def source_inventory(self, tag, *, recheck=False):
        release_id = self._source_ids[tag]
        if recheck:
            current = self.get(f"{REPO_PATH}/releases/tags/{tag}")
            require(release_identity(current, tag) == release_id, "Historical release identity changed")
        return read_release_assets(self, release_id, max_pages=1)

    def arm_copy(self, assets):
        batch = tuple(assets)
        require(all(isinstance(asset, AssetIdentity) and asset_family(asset.name) is not None
                    and asset.state == "uploaded" and 0 < asset.size <= HISTORY_BYTES
                    and asset.digest is not None and asset.digest.startswith("sha256:")
                    and SHA256.fullmatch(asset.digest.removeprefix("sha256:")) for asset in batch),
                "Migration requires exact uploaded originals")
        require(self._copy_allowed and self._batch is None and 0 < len(batch) <= UPLOAD_LIMIT
                and sum(asset.size for asset in batch) <= HISTORY_BYTES
                and len({asset.name for asset in batch}) == len(batch), "Invalid migration copy batch")
        self.require_budget(len(batch) * COPY_READS + RECONCILE_READS + FULL_READS)
        self._batch = batch

    def copy_asset(self, asset, path):
        index = self._upload_attempts
        require(self._batch is not None and index < len(self._batch) and asset == self._batch[index]
                and path.name == asset.name, "Asset is outside the fixed migration copy batch")
        self.require_budget(1 + RECONCILE_READS + FULL_READS)
        with verified_candidate_archive(path, asset.size, asset.digest) as stream:
            return self._send_upload(DESTINATION_ID, asset.name, stream, size=asset.size)

    def report(self):
        return super().report() | {"rest_limit": self._rest_limit}


class MigrationPublic(PublicMetadata):
    def __init__(self, *, opener=None):
        super().__init__(opener=opener, maintenance=True)
        self._original_checks = 0
        self._original_bytes = 0

    def original(self, tag, name, asset, *, destination=None):
        require((tag == RELEASE_TAG or tag.removeprefix(HISTORY_PREFIX) in FAMILY_BY_PACKAGE
                 and tag.startswith(HISTORY_PREFIX))
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name)
                and asset_url_matches(asset.public_url, name, tag=tag)
                and asset.state == "uploaded" and asset.digest is not None
                and 0 < asset.size <= (MAX_SIGNATURE if name.endswith(".sig") else HISTORY_BYTES),
                "Unusable historical asset delivery identity")
        require(self._original_checks < 3 * UPLOAD_LIMIT
                and self._original_bytes + asset.size <= 3 * HISTORY_BYTES,
                "Historical delivery allocation exhausted")
        self._original_checks += 1
        self._original_bytes += asset.size
        timeout = METADATA_TIMEOUT if name.endswith(".sig") else ASSET_TIMEOUT
        deadline = self._clock() + timeout
        digest = asset.digest.removeprefix("sha256:")
        if destination is None:
            self._read(asset.public_url, asset.size, deadline, digest=digest)
        else:
            with destination.open("xb", buffering=0) as sink:
                self._read(asset.public_url, asset.size, deadline, digest=digest, sink=sink)

    def report(self):
        return super().report() | {"original_transfers": self._original_checks,
                                   "original_allocated_bytes": self._original_bytes}
