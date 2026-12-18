"""Bounded GitHub transport for one replacement publisher execution."""

import base64
import http.client
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from release_approval_policy import REPOSITORY

REST_LIMIT = 99
OPERATOR_REST_LIMIT = 23
UPLOAD_LIMIT = 12
INVENTORY_READS = 4
COMMIT_READS = 4
MAINTENANCE_REVISION_LIMIT = 8
MAINTENANCE_NOMINATION_LIMIT = MAINTENANCE_REVISION_LIMIT - 1  # The current head cannot be nominated.
MAINTENANCE_DELETE_LIMIT = 12
MAINTENANCE_ADMISSION_READS = 3
MAINTENANCE_PLAN_READS = (1 + 2 * MAINTENANCE_REVISION_LIMIT
                          + MAINTENANCE_NOMINATION_LIMIT + INVENTORY_READS)
MAINTENANCE_CHECK_READS = INVENTORY_READS + 2  # Inventory, main, metadata head.
MAINTENANCE_PER_DELETE = INVENTORY_READS + 2  # Inventory, metadata head, DELETE.
MAINTENANCE_REST_LIMIT = (MAINTENANCE_ADMISSION_READS + MAINTENANCE_PLAN_READS
                          + 2 * MAINTENANCE_CHECK_READS
                          + MAINTENANCE_PER_DELETE * MAINTENANCE_DELETE_LIMIT)
CLEANUP_REST_ATTEMPTS = 2 + 2 * INVENTORY_READS + 2 * UPLOAD_LIMIT
RESTORATION_READS = INVENTORY_READS + 1 + COMMIT_READS + 1
REST_FAILURE_RESERVE = COMMIT_READS + RESTORATION_READS + CLEANUP_REST_ATTEMPTS
HTTP_TIMEOUT = 30
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
API = "https://api.github.com"
REPO_PATH = f"repos/{REPOSITORY}"
MAIN_REF = f"{REPO_PATH}/git/ref/heads/main"
METADATA_REF = f"{REPO_PATH}/git/ref/heads/repo-metadata"
RELEASE_TAG = "arch-repo"
RELEASE_LOOKUP = f"{REPO_PATH}/releases/tags/{RELEASE_TAG}"
METADATA_PATHS = {f"x86_64/{name}": name for name in (
    "t4t3z0r.db", "t4t3z0r.db.sig", "t4t3z0r.files", "t4t3z0r.files.sig"
)}
MAX_COMPRESSED = 16 * 1024 * 1024
MAX_SIGNATURE = 16 * 1024
MAX_ASSET_BYTES = 2 * 1024**3 - 1
OID = re.compile(r"[0-9a-f]{40}")
ID = r"[1-9][0-9]*"
ADMISSION_READS = tuple(re.compile(pattern) for pattern in (
    MAIN_REF, rf"{REPO_PATH}/actions/artifacts/{ID}",
    rf"{REPO_PATH}/actions/runs/{ID}/attempts/{ID}",
    rf"{REPO_PATH}/actions/runs/{ID}/attempts/{ID}/jobs\?per_page=100&page=1",
))
METADATA_AND_POOL_READ = re.compile(
    rf"{REPO_PATH}/(?:git/ref/heads/repo-metadata|git/commits/{OID.pattern}|"
    rf"git/trees/{OID.pattern}\?recursive=1|releases/tags/{RELEASE_TAG}|"
    rf"releases/{ID}/assets\?per_page=100&page=[1-3])"
)
HISTORY_COMPARE = re.compile(rf"{REPO_PATH}/compare/{OID.pattern}\.\.\.{OID.pattern}\?per_page=1&page=1")
COMMIT_MUTATION = """
mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) {
    commit { oid }
  }
}
"""
RATE_HEADERS = ("Limit", "Remaining", "Used", "Reset", "Resource")


class PublisherAPIError(RuntimeError):
    def __init__(self, message, response=None):
        super().__init__(message)
        self.response = response


class BudgetError(PublisherAPIError):
    pass


class TransportError(PublisherAPIError):
    pass


class HTTPError(PublisherAPIError):
    pass


class MalformedResponse(PublisherAPIError):
    pass


class GraphQLApplicationError(PublisherAPIError):
    pass


def header_value(headers, name):
    if headers is None:
        return "missing"
    values = headers.get_all(f"X-RateLimit-{name}", [])
    if not values:
        return "missing"
    if len(values) != 1:
        return "malformed"
    value = values[0].strip()
    if name == "Resource":
        if re.fullmatch(r"[a-z][a-z0-9_]{0,31}", value):
            return value
    elif re.fullmatch(r"[0-9]{1,16}", value):
        return int(value)
    return "malformed"


@dataclass
class Attempt:
    operation: str
    status: int | None = None
    request_id: str | None = None
    rate_limit: dict = field(default_factory=lambda: dict.fromkeys(
        RATE_HEADERS, "missing"
    ))


@dataclass(frozen=True)
class Response:
    attempt: Attempt
    body: bytes = field(repr=False)
    links: tuple[str, ...] = ()

    def json_value(self):
        try:
            return json.loads(self.body)
        except (ValueError, RecursionError):
            raise MalformedResponse("Invalid GitHub JSON response", self) from None

    def json_object(self):
        result = self.json_value()
        if not isinstance(result, dict):
            raise MalformedResponse("Expected a GitHub JSON object", self)
        return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class GitHub:
    """Use one instance for a single protected repository operation."""

    def __init__(self, *, opener=None, operator=False, maintenance=False):
        if operator and maintenance:
            raise ValueError("Select one GitHub operation profile")
        token = os.environ.get("GITHUB_TOKEN")
        if not token or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
            raise ValueError("A workflow GITHUB_TOKEN is required")
        self._token = token
        self._opener = opener if opener is not None else urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()
        )
        self._attempts = []
        self._rest_attempts = 0
        self._upload_attempts = 0
        self._admission_reads = set()
        self._admitted = False
        self._operator = operator
        self._maintenance = maintenance
        self._rest_limit = OPERATOR_REST_LIMIT if operator else REST_LIMIT
        if maintenance:
            self._rest_limit = MAINTENANCE_REST_LIMIT
        self._maintenance_targets = None
        self._phase = "forward"
        self._recovery_attempts = 0
        self._upload_reconciliation_attempts = 0
        self._delete_attempts = set()
        self._mutations = set()

    def report(self):
        """Return counts and the five quota fields for every attempt."""
        result = {
            "rest_attempts": self._rest_attempts,
            "upload_attempts": self._upload_attempts,
            "recovery_rest_attempts": self._recovery_attempts,
            "upload_reconciliation_rest_attempts": self._upload_reconciliation_attempts,
            "cleanup_delete_attempts": 0 if self._maintenance else len(self._delete_attempts),
            "graphql_mutation_attempts": len(self._mutations),
            "attempts": [
                {
                    "operation": attempt.operation,
                    "status": attempt.status,
                    "request_id": attempt.request_id,
                    "rate_limit": dict(attempt.rate_limit),
                }
                for attempt in self._attempts
            ],
        }
        if self._maintenance:
            result["maintenance_delete_attempts"] = len(self._delete_attempts)
            result["rest_limit"] = self._rest_limit
        return result

    def _require_rest(self, attempts):
        if self._rest_attempts + attempts > self._rest_limit:
            raise BudgetError("Local REST attempt allocation exhausted")

    def admit_capacity(self):
        """Open the operation-local allocation; no remote quota query."""
        self._admit_capacity(rest_attempts=MAINTENANCE_PLAN_READS if self._maintenance else 0)

    def _admit_capacity(self, *, rest_attempts):
        if self._admitted:
            raise BudgetError("Operation already admitted")
        self._require_rest(rest_attempts)
        self._admitted = True

    def require_forward(self, *, rest_attempts=0):
        """Check headroom before forward work, leaving recovery capacity intact."""
        if type(rest_attempts) is not int or rest_attempts < 0:
            raise ValueError("Invalid forward REST allocation")
        if self._operator or self._maintenance or not self._admitted or self._phase != "forward":
            raise BudgetError("Forward GitHub requests require publication admission and forward phase")
        if self._mutations:
            raise BudgetError("Successor mutation already attempted")
        self._require_rest(rest_attempts + REST_FAILURE_RESERVE)

    def begin_upload_reconciliation(self):
        self.require_forward(rest_attempts=INVENTORY_READS)
        self._phase = "upload_reconciliation"
        self._reconciliation_reads_left = INVENTORY_READS

    def resume_after_verified_upload(self, *, rest_attempts):
        if self._phase != "upload_reconciliation" or self._reconciliation_reads_left == INVENTORY_READS:
            raise BudgetError("No ambiguous upload to reconcile")
        self._require_rest(rest_attempts + REST_FAILURE_RESERVE)
        self._phase = "forward"

    def require_recovery(self, *, rest_attempts):
        if self._maintenance or not self._admitted or (not self._operator
                and self._recovery_attempts + rest_attempts > REST_FAILURE_RESERVE):
            raise BudgetError("Recovery REST allocation unavailable")
        self._require_rest(rest_attempts)

    def admission_get(self, endpoint):
        for kind, pattern in enumerate(ADMISSION_READS):
            if pattern.fullmatch(endpoint):
                break
        else:
            raise ValueError("Unauthorized admission endpoint")
        if self._maintenance and kind == 1:
            raise ValueError("Maintenance cannot read candidate artifacts")
        if self._admitted or kind in self._admission_reads:
            raise BudgetError("Admission read already attempted or admission closed")
        self._admission_reads.add(kind)
        return self._request("rest", "GET", f"{API}/{endpoint}").json_object()

    def get(self, endpoint, *, recovery=False):
        return self.get_response(endpoint, recovery=recovery).json_object()

    def get_response(self, endpoint, *, recovery=False):
        if self._maintenance:
            if recovery or not (endpoint == MAIN_REF or METADATA_AND_POOL_READ.fullmatch(endpoint)
                                or HISTORY_COMPARE.fullmatch(endpoint)):
                raise ValueError("Unauthorized maintenance REST endpoint")
            self.require_maintenance(1)
            return self._request("rest", "GET", f"{API}/{endpoint}")
        if (METADATA_AND_POOL_READ.fullmatch(endpoint) is None and endpoint != MAIN_REF
                and not (self._operator and recovery and HISTORY_COMPARE.fullmatch(endpoint))):
            raise ValueError("Unauthorized GitHub REST endpoint")
        if recovery:
            self.require_recovery(rest_attempts=1)
            self._phase = "terminal"
            self._recovery_attempts += 1
        elif self._phase == "upload_reconciliation":
            if (endpoint != RELEASE_LOOKUP and not re.fullmatch(
                    rf"{REPO_PATH}/releases/{ID}/assets\?per_page=100&page=[1-3]", endpoint)
                    or self._reconciliation_reads_left <= 0):
                raise BudgetError("Unauthorized upload reconciliation read")
            self._require_rest(1 + REST_FAILURE_RESERVE)
            self._reconciliation_reads_left -= 1
            self._upload_reconciliation_attempts += 1
        else:
            self.require_forward(rest_attempts=1)
        return self._request("rest", "GET", f"{API}/{endpoint}")

    def upload_asset(self, release_id, name, data, *, size=None, label=None):
        if (type(release_id) is not int or release_id <= 0
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name)
                or not (isinstance(data, bytes) and 0 < len(data) <= MAX_ASSET_BYTES if size is None else
                        type(size) is int and 0 < size <= MAX_ASSET_BYTES and hasattr(data, "read"))
                or label is not None and not re.fullmatch(r"packages-r02-[0-9a-f]{32}", label)):
            raise ValueError("Invalid release asset upload")
        if self._upload_attempts >= UPLOAD_LIMIT:
            raise BudgetError("Release upload attempt limit reached")
        self.require_forward(rest_attempts=1 + INVENTORY_READS)
        return self._send_upload(release_id, name, data, size=size, label=label)

    def _send_upload(self, release_id, name, data, *, size, label=None):
        params = {"name": name}
        if label is not None:
            params["label"] = label
        query = urllib.parse.urlencode(params)
        url = f"https://uploads.github.com/{REPO_PATH}/releases/{release_id}/assets?{query}"
        response = self._request("upload", "POST", url, data, "application/octet-stream", size=size)
        if response.attempt.status != 201:
            raise MalformedResponse("Upload response is not HTTP 201", response)
        return response.json_object()

    def delete_staged_asset(self, identity):
        if (self._operator or self._phase != "terminal" or type(identity) is not int
                or identity <= 0 or identity in self._delete_attempts
                or len(self._delete_attempts) >= UPLOAD_LIMIT):
            raise BudgetError("Staged asset deletion allocation unavailable")
        self.require_recovery(rest_attempts=1)
        self._delete_attempts.add(identity)
        self._recovery_attempts += 1
        response = self._request("rest", "DELETE", f"{API}/{REPO_PATH}/releases/assets/{identity}")
        if response.attempt.status != 204:
            raise MalformedResponse("Deletion response is not HTTP 204", response)

    def require_maintenance(self, rest_attempts):
        if (not self._maintenance or not self._admitted or type(rest_attempts) is not int
                or rest_attempts <= 0):
            raise BudgetError("Maintenance REST allocation unavailable")
        self._require_rest(rest_attempts)

    def arm_maintenance(self, targets):
        """Bind this execution to one fixed, ordered batch of exact IDs."""
        targets = tuple(targets)
        if (self._maintenance_targets is not None or not 0 < len(targets) <= MAINTENANCE_DELETE_LIMIT
                or any(type(identity) is not int or identity <= 0 for identity in targets)
                or len(targets) != len(set(targets))):
            raise BudgetError("Invalid maintenance deletion batch")
        self.require_maintenance(MAINTENANCE_CHECK_READS + MAINTENANCE_PER_DELETE * len(targets))
        self._maintenance_targets = targets

    def delete_maintenance_asset(self, identity):
        position = len(self._delete_attempts)
        if (not self._maintenance or self._maintenance_targets is None
                or position >= len(self._maintenance_targets) or type(identity) is not int
                or identity != self._maintenance_targets[position]):
            raise BudgetError("Asset is outside the authorized maintenance batch")
        self.require_maintenance(1 + MAINTENANCE_CHECK_READS)
        self._delete_attempts.add(identity)
        response = self._request("rest", "DELETE", f"{API}/{REPO_PATH}/releases/assets/{identity}")
        if response.attempt.status != 204:
            raise MalformedResponse("Deletion response is not HTTP 204", response)

    def commit_metadata(self, operation, *, expected_head, message, additions):
        """Attempt one conditional successor or restoration commit."""
        if self._maintenance:
            raise BudgetError("Maintenance cannot mutate metadata")
        if operation not in ("successor", "restoration", "operator_restoration"):
            raise ValueError("Unknown metadata operation")
        if self._operator != (operation == "operator_restoration"):
            raise BudgetError("Metadata operation differs from execution mode")
        if operation in self._mutations:
            raise BudgetError("Metadata operation already attempted")
        if operation != "successor":
            if not self._admitted or (operation == "restoration" and "successor" not in self._mutations):
                raise BudgetError("Restoration requires a successor attempt")
            self.require_recovery(rest_attempts=COMMIT_READS + 1)
        else:
            self.require_forward()
        if not isinstance(expected_head, str) or not OID.fullmatch(expected_head):
            raise ValueError("Expected an exact metadata head")
        normalized = {}
        for path, content in additions:
            if (not isinstance(path, str) or path not in METADATA_PATHS or path in normalized
                    or not isinstance(content, bytes)
                    or not 0 < len(content) <= metadata_limit(path)):
                raise ValueError("Expected exactly four regular metadata additions")
            normalized[path] = base64.b64encode(content).decode("ascii")
        if normalized.keys() != METADATA_PATHS.keys():
            raise ValueError("Expected exactly four regular metadata additions")
        headline, separator, body = message.partition("\n\n")
        commit_message = {"headline": headline}
        if separator:
            commit_message["body"] = body
        payload = {
            "query": COMMIT_MUTATION,
            "variables": {"input": {
                "branch": {
                    "repositoryNameWithOwner": REPOSITORY,
                    "branchName": "repo-metadata",
                },
                "expectedHeadOid": expected_head,
                "message": commit_message,
                "fileChanges": {"additions": [
                    {"path": path, "contents": content} for path, content in normalized.items()
                ]},
            }},
        }
        response = self._request(
            operation, "POST", f"{API}/graphql", json.dumps(payload).encode(),
            "application/json",
        )
        result = response.json_object()
        if "errors" in result:
            errors = result["errors"]
            if not isinstance(errors, list) or any(not isinstance(error, dict) for error in errors):
                raise MalformedResponse("Malformed GraphQL errors", response)
            if errors:
                raise GraphQLApplicationError("GitHub GraphQL reported application errors", response)
        try:
            oid = result["data"]["createCommitOnBranch"]["commit"]["oid"]
        except (KeyError, TypeError):
            raise MalformedResponse("Missing GraphQL commit identity", response) from None
        if not isinstance(oid, str) or not OID.fullmatch(oid):
            raise MalformedResponse("Invalid GraphQL commit identity", response)
        return oid

    def _request(self, operation, method, url, data=None, content_type=None, *, size=None):
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "packages-publisher",
        }
        is_rest = operation in ("rest", "upload")
        if is_rest:
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        if content_type is not None:
            headers["Content-Type"] = content_type
        if size is not None:
            headers["Content-Length"] = str(size)
        request = urllib.request.Request(url, data=data, headers=headers, method=method)

        if is_rest:
            if self._rest_attempts >= self._rest_limit:
                raise BudgetError("REST attempt limit reached")
            self._rest_attempts += 1
            if operation == "upload":
                self._upload_attempts += 1
        else:
            self._mutations.add(operation)

        attempt = Attempt(operation)
        self._attempts.append(attempt)
        try:
            try:
                handle = self._opener.open(request, timeout=HTTP_TIMEOUT)
            except urllib.error.HTTPError as error:
                handle = error  # Includes refused redirects.
            with handle:
                attempt.status = handle.getcode()
                attempt.rate_limit = {
                    name: header_value(handle.headers, name) for name in RATE_HEADERS
                }
                request_id = handle.headers.get("X-GitHub-Request-Id", "")
                if re.fullmatch(r"[0-9A-Fa-f:]{1,80}", request_id):
                    attempt.request_id = request_id
                links = tuple(handle.headers.get_all("Link", ()))
                body = handle.read(MAX_RESPONSE_BYTES + 1)
                declared = handle.headers.get("Content-Length", "")
                if (re.fullmatch(r"[0-9]{1,16}", declared)
                        and int(declared) > len(body) <= MAX_RESPONSE_BYTES):
                    raise http.client.IncompleteRead(b"")
        except (OSError, http.client.HTTPException):
            raise TransportError(
                "GitHub request failed in transport", Response(attempt, b"")
            ) from None

        response = Response(attempt, body[:MAX_RESPONSE_BYTES], links)
        if not 200 <= attempt.status < 300:
            raise HTTPError(f"GitHub HTTP status {attempt.status}", response)
        if len(body) > MAX_RESPONSE_BYTES:
            raise MalformedResponse("GitHub response exceeds byte limit", response)
        return response


def metadata_limit(path):
    return MAX_SIGNATURE if path.endswith(".sig") else MAX_COMPRESSED
