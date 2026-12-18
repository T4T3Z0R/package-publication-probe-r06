"""Credential-free, bounded reads of GitHub's public package delivery endpoints."""

import hashlib
import http.client
import queue
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from publisher_candidate import PreparationError
from publisher_github import (
    MAINTENANCE_REVISION_LIMIT, MAX_ASSET_BYTES, MAX_SIGNATURE, METADATA_PATHS, NoRedirect, OID,
    RELEASE_TAG, REPOSITORY, UPLOAD_LIMIT, metadata_limit,
)

CONVERGENCE_SECONDS = 600
POLL_INTERVAL = 15
POLL_LIMIT = 40
METADATA_TIMEOUT = 15
ASSET_TIMEOUT = 180
SOCKET_TIMEOUT = 10
ASSET_REDIRECT_LIMIT = 2
ASSET_TRANSFER_LIMIT = 2 * 1024**3 + (UPLOAD_LIMIT // 2) * MAX_SIGNATURE
MAINTENANCE_PAIRS = 6
MAINTENANCE_PAIR_BYTES = 2 * 1024**3
LEGACY_METADATA = frozenset(METADATA_PATHS.values())
LEGACY_CHECKS = 3 * len(LEGACY_METADATA)  # Initial download, preflight and final checks.
LEGACY_BYTES = 3 * sum(map(metadata_limit, LEGACY_METADATA))
DELIVERY_HOSTS = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class PublicDeliveryError(PreparationError):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def asset_url_matches(url, name, *, tag=RELEASE_TAG):
    canonical = f"https://github.com/{REPOSITORY}/releases/download/{tag}/"
    return isinstance(url, str) and url in {
        canonical + name, canonical + urllib.parse.quote(name, safe=""),
    }


def allowed_redirect(url):
    if not isinstance(url, str) or not re.fullmatch(r"[!-~]{1,8192}", url) or "\\" in url:
        return False
    try:
        target = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return (target.scheme == "https" and target.netloc in DELIVERY_HOSTS
            and target.path.startswith("/") and not target.fragment)


class PublicMetadata:
    """One public reader per execution, independent of the authenticated transport."""

    def __init__(self, *, opener=None, monotonic=time.monotonic, sleep=time.sleep, maintenance=False):
        self._opener = opener if opener is not None else urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()
        )
        self._clock = monotonic
        self._sleep = sleep
        self._maintenance = maintenance
        self._worker = None
        self._immutable = 0
        self._branch_checks = 0
        self._poll_windows = 0
        self._asset_checks = 0
        self._asset_allocated = 0
        self._legacy_checks = 0
        self._legacy_allocated = 0
        self.attempts = 0
        self.redirects = 0
        self.followed_redirects = 0

    def _read(self, url, size, deadline, *, digest=None, sink=None):
        """Limit size and wall time, including DNS, headers and slow body transfers."""
        left = deadline - self._clock()
        if left <= 0 or (self._worker is not None and self._worker.is_alive()):
            raise PublicDeliveryError("unavailable", "Public delivery deadline or previous request pending")
        result = queue.Queue(maxsize=1)

        def read():
            try:
                result.put(self._transfer(url, size, deadline, digest=digest, sink=sink))
            except Exception as error:
                result.put(error)

        worker = threading.Thread(target=read, daemon=True)
        self._worker = worker
        worker.start()
        try:
            value = result.get(timeout=max(0, deadline - self._clock()))
        except queue.Empty:
            raise PublicDeliveryError("unavailable", "Public delivery deadline exceeded") from None
        # The worker has finished all network activity before putting its result.
        self._worker = None
        if self._clock() >= deadline:
            raise PublicDeliveryError("unavailable", "Public delivery deadline exceeded")
        if isinstance(value, Exception):
            raise value
        return value

    def _transfer(self, url, size, deadline, *, digest, sink):
        max_redirects = ASSET_REDIRECT_LIMIT if digest is not None else 0
        for hop in range(max_redirects + 1):
            left = deadline - self._clock()
            if left <= 0:
                break
            request = urllib.request.Request(url, headers={
                "User-Agent": "packages-publisher", "Accept-Encoding": "identity",
            })
            self.attempts += 1
            try:
                try:
                    handle = self._opener.open(request, timeout=min(SOCKET_TIMEOUT, left))
                except urllib.error.HTTPError as error:
                    handle = error
                with handle:
                    status = handle.getcode()
                    if 300 <= status < 400:
                        self.redirects += 1
                        headers = getattr(handle, "headers", None)
                        locations = headers.get_all("Location", []) if headers is not None else []
                        if (hop < max_redirects and status in REDIRECT_STATUSES
                                and len(locations) == 1 and allowed_redirect(locations[0])):
                            url = locations[0]
                            self.followed_redirects += 1
                            continue
                    if status != 200:
                        raise PublicDeliveryError("http", f"Public delivery HTTP {status}")
                    return self._body(handle, size, deadline, digest, sink)
            except (OSError, http.client.HTTPException):
                raise PublicDeliveryError("unavailable", "Public response interrupted or unavailable") from None
        raise PublicDeliveryError("unavailable", "Public delivery deadline exceeded")

    def _body(self, handle, size, deadline, digest, sink):
        output = bytearray() if digest is None else hashlib.sha256()
        read = getattr(handle, "read1", handle.read)
        headers = getattr(handle, "headers", None)
        declared = headers.get("Content-Length", "") if headers is not None else ""
        total = 0
        while total <= size:
            if self._clock() >= deadline:
                raise PublicDeliveryError("unavailable", "Public response body deadline exceeded")
            block = read(min(1024 * 1024, size + 1 - total))
            if not block:
                break
            total += len(block)
            if digest is None:
                output.extend(block)
            else:
                output.update(block)
                if sink is not None and total <= size and sink.write(block) != len(block):
                    raise PublicDeliveryError("unavailable", "Local asset write was incomplete")
        if (isinstance(declared, str) and re.fullmatch(r"[0-9]{1,16}", declared)
                and total < min(int(declared), size)):
            raise PublicDeliveryError("unavailable", "Public response ended before its declared length")
        if total != size or (digest is not None and output.hexdigest() != digest):
            raise PublicDeliveryError("mismatch", "Public delivery size or SHA-256 mismatch")
        return bytes(output) if digest is None else None

    def get(self, head, path, size):
        if (not isinstance(head, str) or not OID.fullmatch(head) or path not in METADATA_PATHS
                or type(size) is not int or not 0 < size <= metadata_limit(path)):
            raise PreparationError("Invalid immutable metadata request")
        limit = len(METADATA_PATHS) * (MAINTENANCE_REVISION_LIMIT if self._maintenance else 1)
        if self._immutable >= limit:
            raise PreparationError("Immutable metadata request limit reached")
        self._immutable += 1
        url = f"https://raw.githubusercontent.com/{REPOSITORY}/{head}/{path}"
        return self._read(url, size, self._clock() + METADATA_TIMEOUT)

    def verify_asset(self, url, name, size, digest):
        limit = MAX_SIGNATURE if name.endswith(".sig") else MAX_ASSET_BYTES
        if (self._maintenance or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name)
                or not asset_url_matches(url, name) or type(size) is not int or not 0 < size <= limit
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise PreparationError("Invalid public asset verification request")
        if self._asset_checks >= UPLOAD_LIMIT or self._asset_allocated + size > ASSET_TRANSFER_LIMIT:
            raise PreparationError("Public asset verification budget exhausted")
        self._asset_checks += 1
        self._asset_allocated += size
        self._read(url, size, self._clock() + ASSET_TIMEOUT, digest=digest)

    def maintenance_asset(self, url, name, size, digest, *, destination=None):
        """Stream and verify release bytes, optionally into a private file."""
        legacy = name in LEGACY_METADATA
        limit = metadata_limit(name) if legacy else (MAX_SIGNATURE if name.endswith(".sig") else MAX_ASSET_BYTES)
        if (not self._maintenance or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name)
                or not asset_url_matches(url, name) or type(size) is not int or not 0 < size <= limit
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or (destination is None and not legacy)):
            raise PreparationError("Invalid public maintenance asset request")
        if legacy:
            if self._legacy_checks >= LEGACY_CHECKS or self._legacy_allocated + size > LEGACY_BYTES:
                raise PublicDeliveryError("budget", "Legacy public verification budget exhausted")
            self._legacy_checks += 1
            self._legacy_allocated += size
        else:
            if (self._asset_checks >= 2 * MAINTENANCE_PAIRS
                    or self._asset_allocated + size > MAINTENANCE_PAIR_BYTES):
                raise PublicDeliveryError("budget", "Historical transfer budget exhausted")
            self._asset_checks += 1
            self._asset_allocated += size
        timeout = METADATA_TIMEOUT if legacy or name.endswith(".sig") else ASSET_TIMEOUT
        deadline = self._clock() + timeout
        if destination is None:
            self._read(url, size, deadline, digest=digest)
        else:
            # Keep the file open in the caller. A late worker cannot reopen the path.
            with destination.open("xb", buffering=0) as sink:
                self._read(url, size, deadline, digest=digest, sink=sink)

    def _branch_matches(self, files, deadline):
        if files.keys() != METADATA_PATHS.keys() or any(
                not 0 < len(content) <= metadata_limit(path) for path, content in files.items()):
            raise PreparationError("Invalid public metadata comparison")
        matched = True
        for path, content in files.items():
            if self._clock() >= deadline:
                return False
            url = f"https://raw.githubusercontent.com/{REPOSITORY}/repo-metadata/{path}"
            try:
                received = self._read(url, len(content), min(deadline, self._clock() + METADATA_TIMEOUT))
                matched = (received == content) and matched
            except PublicDeliveryError:
                matched = False
        return matched

    def check_branch(self, files):
        """Make one fresh round immediately before staging."""
        if self._branch_checks >= (2 if self._maintenance else 1):
            raise PreparationError("Pre-staging public metadata check already used")
        self._branch_checks += 1
        return self._branch_matches(files, self._clock() + len(METADATA_PATHS) * METADATA_TIMEOUT)

    def converge(self, files):
        if self._poll_windows >= (1 if self._maintenance else 2):
            raise PreparationError("Public convergence window allocation exhausted")
        self._poll_windows += 1
        deadline = self._clock() + CONVERGENCE_SECONDS
        for _ in range(POLL_LIMIT):
            started = self._clock()
            if started >= deadline:
                break
            if self._branch_matches(files, deadline):
                return True
            delay = min(started + POLL_INTERVAL, deadline) - self._clock()
            if delay > 0:
                self._sleep(delay)
        return False

    def report(self):
        result = {"public_attempts": self.attempts, "public_redirects": self.redirects,
                  "public_followed_redirects": self.followed_redirects}
        if self._maintenance:
            result.update(immutable_downloads=self._immutable, historical_downloads=self._asset_checks,
                          historical_allocated_bytes=self._asset_allocated, legacy_downloads=self._legacy_checks,
                          legacy_allocated_bytes=self._legacy_allocated)
        return result
