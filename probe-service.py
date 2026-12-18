"""R06 disposable service experiment. No production admission or secrets.

Fixture routing is bound before importing the exact frozen publisher modules.
Faults are injected at caller boundaries *after* real service writes where noted.
"""
import base64
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
from functools import partial
from pathlib import Path

REPO = "T4T3Z0R/package-publication-probe-r06"
REPO_ID = "1502211994"
MAIN = os.environ.get("GITHUB_SHA", "")
FROZEN = "cbd150bdf8b811cace309542fed8750e0faf4423"
API = "https://api.github.com"
RPATH = f"repos/{REPO}"
TAG = "arch-repo"
BRANCH = "repo-metadata"
IMAGE = "ghcr.io/archlinux/archlinux@sha256:1b2a9bffe7068f1fdfddec3e2db27dbfe760114209cf4821c32c00d3baab1f13"
ROOT = Path(__file__).resolve().parent

if __name__ != "__main__":
    raise RuntimeError("Run only as the disposable workflow entrypoint")
assert os.environ.get("GITHUB_REPOSITORY", "").lower() == REPO.lower()
assert os.environ.get("GITHUB_REPOSITORY_ID") == REPO_ID
assert os.environ.get("GITHUB_REF") == "refs/heads/main"
assert os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
assert os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "Do not rerun fixture initialization"
assert re.fullmatch(r"[0-9a-f]{40}", MAIN)
assert MAIN == os.environ.get("EXPECTED_REVISION")
assert (ROOT / "frozen-revision.txt").read_text().strip() == FROZEN

# Change only the imported fixture identity in this ephemeral process. Frozen
# source bytes are copied unmodified. No production admission is claimed.
sys.path.insert(0, str(ROOT / "frozen/scripts/package-pipeline"))
import release_approval_policy
assert release_approval_policy.REPOSITORY == "T4T3Z0R/packages"
release_approval_policy.REPOSITORY = REPO
from publisher_github import GitHub, NoRedirect, TransportError, REPOSITORY, REPO_PATH
from publisher_public import PublicMetadata, PublicDeliveryError
from publisher_metadata import (DATABASES, METADATA_PATHS, metadata_head, read_revision,
                                save_revision, sign_detached, verify_signature, gpg, expect_head)
from publisher_pool import read_inventory, verify_pool, verify_retained
import publisher_pool
publisher_pool.REPOSITORY_ID = int(REPO_ID)
from publication_admission import ApprovedSource, check_main
from publication_preparation import (PreparedPublication, build_successor, metadata_bytes,
                                     signature_path, verify_metadata)
from publisher_candidate import Candidate, PreparationError, filename
from publication_orchestration import publish_prepared, restore_metadata
from publication_recovery import require_ancestor
from publication_result import PublicationResult
assert REPOSITORY == REPO and REPO_PATH == RPATH

# Bootstrap calls are intentionally separate from the production transport's
# per-operation request limits. Their count is reported separately.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
BOOTSTRAP_CALLS = 0


def request(method, endpoint, data=None, *, raw=None):
    global BOOTSTRAP_CALLS
    assert BOOTSTRAP_CALLS < 40
    if endpoint.startswith("https://uploads.github.com/"):
        assert method == "POST" and endpoint.startswith(
            f"https://uploads.github.com/{RPATH}/releases/")
        url = endpoint
    else:
        assert endpoint.startswith(RPATH + "/") or endpoint == RPATH
        url = f"{API}/{endpoint}"
    assert "/T4T3Z0R/packages/" not in url
    body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
    headers = {"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
               "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "r06-disposable-probe"}
    if body is not None:
        headers["Content-Type"] = "application/octet-stream" if raw is not None else "application/json"
    BOOTSTRAP_CALLS += 1
    with OPENER.open(urllib.request.Request(url, data=body, headers=headers, method=method), timeout=45) as response:
        print(f"FIXTURE API {BOOTSTRAP_CALLS}: {method} {response.status}", flush=True)
        return json.load(response)


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, timeout=120, **kwargs)


def make_package(directory, name, version):
    directory.mkdir(exist_ok=True)
    path = directory / filename(name, version, "x86_64")
    payload = f"R06 synthetic fixture ONLY: {name} {version}\n".encode()
    info = (f"pkgname = {name}\npkgbase = {name}\npkgver = {version}\n"
            "arch = x86_64\npkgdesc = R06 synthetic test package, NOT real software\n"
            "url = https://example.invalid\nbuilddate = 1\npackager = R06 Fixture\n"
            f"size = {len(payload)}\nlicense = 0BSD\n").encode()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for n, data in [(".PKGINFO", info), (f"usr/share/r06-fixture/{name}", payload)]:
            item = tarfile.TarInfo(n)
            item.size = len(data)
            item.mode = 0o644
            tar.addfile(item, io.BytesIO(data))
    path.write_bytes(subprocess.check_output(["zstd", "-q", "-c"], input=raw.getvalue(), timeout=30))
    return Candidate(name, version, "x86_64", path,
                     hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_size)


def bootstrap(root, sign, verify):
    repo = request("GET", RPATH)
    assert repo["id"] == int(REPO_ID) and repo["default_branch"] == "main"
    assert request("GET", RPATH + "/git/ref/heads/main")["object"]["sha"] == MAIN
    refs = request("GET", RPATH + "/git/matching-refs/heads/repo-metadata")
    assert not refs, "Existing fixture metadata branch"
    refs = request("GET", RPATH + "/git/matching-refs/tags/arch-repo")
    assert not any(r["ref"] == f"refs/tags/{TAG}" for r in refs)
    releases = request("GET", RPATH + "/releases?per_page=100")
    assert len(releases) < 100 and not any(r["tag_name"] == TAG for r in releases)
    assert not refs and not releases, "Fresh fixture repository required"
    packages = [make_package(root / "seed-packages", n, "1-1") for n in ("broot", "yazi")]
    for p in packages:
        sign(p.path, signature_path(p.path))
    directory = root / "seed-metadata"
    directory.mkdir()
    run("repo-add", "--include-sigs", directory / "t4t3z0r.db.tar.zst", *(p.path for p in packages))
    for name in DATABASES:
        target = directory / name
        if target.is_symlink():
            target.unlink()
        (directory / (name + ".tar.zst")).rename(target)
        sign(target, signature_path(target))
    entries = verify_metadata(directory, verify)
    files = metadata_bytes(directory)
    release = request("POST", RPATH + "/releases", {"tag_name": TAG, "target_commitish": MAIN,
        "name": "R06 disposable SYNTHETIC packages only", "body": "Qualification fixture. Not software for installation outside the test.",
        "draft": False, "prerelease": True})
    assert release["tag_name"] == TAG
    release_id = release["id"]
    for p in packages:
        for path in (p.path, signature_path(p.path)):
            url = f"https://uploads.github.com/{RPATH}/releases/{release_id}/assets?" + urllib.parse.urlencode({"name":path.name})
            a = request("POST", url, raw=path.read_bytes())
            assert a["state"] == "uploaded" and a["name"] == path.name
            assert a["digest"] == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    blobs = []
    for path, content in files.items():
        blob = request("POST", RPATH + "/git/blobs", {"content":base64.b64encode(content).decode(), "encoding":"base64"})
        blobs.append({"path":path,"mode":"100644","type":"blob","sha":blob["sha"]})
    tree = request("POST", RPATH + "/git/trees", {"tree":blobs})
    commit = request("POST", RPATH + "/git/commits", {"message":"R06 isolated signed predecessor", "tree":tree["sha"], "parents":[MAIN]})
    ref = request("POST", RPATH + "/git/refs", {"ref":f"refs/heads/{BRANCH}", "sha":commit["sha"]})
    assert ref["object"]["sha"] == commit["sha"]
    print("FIXTURE_HEAD=" + commit["sha"] + " FIXTURE_RELEASE=" + str(release_id), flush=True)
    public = PublicMetadata()
    assert public.converge(files), "Seed public delivery did not converge"
    print("PASS: Signed seed fixture visible; bootstrap public requests", json.dumps(public.report()), flush=True)
    return commit["sha"], release_id, entries, files


class TraceAPI(GitHub):
    """Print sanitized attempt metadata even if a scenario raises before its result."""
    def _request(self, operation, method, url, *args, **kwargs):
        assert url == f"{API}/graphql" or url.startswith((
            f"{API}/{RPATH}/", f"https://uploads.github.com/{RPATH}/releases/"))
        before = len(self.report()["attempts"])
        try:
            return super()._request(operation, method, url, *args, **kwargs)
        finally:
            attempts = self.report()["attempts"]
            for attempt in attempts[before:]:
                print("TRANSPORT_ATTEMPT=" + json.dumps(attempt, sort_keys=True), flush=True)


class FaultAPI(TraceAPI):
    def __init__(self, fault):
        super().__init__()
        self.fault = fault
        self.lost_upload = False
        self.lost_commit = False
        self.lost_delete = False
        self.corrupted = False

    def upload_asset(self, *a, **kw):
        value = super().upload_asset(*a, **kw)
        if self.fault == "lost-replies" and not self.lost_upload:
            self.lost_upload = True
            raise TransportError("Fixture: withheld successful upload response")
        return value

    def commit_metadata(self, operation, *, expected_head, message, additions):
        if self.fault == "corrupt-successor" and operation == "successor":
            changed = dict(additions)
            path = "x86_64/t4t3z0r.db.sig"
            value = changed[path]
            changed[path] = bytes([value[0] ^ 1]) + value[1:]
            additions = changed.items()
            self.corrupted = True
        value = super().commit_metadata(operation, expected_head=expected_head,
                                        message=message, additions=additions)
        if self.fault == "lost-replies" and operation == "successor":
            self.lost_commit = True
            raise TransportError("Fixture: withheld successful commit response")
        return value

    def delete_staged_asset(self, identity):
        value = super().delete_staged_asset(identity)
        if self.fault == "interrupted-staging" and not self.lost_delete:
            self.lost_delete = True
            raise TransportError("Fixture: withheld successful delete response")
        return value


class FaultPublic(PublicMetadata):
    def verify_asset(self, url, name, size, digest):
        super().verify_asset(url, name, size, digest)
        if name.endswith(".sig"):
            raise PublicDeliveryError("interrupted", "Fixture: interruption after signature upload")


def report(label, result, api, public):
    result.requests = api.report() | public.report()
    print("SCENARIO=" + label, flush=True)
    result.write(sys.stdout)
    sys.stdout.flush()
    assert result.requests["rest_attempts"] <= (23 if result.operation == "operator_restoration" else 99)
    assert result.requests["graphql_mutation_attempts"] <= (1 if result.operation == "operator_restoration" else 2)
    assert result.requests["public_attempts"] <= (164 if result.operation == "operator_restoration" else 364)


def scenario(root, label, version, sign, verify, expected_head, release_id):
    directory = root / label
    directory.mkdir()
    api = FaultAPI(label)
    public = FaultPublic() if label == "interrupted-staging" else PublicMetadata()
    check_main(api.admission_get, MAIN)
    api.admit_capacity()
    head = metadata_head(api)
    assert head == expected_head
    base = read_revision(api, head)
    predecessor_dir = directory / "predecessor"
    files = save_revision(public, base, predecessor_dir)
    predecessor = verify_metadata(predecessor_dir, verify)
    inventory = read_inventory(api)
    assert inventory.release_id == release_id
    candidate = make_package(directory / "candidate", "broot", version)
    candidates = {candidate.name: candidate}
    verify_pool(inventory, predecessor, "broot", candidates)
    assert public.converge(files)
    expect_head(api, head)
    successor_dir = directory / "successor"
    successor = build_successor(predecessor_dir, predecessor, candidates, successor_dir, sign, verify)
    # Fixture-only admission: actual immutable candidate validation was separately
    # exercised for all 13 families. Do not represent this as protected admission.
    approved = ApprovedSource("broot", MAIN, "synthetic-fixture", int(os.environ["GITHUB_RUN_ID"]), 1,
                              1, "sha256:" + candidate.sha256, candidate.size, version)
    prepared = PreparedPublication(approved, inventory, candidates, base, files,
                                   metadata_bytes(successor_dir), predecessor, successor)
    result = PublicationResult()
    publish_prepared(api, public, prepared, result)
    report(label, result, api, public)
    if label in ("normal", "lost-replies"):
        assert result.publication_verified and result.public_converged
        assert len(result.confirmed_assets) == 2 and result.cleanup == "not_needed"
        if label == "lost-replies":
            assert api.lost_upload and api.lost_commit
        return result.successor
    if label == "interrupted-staging":
        assert api.lost_delete
        assert result.outcome == "staging_failed_predecessor_preserved"
        assert result.cleanup == "verified" and len(result.cleanup_removed) == 2
        assert set(result.cleanup_removed) == set(result.confirmed_assets.values())
        assert result.observed_head == head
        return head
    if label == "corrupt-successor":
        assert api.corrupted and result.restoration_verified
        assert result.cleanup == "verified" and len(result.cleanup_removed) == 2
        assert set(result.cleanup_removed) == set(result.confirmed_assets.values())
        assert result.successor
        (root / "corrupt-successor-head.txt").write_text(result.successor + "\n")
        return result.restored
    raise AssertionError(label)


def client(root, keyring, label, expected_version):
    cache = root / ("cache-" + label)
    cache.mkdir()
    config = root / (label + ".conf")
    config.write_text("[options]\nArchitecture = auto\nSigLevel = Required TrustedOnly\n"
                      f"GPGDir = {keyring}\nCacheDir = {cache}\n"
                      "[t4t3z0r]\n"
                      f"CacheServer = https://github.com/{REPO}/releases/download/{TAG}\n"
                      f"Server = https://raw.githubusercontent.com/{REPO}/{BRANCH}/x86_64\n")
    # Native client lives only in the ephemeral job container. Refuse any
    # collision with previously installed real packages before the first use.
    run("pacman", "--config", config, "-Syy", "--noconfirm")
    run("pacman", "--config", config, "-Fyy", "--noconfirm")
    run("pacman", "--config", config, "-S", "--noconfirm", "broot", "yazi")
    actual = run("pacman", "-Q", "broot", "yazi", capture_output=True, text=True).stdout.splitlines()
    assert actual == [f"broot {expected_version}", "yazi 1-1"], actual
    assert (Path("/usr/share/r06-fixture/broot").read_text().strip()
            == f"R06 synthetic fixture ONLY: broot {expected_version}")
    print("PASS: Native signed client " + label, actual, flush=True)


def reject_corrupt_client(root, keyring, revision):
    assert re.fullmatch(r"[0-9a-f]{40}", revision)
    dbpath = root / "negative-db"
    dbpath.mkdir()
    (dbpath / "local").mkdir()
    (dbpath / "sync").mkdir()
    cache = root / "negative-cache"
    cache.mkdir()
    config = root / "negative.conf"
    config.write_text("[options]\nArchitecture = auto\nSigLevel = Required TrustedOnly\n"
                      f"GPGDir = {keyring}\nCacheDir = {cache}\nDBPath = {dbpath}\n"
                      "[t4t3z0r]\n"
                      f"Server = https://raw.githubusercontent.com/{REPO}/{revision}/x86_64\n")
    proc = subprocess.run(["pacman", "--config", str(config), "-Syy", "--noconfirm"],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
    print(proc.stdout, flush=True)
    assert proc.returncode != 0 and re.search(
        r"PGP signature|signature.*invalid|invalid.*signature|invalid or corrupted database",
        proc.stdout, re.I), "Native rejection did not identify signature/metadata failure"
    print("PASS: Native client rejected the actual corrupted immutable successor", flush=True)


def conflict(root, release_id, seed_entries):
    # This fixture is deliberately uploaded outside the publisher, with no
    # ownership label. The production pool validator must refuse it untouched.
    candidate = make_package(root / "foreign-collision", "broot", "6-1")
    url = f"https://uploads.github.com/{RPATH}/releases/{release_id}/assets?" + urllib.parse.urlencode({"name": candidate.path.name})
    foreign = request("POST", url, raw=candidate.path.read_bytes())
    assert foreign["state"] == "uploaded" and foreign.get("label") in (None, "")
    api = TraceAPI()
    api.admit_capacity()
    inventory = read_inventory(api)
    assert inventory.release_id == release_id
    try:
        verify_pool(inventory, seed_entries, "broot", {"broot": candidate})
    except PreparationError as error:
        assert "collision" in str(error).lower(), str(error)
    else:
        raise AssertionError("Foreign candidate filename accepted")
    observed = request("GET", RPATH + f"/releases/assets/{foreign['id']}")
    assert observed["id"] == foreign["id"] and observed["name"] == candidate.path.name
    assert observed["digest"] == "sha256:" + candidate.sha256
    assert api.report()["upload_attempts"] == api.report()["cleanup_delete_attempts"] == 0
    print("PASS: Foreign collision rejected and exact foreign asset preserved", flush=True)
    print("COLLISION_READ_ACCOUNTING=" + json.dumps(api.report(), sort_keys=True), flush=True)
    return candidate.path.name


def main(root):
    assert subprocess.run(["pacman", "-Q", "broot"], capture_output=True).returncode != 0
    assert subprocess.run(["pacman", "-Q", "yazi"], capture_output=True).returncode != 0
    home = root / "signer"
    home.mkdir(mode=0o700)
    run("gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
        "--quick-generate-key", "R06 Fixture <fixture@example.invalid>", "ed25519", "cert", "1d")
    primary = next(line.split(":")[9] for line in gpg(home, "--with-colons", "--list-secret-keys").decode().splitlines() if line.startswith("fpr:"))
    run("gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
        "--quick-add-key", primary, "ed25519", "sign", "1d")
    fingerprints = [line.split(":")[9] for line in gpg(home, "--with-colons", "--list-secret-keys").decode().splitlines() if line.startswith("fpr:")]
    assert len(fingerprints) == 2 and fingerprints[0] == primary
    subkey = fingerprints[1]
    sign = partial(sign_detached, home, subkey=subkey, passphrase=b"")
    verify = partial(verify_signature, home, subkey=subkey, primary=primary)
    key = root / "fixture-public.gpg"
    key.write_bytes(gpg(home, "--export", primary))
    print("FIXTURE_PUBLIC_KEY_BASE64=" + base64.b64encode(key.read_bytes()).decode("ascii"), flush=True)
    keyring = root / "client-keyring"
    keyring.mkdir(mode=0o700)
    run("pacman-key", "--gpgdir", keyring, "--init")
    run("pacman-key", "--gpgdir", keyring, "--add", key)
    run("pacman-key", "--gpgdir", keyring, "--lsign-key", primary)
    seed, release_id, seed_entries, seed_files = bootstrap(root, sign, verify)
    client(root, keyring, "seed", "1-1")
    head = scenario(root, "normal", "2-1", sign, verify, seed, release_id)
    client(root, keyring, "successor", "2-1")
    head = scenario(root, "lost-replies", "3-1", sign, verify, head, release_id)
    client(root, keyring, "lost-replies-client", "3-1")
    head = scenario(root, "interrupted-staging", "4-1", sign, verify, head, release_id)
    head = scenario(root, "corrupt-successor", "5-1", sign, verify, head, release_id)
    client(root, keyring, "automatic-restoration", "3-1")
    reject_corrupt_client(root, keyring, (root / "corrupt-successor-head.txt").read_text().strip())
    # Explicit operator restoration service path. Admission is intentionally
    # not invoked because this is not the protected production deployment.
    api = TraceAPI(operator=True)
    public = PublicMetadata()
    check_main(api.admission_get, MAIN)
    api.admit_capacity()
    expect_head(api, head, recovery=True)
    require_ancestor(api, seed, head)
    current = read_revision(api, head, recovery=True)
    initial = read_revision(api, seed, recovery=True)
    directory = root / "operator-source"
    files = save_revision(public, initial, directory)
    assert files == seed_files
    entries = verify_metadata(directory, verify)
    assert entries == seed_entries
    inventory = read_inventory(api, recovery=True)
    assert inventory.release_id == release_id
    verify_retained(inventory, entries)
    expect_head(api, head, recovery=True)
    check_main(lambda ep: api.get(ep, recovery=True), MAIN)
    result = PublicationResult(operation="operator_restoration", predecessor=seed, expected_head=head,
                               approved_revision=MAIN, release_id=release_id)
    assert restore_metadata(api, public, result, current, files, operator=True)
    report("operator-restoration", result, api, public)
    assert result.restoration_verified and not result.publication_verified
    assert result.requests["upload_attempts"] == result.requests["cleanup_delete_attempts"] == 0
    client(root, keyring, "operator-downgrade", "1-1")
    # Real inventory after restoration: three broot versions and one yazi,
    # with signatures. No staged version 4 or 5 may remain.
    foreign_name = conflict(root, release_id, seed_entries)
    assets = request("GET", RPATH + f"/releases/{release_id}/assets?per_page=100")
    expected = {n + suffix for n in [filename("broot", f"{v}-1", "x86_64") for v in (1,2,3)] + [filename("yazi", "1-1", "x86_64")] for suffix in ("", ".sig")} | {foreign_name}
    assert len(assets) == len(expected) and {a["name"] for a in assets} == expected
    print("PASS: Exact fixture inventory retained, aborted attempts removed", flush=True)
    print("PASS: R06 replacement publisher service experiment", flush=True)


with tempfile.TemporaryDirectory(prefix="r06-disposable-") as directory:
    try:
        main(Path(directory))
    finally:
        print("FIXTURE_BOOTSTRAP_REST_ATTEMPTS=" + str(BOOTSTRAP_CALLS), flush=True)
