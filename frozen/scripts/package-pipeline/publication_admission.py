"""Read-only admission for the replacement publisher's protected job."""

import hashlib
import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from contextlib import contextmanager, nullcontext
from pathlib import Path

import verify_source_contract
import verify_validation_source
from github_validation_history import run_attempt_evidence
from package_fingerprint import git
from package_release_contract import CONTRACTS
from publisher_github import MAIN_REF, OID, REPO_PATH, REPOSITORY
from validation_ledger import unsigned_validation_steps

REPOSITORY_ID = 1345506543
MAIN_BRANCH = "main"
BRANCH_REF = f"refs/heads/{MAIN_BRANCH}"
DISPATCH = "workflow_dispatch"
MAX_ARCHIVE_BYTES = 2 * 1024**3


class AdmissionError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise AdmissionError(message)


def object_value(record, key):
    value = record.get(key)
    require(isinstance(value, dict), f"Missing or malformed {key}")
    return value


def matches_id(value, expected):
    return type(value) is int and value == expected


def require_production(repository):
    require(
        repository.get("full_name") == REPOSITORY
        and matches_id(repository.get("id"), REPOSITORY_ID),
        "Unexpected GitHub repository identity",
    )


def runner_id(environ, key):
    value = environ.get(key, "")
    require(re.fullmatch(r"[1-9][0-9]{0,19}", value), f"Invalid {key}")
    return int(value)


@dataclass(frozen=True)
class ApprovedSource:
    package: str
    revision: str
    selected_source: str
    run_id: int
    run_attempt: int
    artifact_id: int
    artifact_digest: str
    archive_size: int
    recipe_version: str
    pkgver: str | None = None
    source_tag_object: str | None = None
    source_commit: str | None = None


def check_main(get, revision):
    remote = get(MAIN_REF)
    target = object_value(remote, "object")
    require(
        remote.get("ref") == BRANCH_REF
        and target.get("type") == "commit"
        and target.get("sha") == revision,
        "Production main does not match the authorized revision",
    )


def recheck_approved_source(api, approved):
    """Re-read main immediately before attempting the metadata commit."""
    check_main(api.get, approved.revision)
    api.require_forward()


@contextmanager
def verified_candidate_archive(path, size, digest, *, snapshot=None):
    """Return the verified open archive, optionally retaining a private copy."""
    require(0 < size <= MAX_ARCHIVE_BYTES, "Candidate archive exceeds byte limit")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as archive:
            metadata = os.fstat(archive.fileno())
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_size == size,
                    "Candidate archive size or file type mismatch")
            hasher = hashlib.sha256()
            remaining = size
            with snapshot.open("xb") if snapshot is not None else nullcontext() as copy:
                while remaining:
                    block = archive.read(min(remaining, 1024 * 1024))
                    require(block, "Candidate archive truncated")
                    remaining -= len(block)
                    hasher.update(block)
                    if copy is not None:
                        copy.write(block)
            require(not archive.read(1), "Candidate archive grew during verification")
            require(f"sha256:{hasher.hexdigest()}" == digest, "Candidate archive digest mismatch")
            archive.seek(0)
            yield archive
    except OSError:
        raise AdmissionError("Cannot read validated candidate archive") from None


def recipe_version(source, pkgver, pkgrel):
    """Read the optional epoch without evaluating a recipe as shell code."""
    if re.search(r"^[ \t]*epoch\s*=", source, re.MULTILINE):
        epoch = verify_source_contract.assignment(source, "epoch")
        require(re.fullmatch(r"(?:0|[1-9][0-9]*)", epoch), "Invalid recipe epoch")
        if epoch != "0":
            return f"{epoch}:{pkgver}-{pkgrel}"
    return f"{pkgver}-{pkgrel}"


def admit_publication(api, *, root, package, inputs, selected_source,
                      artifact_id, archive, environ=None, snapshot=None):
    """Verify the current run's unsigned candidate inside the protected job.

    R04 supplies typed Actions inputs, the exact validation job's selected
    source and upload ID, and a private, unextracted copy of that artifact.
    """
    if environ is None:
        environ = os.environ
    require(isinstance(package, str) and package in CONTRACTS, "Unregistered package family")
    contract = CONTRACTS[package]
    workflow = f".github/workflows/{contract.workflow}"

    require(environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and runner_id(environ, "GITHUB_REPOSITORY_ID") == REPOSITORY_ID,
            "Unexpected runner repository identity")
    require(environ.get("GITHUB_EVENT_NAME") == DISPATCH, "Expected workflow dispatch")
    require(environ.get("GITHUB_REF") == BRANCH_REF, "Production main is required")
    require(environ.get("GITHUB_WORKFLOW_REF") == f"{REPOSITORY}/{workflow}@{BRANCH_REF}",
            "Unregistered publisher workflow")
    require(isinstance(inputs, dict) and inputs.get("publish") is True,
            "Publication requires explicit boolean publish:true")
    revision = inputs.get("expected_revision")
    require(isinstance(revision, str) and OID.fullmatch(revision),
            "Expected an explicit infrastructure revision")
    require(environ.get("GITHUB_SHA") == revision
            and environ.get("GITHUB_WORKFLOW_SHA") == revision,
            "Runner revision differs from the expected infrastructure revision")
    run_id = runner_id(environ, "GITHUB_RUN_ID")
    run_attempt = runner_id(environ, "GITHUB_RUN_ATTEMPT")
    require(type(artifact_id) is int and artifact_id > 0, "Invalid candidate artifact ID")

    try:
        event = json.loads(Path(environ["GITHUB_EVENT_PATH"]).read_text())
    except (KeyError, OSError, ValueError):
        raise AdmissionError("Cannot read workflow dispatch event") from None
    require(isinstance(event, dict), "Malformed workflow dispatch event")
    require_production(object_value(event, "repository"))
    require(event.get("ref") in (MAIN_BRANCH, BRANCH_REF), "Unexpected dispatch branch")
    if "workflow" in event:
        require(event["workflow"] in (workflow, contract.workflow), "Unexpected dispatch workflow")
    event_inputs = object_value(event, "inputs")
    event_publish = event_inputs.get("publish")
    require((event_publish == "true" or event_publish is True)
            and event_inputs.get("expected_revision") == revision,
            "Dispatch inputs differ from the publication request")

    root = Path(root).resolve()
    try:
        require(git(root, "rev-parse", "--show-toplevel") == str(root)
                and git(root, "rev-parse", "--verify", "HEAD") == revision,
                "Unexpected infrastructure checkout")
        require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
                "Infrastructure checkout must be clean")
        manifest = json.loads(git(root, "show", f"{revision}:arch/packages/manifest.json"))
    except subprocess.CalledProcessError:
        raise AdmissionError("Cannot verify infrastructure checkout") from None

    config = object_value(object_value(manifest, "packages"), package)
    require(config.get("status") == "approved" and config.get("auto_publish") is False,
            "Package is ineligible for manual publication")
    require(isinstance(selected_source, str) and selected_source == config.get("source_ref"),
            "Candidate source differs from the approved manifest selection")
    pkgver = None
    if contract.recipe_style == "generated":
        require(config.get("recipe") == f"arch/{package}/PKGBUILD.in"
                and (root / config["recipe"]).is_file(), "Missing generated recipe template")
        verify_validation_source.selection(manifest, package, selected_source)
        input_name = "source_tag" if package == verify_validation_source.GREETER else "source_ref"
        upstream_ref = inputs.get(input_name)
        require(upstream_ref == selected_source and event_inputs.get(input_name) == selected_source,
                "Upstream dispatch input differs from approved source")
        if package == "noctalia-custom":
            pkgver = verify_validation_source.noctalia_version(config)
        recipe = (root / config["recipe"]).read_text()
        version = recipe_version(
            recipe, "@PKGVER@", verify_source_contract.assignment(recipe, "pkgrel")
        )
    else:
        try:
            fixed = verify_source_contract.verify(package, config, root)
        except KeyError:
            raise AdmissionError("Incomplete fixed-recipe source configuration") from None
        version = recipe_version((root / fixed["recipe"]).read_text(),
                                 fixed["pkgver"], fixed["pkgrel"])

    run, jobs = run_attempt_evidence(
        api.admission_get, REPOSITORY, run_id, run_attempt, max_pages=1
    )
    require_production(object_value(run, "repository"))
    require_production(object_value(run, "head_repository"))
    require(
        run.get("event") == DISPATCH and run.get("status") == "in_progress"
        and run.get("conclusion") is None and run.get("head_branch") == MAIN_BRANCH
        and run.get("head_sha") == revision
        and run.get("path") in (workflow, f"{workflow}@main", f"{workflow}@{BRANCH_REF}"),
        "GitHub run does not match the active production dispatch",
    )
    matches = [job for job in jobs if job.get("name") == contract.validation_job]
    require(len(matches) == 1, "Expected one required unsigned validation job")
    validation = matches[0]
    require(
        matches_id(validation.get("run_id"), run_id)
        and ("run_attempt" not in validation
             or matches_id(validation["run_attempt"], run_attempt))
        and validation.get("head_sha") == revision
        and validation.get("head_branch", MAIN_BRANCH) == MAIN_BRANCH
        and validation.get("status") == "completed"
        and validation.get("conclusion") == "success",
        "Required unsigned validation did not succeed in this attempt",
    )
    steps = validation.get("steps")
    require(isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
            and unsigned_validation_steps(validation, package) == "validated",
            "Required validation source or candidate upload step did not succeed")

    artifact = api.admission_get(f"{REPO_PATH}/actions/artifacts/{artifact_id}")
    origin = object_value(artifact, "workflow_run")
    size = artifact.get("size_in_bytes")
    digest = artifact.get("digest")
    require(
        matches_id(artifact.get("id"), artifact_id)
        and artifact.get("name") == f"{package}-{run_id}-{run_attempt}-candidate"
        and artifact.get("expired") is False
        and type(size) is int and size > 0
        and isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        and matches_id(origin.get("id"), run_id)
        and matches_id(origin.get("repository_id"), REPOSITORY_ID)
        and matches_id(origin.get("head_repository_id"), REPOSITORY_ID)
        and origin.get("head_branch") == MAIN_BRANCH
        and origin.get("head_sha") == revision,
        "Candidate artifact does not belong to the authorized execution",
    )
    with verified_candidate_archive(archive, size, digest, snapshot=snapshot):
        pass

    check_main(api.admission_get, revision)
    api.admit_capacity()
    return ApprovedSource(package, revision, selected_source, run_id, run_attempt,
                          artifact_id, digest, size, version, pkgver,
                          config.get("source_tag_object"), config.get("source_commit"))
