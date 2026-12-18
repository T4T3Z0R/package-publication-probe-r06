"""Admission and writer quiescence for the future protected migration job."""

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

from github_validation_history import run_attempt_evidence
from package_fingerprint import git
from package_migration_transport import ACTIVE_RUNS, WORKFLOWS
from package_release_contract import CONTRACTS
from publication_admission import (
    BRANCH_REF, DISPATCH, MAIN_BRANCH, REPOSITORY_ID, AdmissionError, check_main, matches_id,
    object_value, require, require_production, runner_id,
)
from publisher_candidate import SHA256
from publisher_github import API, OID, REPO_PATH, REPOSITORY

WORKFLOW = ".github/workflows/migrate-package-history.yml"
JOB_ID = "migrate"
JOB_NAME = "Migrate signed package history"
GIT_TIMEOUT = 30
LEGACY_WRITERS = frozenset(".github/workflows/" + spec.workflow for spec in CONTRACTS.values()) | {
    ".github/workflows/maintain-package-history.yml",
}


@dataclass(frozen=True)
class ApprovedMigration:
    revision: str
    copy: bool
    inventory_sha256: str | None
    run_id: int
    attempt: int
    job_id: int


def active_job(get, revision, run_id, attempt):
    run, jobs = run_attempt_evidence(get, REPOSITORY, run_id, attempt, max_pages=1)
    require_production(object_value(run, "repository"))
    require_production(object_value(run, "head_repository"))
    require(run.get("event") == DISPATCH and run.get("status") == "in_progress"
            and run.get("conclusion") is None and run.get("head_branch") == MAIN_BRANCH
            and run.get("head_sha") == revision
            and run.get("path") in (WORKFLOW, f"{WORKFLOW}@main", f"{WORKFLOW}@{BRANCH_REF}"),
            "Unexpected migration run")
    matches = [job for job in jobs if job.get("name") == JOB_NAME]
    require(len(matches) == 1, "Expected one registered migration job")
    job = matches[0]
    require(matches_id(job.get("run_id"), run_id)
            and ("run_attempt" not in job or matches_id(job["run_attempt"], attempt))
            and job.get("status") == "in_progress" and job.get("conclusion") is None
            and job.get("head_sha") == revision and job.get("head_branch", MAIN_BRANCH) == MAIN_BRANCH,
            "Migration job is no longer active")
    return job["id"]


def admit_migration(api, root, inputs, environ):
    require(isinstance(inputs, dict) and inputs.get("migrate") is True
            and type(inputs.get("copy")) is bool and type(inputs.get("writers_quiesced")) is bool,
            "Expected typed migration, copy and quiescence inputs")
    copy = inputs["copy"]
    revision = inputs.get("expected_revision")
    digest = inputs.get("inventory_sha256")
    require(inputs.keys() == {"migrate", "copy", "writers_quiesced", "expected_revision", "inventory_sha256"}
            and isinstance(revision, str) and OID.fullmatch(revision)
            and isinstance(digest, str) and (SHA256.fullmatch(digest) if copy else digest == "")
            and inputs["writers_quiesced"] is copy,
            "Expected approved inventory and quiescence attestation for copy")
    require(environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and runner_id(environ, "GITHUB_REPOSITORY_ID") == REPOSITORY_ID
            and environ.get("GITHUB_EVENT_NAME") == DISPATCH and environ.get("GITHUB_REF") == BRANCH_REF
            and environ.get("GITHUB_WORKFLOW_REF") == f"{REPOSITORY}/{WORKFLOW}@{BRANCH_REF}"
            and environ.get("GITHUB_SHA") == revision and environ.get("GITHUB_WORKFLOW_SHA") == revision
            and environ.get("GITHUB_JOB") == JOB_ID, "Unexpected migration runner identity")
    try:
        with Path(environ["GITHUB_EVENT_PATH"]).open("rb") as stream:
            payload = stream.read(65537)
        require(len(payload) <= 65536, "Migration dispatch exceeds the byte limit")
        event = json.loads(payload)
        require(git(root, "rev-parse", "--show-toplevel", timeout=GIT_TIMEOUT) == str(root)
                and git(root, "rev-parse", "--verify", "HEAD", timeout=GIT_TIMEOUT) == revision
                and not git(root, "status", "--porcelain=v1", "--untracked-files=all", timeout=GIT_TIMEOUT),
                "Migration requires a clean exact infrastructure checkout")
    except (KeyError, OSError, ValueError, RecursionError, subprocess.SubprocessError):
        raise AdmissionError("Cannot verify migration checkout and event") from None
    require(isinstance(event, dict), "Malformed migration dispatch")
    require_production(object_value(event, "repository"))
    require(event.get("ref") in (MAIN_BRANCH, BRANCH_REF)
            and ("workflow" not in event or event["workflow"] in (WORKFLOW, Path(WORKFLOW).name)),
            "Unexpected migration dispatch branch or workflow")
    observed = object_value(event, "inputs")
    require(observed.keys() == inputs.keys() and all(
        (observed[key] is value or observed[key] == str(value).lower()) if type(value) is bool
        else observed[key] == value for key, value in inputs.items()
    ), "Migration inputs differ from the dispatch")
    run_id, attempt = (runner_id(environ, key) for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    job_id = active_job(api.admission_get, revision, run_id, attempt)
    check_main(api.admission_get, revision)
    api.admit_capacity(copy=copy)
    return ApprovedMigration(revision, copy, digest or None, run_id, attempt, job_id)


def complete_collection(api, endpoint, field):
    response = api.get_response(endpoint)
    document = response.json_object()
    records = document.get(field)
    total = document.get("total_count")
    require(not response.links and isinstance(records, list) and type(total) is int
            and total == len(records) < 100 and all(isinstance(record, dict) for record in records),
            "Incomplete legacy writer evidence")
    return records


def verify_quiescence(api):
    writers = {}
    for workflow in complete_collection(api, WORKFLOWS, "workflows"):
        path = workflow.get("path")
        require(isinstance(path, str), "Malformed workflow path")
        if path in LEGACY_WRITERS:
            identity = workflow.get("id")
            require(path not in writers and type(identity) is int and identity > 0
                    and workflow.get("state") == "disabled_manually"
                    and workflow.get("url") == f"{API}/{REPO_PATH}/actions/workflows/{identity}",
                    "Legacy writer is not verifiably disabled")
            writers[path] = identity
    ids = set(writers.values())
    require(writers.keys() == LEGACY_WRITERS and len(ids) == len(writers),
            "Legacy writer registry is incomplete")
    for endpoint in ACTIVE_RUNS:
        for run in complete_collection(api, endpoint, "workflow_runs"):
            identity = run.get("workflow_id")
            path = run.get("path")
            require(type(identity) is int and identity > 0 and isinstance(path, str),
                    "Malformed active workflow identity")
            require(identity not in ids and path.split("@", 1)[0] not in LEGACY_WRITERS,
                    "Legacy writer has an unfinished run")
    return writers
