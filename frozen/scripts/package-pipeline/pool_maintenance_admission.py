"""Admit the protected R04 maintenance job using R02 run and repository evidence."""

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

from github_validation_history import run_attempt_evidence
from package_fingerprint import git
from package_release_contract import CONTRACTS
from publication_admission import (
    BRANCH_REF, DISPATCH, MAIN_BRANCH, REPOSITORY_ID, AdmissionError, check_main, matches_id,
    object_value, require, require_production, runner_id,
)
from publisher_github import MAINTENANCE_NOMINATION_LIMIT, OID, REPOSITORY

WORKFLOW = ".github/workflows/maintain-package-pool.yml"
JOB_ID = "maintain"
JOB_NAME = "Maintain signed package pool"
GIT_TIMEOUT = 30


@dataclass(frozen=True)
class ApprovedMaintenance:
    revision: str
    head: str
    family: str
    delete: bool
    historical_revisions: tuple[str, ...]
    run_id: int
    run_attempt: int


def admit_maintenance(api, root, inputs, environ):
    # R04 supplies authorization through the existing protected environment.
    typed = {"maintain", "delete"}
    exact = {"expected_revision", "expected_current_head", "family"}
    allowed = typed | exact | {"historical_revisions"}
    require(isinstance(inputs, dict) and inputs.keys() <= allowed
            and inputs.get("maintain") is True and type(inputs.get("delete")) is bool,
            "Expected explicit typed maintenance and deletion inputs")
    revision = inputs.get("expected_revision")
    head = inputs.get("expected_current_head")
    family = inputs.get("family")
    historical = inputs.get("historical_revisions", [])
    require(all(isinstance(value, str) and OID.fullmatch(value) for value in (revision, head))
            and isinstance(family, str) and family in CONTRACTS,
            "Expected exact maintenance revisions and a registered family")
    require(isinstance(historical, list) and len(historical) <= MAINTENANCE_NOMINATION_LIMIT
            and all(isinstance(oid, str) and OID.fullmatch(oid) and oid != head for oid in historical)
            and len(set(historical)) == len(historical),
            "Expected a bounded list of distinct exact historical ancestor OIDs")
    require(environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and runner_id(environ, "GITHUB_REPOSITORY_ID") == REPOSITORY_ID
            and environ.get("GITHUB_EVENT_NAME") == DISPATCH and environ.get("GITHUB_REF") == BRANCH_REF
            and environ.get("GITHUB_WORKFLOW_REF") == f"{REPOSITORY}/{WORKFLOW}@{BRANCH_REF}"
            and environ.get("GITHUB_SHA") == revision and environ.get("GITHUB_WORKFLOW_SHA") == revision
            and environ.get("GITHUB_JOB") == JOB_ID, "Unexpected maintenance runner identity")
    try:
        event = json.loads(Path(environ["GITHUB_EVENT_PATH"]).read_text())
        require(git(root, "rev-parse", "--show-toplevel", timeout=GIT_TIMEOUT) == str(root)
                and git(root, "rev-parse", "--verify", "HEAD", timeout=GIT_TIMEOUT) == revision
                and not git(root, "status", "--porcelain=v1", "--untracked-files=all", timeout=GIT_TIMEOUT),
                "Maintenance requires a clean exact infrastructure checkout")
    except (KeyError, OSError, ValueError, subprocess.SubprocessError):
        raise AdmissionError("Cannot verify maintenance checkout and event") from None
    require(isinstance(event, dict), "Malformed maintenance dispatch")
    require_production(object_value(event, "repository"))
    require(event.get("ref") in (MAIN_BRANCH, BRANCH_REF)
            and ("workflow" not in event or event["workflow"] in (WORKFLOW, Path(WORKFLOW).name)),
            "Unexpected maintenance dispatch branch or workflow")
    event_inputs = object_value(event, "inputs")
    try:
        event_history = json.loads(event_inputs.get("historical_revisions", "[]"))
    except (TypeError, ValueError, RecursionError):
        raise AdmissionError("Malformed historical revisions in maintenance dispatch") from None
    require(event_inputs.keys() <= allowed
            and all(event_inputs.get(key) == inputs[key] for key in exact)
            and event_history == historical
            and all(event_inputs.get(key) is inputs[key]
                    or event_inputs.get(key) == str(inputs[key]).lower() for key in typed),
            "Maintenance inputs differ from the dispatch")
    run_id, attempt = (runner_id(environ, key) for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    run, jobs = run_attempt_evidence(api.admission_get, REPOSITORY, run_id, attempt, max_pages=1)
    require_production(object_value(run, "repository"))
    require_production(object_value(run, "head_repository"))
    require(run.get("event") == DISPATCH and run.get("status") == "in_progress" and run.get("conclusion") is None
            and run.get("head_branch") == MAIN_BRANCH and run.get("head_sha") == revision
            and run.get("path") in (WORKFLOW, f"{WORKFLOW}@main", f"{WORKFLOW}@{BRANCH_REF}"),
            "GitHub run does not identify the maintenance dispatch")
    matches = [job for job in jobs if job.get("name") == JOB_NAME]
    require(len(matches) == 1, "Expected exactly one registered maintenance job")
    job = matches[0]
    require(matches_id(job.get("run_id"), run_id)
            and ("run_attempt" not in job or matches_id(job["run_attempt"], attempt))
            and job.get("status") == "in_progress" and job.get("conclusion") is None
            and job.get("head_sha") == revision and job.get("head_branch", MAIN_BRANCH) == MAIN_BRANCH,
            "Maintenance job does not match the active authorized attempt")
    check_main(api.admission_get, revision)
    api.admit_capacity()
    return ApprovedMaintenance(revision, head, family, inputs["delete"], tuple(sorted(historical)), run_id, attempt)
