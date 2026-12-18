"""Admit one protected operator restoration using only immutable repository history."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from github_validation_history import run_attempt_evidence
from package_fingerprint import git
from publication_admission import (
    BRANCH_REF, DISPATCH, MAIN_BRANCH, REPOSITORY_ID, AdmissionError, check_main, matches_id, object_value,
    require, require_production, runner_id,
)
from publication_orchestration import OPERATION_ERRORS, restore_metadata
from publication_preparation import verification_keyring, verify_metadata
from publication_result import PublicationResult
from publisher_github import OID, REPO_PATH, REPOSITORY, RESTORATION_READS, GitHub
from publisher_metadata import CompetingHead, expect_head, read_revision, save_revision
from publisher_pool import read_inventory, verify_retained
from publisher_public import PublicMetadata

RECOVERY_WORKFLOW = ".github/workflows/recover-package-publication.yml"
RECOVERY_JOB_ID = "restore"
RECOVERY_JOB_NAME = "Restore signed package metadata"


def admit_operator(api, root, inputs, environ):
    # The registered workflow's protected environment authorizes the deployment.
    require(isinstance(inputs, dict) and inputs.get("restore") is True,
            "Operator recovery requires explicit boolean restore:true")
    revision, current, source = (inputs.get(key) for key in (
        "expected_revision", "expected_current_head", "restoration_source",
    ))
    require(all(isinstance(value, str) and OID.fullmatch(value) for value in (revision, current, source))
            and source != current, "Recovery requires distinct exact revisions for current head and source")
    require(environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and runner_id(environ, "GITHUB_REPOSITORY_ID") == REPOSITORY_ID
            and environ.get("GITHUB_EVENT_NAME") == DISPATCH and environ.get("GITHUB_REF") == BRANCH_REF
            and environ.get("GITHUB_WORKFLOW_REF") == f"{REPOSITORY}/{RECOVERY_WORKFLOW}@{BRANCH_REF}"
            and environ.get("GITHUB_SHA") == revision and environ.get("GITHUB_WORKFLOW_SHA") == revision
            and environ.get("GITHUB_JOB") == RECOVERY_JOB_ID,
            "Runner does not identify the registered protected recovery job")
    try:
        event = json.loads(Path(environ["GITHUB_EVENT_PATH"]).read_text())
        require(git(root, "rev-parse", "--show-toplevel") == str(root)
                and git(root, "rev-parse", "--verify", "HEAD") == revision
                and not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
                "Recovery requires a clean checkout of the approved main revision")
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError):
        raise AdmissionError("Cannot verify recovery checkout and dispatch evidence") from None
    require(isinstance(event, dict), "Malformed recovery dispatch")
    require_production(object_value(event, "repository"))
    require(event.get("ref") in (MAIN_BRANCH, BRANCH_REF)
            and ("workflow" not in event or event["workflow"] in (RECOVERY_WORKFLOW, Path(RECOVERY_WORKFLOW).name)),
            "Unexpected recovery dispatch target")
    event_inputs = object_value(event, "inputs")
    require((event_inputs.get("restore") is True or event_inputs.get("restore") == "true")
            and all(event_inputs.get(key) == inputs[key] for key in (
                "expected_revision", "expected_current_head", "restoration_source",
            )), "Recovery inputs differ from workflow dispatch")
    run_id, attempt = (runner_id(environ, name) for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    run, jobs = run_attempt_evidence(api.admission_get, REPOSITORY, run_id, attempt, max_pages=1)
    require_production(object_value(run, "repository"))
    require_production(object_value(run, "head_repository"))
    require(run.get("event") == DISPATCH and run.get("status") == "in_progress" and run.get("conclusion") is None
            and run.get("head_branch") == MAIN_BRANCH and run.get("head_sha") == revision
            and run.get("path") in (RECOVERY_WORKFLOW, f"{RECOVERY_WORKFLOW}@main", f"{RECOVERY_WORKFLOW}@{BRANCH_REF}"),
            "GitHub run does not identify the recovery dispatch")
    matches = [job for job in jobs if job.get("name") == RECOVERY_JOB_NAME]
    require(len(matches) == 1, "Expected exactly one registered recovery job")
    job = matches[0]
    require(matches_id(job.get("run_id"), run_id)
            and ("run_attempt" not in job or matches_id(job["run_attempt"], attempt))
            and job.get("status") == "in_progress" and job.get("conclusion") is None
            and job.get("head_sha") == revision and job.get("head_branch", MAIN_BRANCH) == MAIN_BRANCH,
            "Recovery job does not match the active attempt and approved revision")
    check_main(api.admission_get, revision)
    api.admit_capacity()
    return revision, current, source


def require_ancestor(api, source, head, *, recovery=True):
    comparison = api.get(f"{REPO_PATH}/compare/{source}...{head}?per_page=1&page=1", recovery=recovery)
    require(comparison.get("status") == "ahead" and type(comparison.get("ahead_by")) is int
            and comparison["ahead_by"] > 0 and comparison.get("behind_by") == 0
            and object_value(comparison, "base_commit").get("sha") == source
            and object_value(comparison, "merge_base_commit").get("sha") == source,
            "Restoration source is not an ancestor of the expected current metadata head")


def recover_publication(*, root, inputs, environ=None, api=None, public=None):
    """Fresh protected execution, with one conditional restoration and no asset writes."""
    public = public if public is not None else PublicMetadata()
    environ = os.environ if environ is None else environ
    result = PublicationResult.for_execution(environ, operation="operator_restoration")
    result.outcome = "restoration_failed"
    result.recovery = "failed"
    try:
        api = api if api is not None else GitHub(operator=True)
        root = Path(root).resolve()
        revision, current, source = admit_operator(api, root, inputs, environ)
        result.approved_revision, result.expected_head, result.predecessor = revision, current, source
    except OPERATION_ERRORS:
        result.reason = "operator_admission_rejected"
        result.owner_attention = True
    else:
        try:
            expect_head(api, current, recovery=True)
            result.observed_head = current
            require_ancestor(api, source, current)
            base = read_revision(api, current, recovery=True)
            predecessor = read_revision(api, source, recovery=True)
            with tempfile.TemporaryDirectory(prefix="packages-restore-", dir="/tmp") as temporary:
                workspace = Path(temporary)
                directory = workspace / "predecessor"
                files = save_revision(public, predecessor, directory)
                verify = verification_keyring(root, revision, workspace / "verification-keyring")
                entries = verify_metadata(directory, verify)
                result.packages = {name: entry.version for name, entry in entries.items()}
                api.require_recovery(rest_attempts=RESTORATION_READS + 1)
                inventory = read_inventory(api, recovery=True)
                result.release_id = inventory.release_id
                verify_retained(inventory, entries)
                expect_head(api, current, recovery=True)
                check_main(lambda endpoint: api.get(endpoint, recovery=True), revision)
                restore_metadata(api, public, result, base, files, operator=True)
        except CompetingHead as error:
            result.outcome, result.observed_head = "unexpected_competing_state", error.observed
            result.reason, result.owner_attention = "restoration_head_changed", True
        except OPERATION_ERRORS:
            result.outcome, result.reason = "restoration_failed", "operator_restoration_precondition"
            result.owner_attention = True
    result.requests = (api.report() if api is not None else {}) | public.report()
    return result


def run_operator_recovery(*, output, **recovery):
    """Write one result and return the operator restoration exit code."""
    result = recover_publication(**recovery)
    result.write(output)
    return 0 if result.restoration_verified else 1
