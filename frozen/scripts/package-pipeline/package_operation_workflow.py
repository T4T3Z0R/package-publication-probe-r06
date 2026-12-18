"""Handoff and reporting for the three protected operator workflows."""

import hashlib
import http.client
import json
import os
import re
import sys
from contextlib import ExitStack, suppress
from dataclasses import asdict
from pathlib import Path

from package_migration import MigrationResult, run_migration
from pool_maintenance import MaintenanceResult, run_maintenance
from publication_recovery import run_operator_recovery
from publication_result import PublicationResult
from publisher_github import OID
from publisher_workflow import RESULT_KEYS, ROOT, notify, read_json_line

TITLES = {"restore": "Package repository recovery", "maintain": "Package pool maintenance",
          "migrate": "Package history migration"}
MAINTENANCE_KEYS = asdict(MaintenanceResult()).keys() | {"maintenance_verified", "notification"}
MIGRATION_KEYS = asdict(MigrationResult()).keys() | {"migration_verified"}
INVENTORY_FILE = "approval-inventory.json"
EVIDENCE_LIMIT = 1024 * 1024
STEP_OUTPUT_LIMIT = 240 * 1024  # Leave room for both JSON outputs in the Actions output allowance.
EVIDENCE_ERRORS = (OSError, RecursionError, TypeError, ValueError)


def run(operation, scratch):
    inputs = json.loads(os.environ["WORKFLOW_INPUTS"])
    with ExitStack() as files:
        output = files.enter_context((scratch / "result.json").open("x"))
        if operation == "restore":
            return run_operator_recovery(output=output, root=ROOT, inputs=inputs)

        plan_output = files.enter_context((scratch / "plan.json").open("x"))
        if operation == "maintain":
            inputs["historical_revisions"] = json.loads(inputs.get("historical_revisions", "[]"))
            return run_maintenance(output=output, plan_output=plan_output, root=ROOT, inputs=inputs)

        # An unavailable evidence file must leave the inspection and its result running.
        inventory = None
        if inputs.get("copy") is False:
            with suppress(OSError):
                inventory = files.enter_context((scratch / INVENTORY_FILE).open("xb", buffering=0))
        return run_migration(output=output, plan_output=plan_output, root=ROOT, inputs=inputs,
                             inventory_output=inventory)


def verification(operation, result):
    """Check each callable's own result and successful outcomes."""
    outcome = result["outcome"]
    if operation == "restore":
        verified = outcome == "predecessor_restored"
        valid = (result.keys() == RESULT_KEYS and result["operation"] == "operator_restoration"
                 and result["publication_verified"] is False and result["restoration_verified"] is verified
                 and outcome in {"predecessor_restored", "restoration_unconfirmed", "restoration_failed",
                                 "unexpected_competing_state"}
                 and (result["recovery"] == "verified") is verified
                 and (not verified or (result["public_converged"] is True
                      and OID.fullmatch(result["restored"])
                      and result["restored"] == result["observed_head"] == result["public_head"])))
    elif operation == "maintain":
        verified = outcome in {"verified_completion", "verified_noop"}
        valid = (result.keys() == MAINTENANCE_KEYS and result["operation"] == "pool_maintenance"
                 and result["maintenance_verified"] is verified
                 and (verified or outcome in {"admission_failed", "precondition_failed", "blocked",
                                              "partial_maintenance", "unexpected_competing_state"})
                 and (not verified or result["mode"] in {"delete", "inspect"}))
    else:
        verified = outcome in {"verified_completion", "already_migrated", "inspection"}
        valid = (result.keys() == MIGRATION_KEYS and result["migration_verified"] is verified
                 and (verified or outcome in {"partial_migration", "blocked", "uncertain", "competing_state",
                                              "admission_failed", "precondition_failed"})
                 and (not verified or result["mode"] == ("inspect" if outcome == "inspection" else "copy")))
    if not valid or (operation != "migrate" and type(result["owner_attention"]) is not bool):
        raise ValueError("Unexpected operation result")
    if not isinstance(result["requests"], dict):
        raise ValueError("Unexpected request evidence")
    if operation == "restore":
        if (result["recovery"] not in {"not_needed", "verified", "unconfirmed", "failed"}
                or result["cleanup"] not in {"not_needed", "verified", "failed", "stopped", "preserved"}
                or (result["public_converged"] is not None and type(result["public_converged"]) is not bool)
                or any(result[field] is not None and not OID.fullmatch(result[field]) for field in
                       ("predecessor", "restored", "expected_head", "observed_head", "public_head"))
                or any(not isinstance(ids, list) or any(type(item) is not int or item <= 0 for item in ids)
                       for ids in (result["cleanup_removed"], result["cleanup_unverified"]))):
            raise ValueError("Unexpected restoration evidence")
    if operation != "restore":
        plan = result["plan"]
        if not isinstance(plan, dict) and (verified or plan is not None):
            raise ValueError("Unexpected operation plan")
    if operation in {"restore", "maintain"}:
        notification = result["notification"]
        if (not isinstance(notification, dict) or notification.keys() != {"title", "message"}
                or notification["title"] != TITLES[operation]
                or not re.fullmatch(r"[A-Za-z0-9 .-]{1,512}", notification["message"])):
            raise ValueError("Unexpected operation notification")
    return verified


def completion(operation, scratch, step_status):
    try:
        if scratch is None:
            raise ValueError("Missing private operation directory")
        line, result = read_json_line(scratch / "result.json", EVIDENCE_LIMIT)
        if not isinstance(result, dict):
            raise ValueError("Unexpected operation result")
        verified = verification(operation, result)
        reason = result["reason"]
        if reason is not None and not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", reason):
            raise ValueError("Unexpected operation reason")
        if step_status == ("success" if verified else "failure"):
            return line, result, None
        reason, diagnostic = "process_result_disagreement", line
    except (*EVIDENCE_ERRORS, KeyError):
        reason, diagnostic = "result_unavailable", None
    return None, {"outcome": "unresolved", "reason": reason, "owner_attention": True}, diagnostic


def emit(name, value):
    print(f"{name}={value}", flush=True)
    if len(value) > STEP_OUTPUT_LIMIT:
        print(f"::notice::The complete {name} exceeds the step output limit and is available in the job log")
        return
    with suppress(KeyError, OSError):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            output.write(f"{name}={value}\n")


def report(operation, scratch, line, result, diagnostic):
    if line is None:
        line = json.dumps(result, sort_keys=True)
    emit("result", line)
    if diagnostic is not None:
        print(f"runtime_result_disagreement={diagnostic}", flush=True)

    if operation != "restore" and scratch is not None:
        with suppress(*EVIDENCE_ERRORS):
            plan_line, plan = read_json_line(scratch / "plan.json", EVIDENCE_LIMIT)
            if isinstance(plan, dict) and (result["outcome"] == "unresolved" or plan == result.get("plan")):
                emit("plan", plan_line)

    details = {
        "restore": ("operation", "publication_verified", "restoration_verified", "recovery", "predecessor",
                    "restored", "expected_head", "observed_head", "public_head", "public_converged",
                    "cleanup", "cleanup_removed", "cleanup_unverified"),
        "maintain": ("mode", "family", "expected_head", "predecessor", "restoration_source",
                     "historical_revisions", "capacity"),
        "migrate": ("mode", "approved_revision", "observed_inventory_sha256", "destination_release_id",
                    "confirmed_copies", "remaining", "unresolved"),
    }[operation]
    summary = [f"## {TITLES[operation]}", ""]
    for field in ("outcome", "reason", "owner_attention", *details):
        if field in result:
            label = field.replace("_", " ").capitalize()
            summary.append(f"- {label} — `{json.dumps(result[field], sort_keys=True)}`")
    if operation == "maintain" and result["outcome"] != "unresolved":
        plan = result["plan"] or {}
        protection = plan.get("protection_sources", {})
        summary.append(f"- Protected revisions — `{json.dumps(protection, sort_keys=True)}`")
        for label, records in (
            ("Confirmed deletion IDs", result["deleted"]), ("Remaining batch IDs", result["remaining"]),
            ("Uncertain deletion IDs", result["uncertain"]), ("Unresolved inventory IDs", plan.get("unresolved", [])),
            ("Competing inventory IDs", [asset for difference in result["conflicting"]
                                        for asset in (difference["expected"], difference["observed"])
                                        if asset is not None]),
        ):
            ids = [record["id"] for record in records]
            summary.append(f"- {label} — `{json.dumps(ids)}`")
    exit_status = os.environ.get("OPERATION_EXIT") or "unavailable"
    summary.append(f"- Process exit status — {exit_status}")
    notification = {"success": "delivered", "failure": "failed"}.get(
        os.environ.get("NOTIFICATION_STATUS"), "unconfirmed")
    summary.append(f"- Pushover notification — {notification}")

    if operation == "migrate" and result["outcome"] == "inspection":
        try:
            with (scratch / INVENTORY_FILE).open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if digest != result["observed_inventory_sha256"]:
                raise ValueError("Inventory evidence differs from the admitted digest")
        except (*EVIDENCE_ERRORS, KeyError):
            summary.append("- Approval inventory evidence — unavailable")
        else:
            emit("approval_inventory", str(scratch / INVENTORY_FILE))
            summary.append(
                "- Approval inventory evidence — verified locally. Confirm successful publication "
                "in the subsequent artifact upload step."
            )

    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as output:
        output.write("\n".join(summary) + "\n")


def main(command, operation, directory):
    scratch = Path(directory) if re.fullmatch(r"/tmp/packages-operation\.[a-zA-Z0-9]{8}", directory) else None
    try:
        if operation not in TITLES:
            raise ValueError("Unexpected protected operation")
        if command == "run":
            if scratch is None:
                raise ValueError("Missing private operation directory")
            return run(operation, scratch)

        line, result, diagnostic = completion(operation, scratch, os.environ.get("OPERATION_STATUS"))
        if command == "notify":
            if line is not None and operation in {"restore", "maintain"}:
                notification = result["notification"]
            else:
                message = f"{result['outcome'].replace('_', ' ').capitalize()}."
                if result["reason"]:
                    message += f" Reason {result['reason'].replace('_', ' ')}."
                if result.get("owner_attention"):
                    message += " Owner attention required."
                notification = {"title": TITLES[operation], "message": message}
            notify(notification, url_title="View operation run")
        elif command == "report":
            report(operation, scratch, line, result, diagnostic)
    except (*EVIDENCE_ERRORS, KeyError, http.client.HTTPException):
        print(f"::error::Protected package operation could not complete {command}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
