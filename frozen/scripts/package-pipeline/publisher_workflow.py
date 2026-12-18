"""Runner handoff and reporting for the protected package publisher."""

import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import suppress
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from candidate_notification_io import PUSHOVER_URL
from package_release_contract import CONTRACTS
from publication_admission import MAX_ARCHIVE_BYTES, runner_id
from publication_orchestration import run_publisher
from publication_result import PublicationResult
from publisher_candidate import GameShellOutputs
from publisher_github import API, OID, REPO_PATH, REPOSITORY, NoRedirect
from publisher_metadata import SIGNING_SUBKEY, gpg, sign_detached

ROOT = Path(__file__).resolve().parents[2]
RESULT_LIMIT = 256 * 1024
RESULT_KEYS = PublicationResult().summary().keys() | {"notification"}
RESULT_FIELDS = (
    "operation", "outcome", "reason", "publication_verified", "restoration_verified",
    "recovery", "predecessor", "restored", "cleanup", "cleanup_removed", "cleanup_unverified",
    "public_converged", "public_head", "observed_head", "owner_attention",
)
OUTCOMES = {
    "preparation_failed", "staging_failed_predecessor_preserved", "commit_rejected_predecessor_preserved",
    "published", "committed_but_unconfirmed", "predecessor_restored", "restoration_unconfirmed",
    "restoration_failed", "unexpected_competing_state", "unresolved",
}
HEADS = ("predecessor", "restored", "public_head", "observed_head", "successor")


def read_json_line(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or not data.endswith(b"\n") or b"\n" in data[:-1] or b"\r" in data:
        raise ValueError("Invalid structured evidence line")
    line = data[:-1].decode()
    return line, json.loads(line)


def load_result(scratch):
    """Read the single sanitized JSON line written by the accepted publisher."""
    line, report = read_json_line(scratch / "result.json", RESULT_LIMIT)
    if not isinstance(report, dict) or report.keys() != RESULT_KEYS:
        raise ValueError("Invalid structured publication result fields")
    return line, report


def download_archive(artifact_id, token, archive, *, opener=None):
    """Follow the Actions ZIP endpoint's single redirect without credentials."""
    if opener is None:
        opener = build_opener(ProxyHandler({}), NoRedirect()).open
    request = Request(f"{API}/{REPO_PATH}/actions/artifacts/{artifact_id}/zip", headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        with opener(request, timeout=10):
            raise ValueError("Expected an Actions artifact redirect")
    except HTTPError as response:
        with response:
            locations = response.headers.get_all("Location", [])
            if response.code != 302 or len(locations) != 1:
                raise ValueError("Expected an Actions artifact redirect") from None

    url = locations[0]
    target = urlsplit(url)
    if (not re.fullmatch(r"[!-~]{1,8192}", url) or "\\" in url or target.scheme != "https"
            or not target.hostname or target.username is not None or target.port not in (None, 443)
            or target.fragment):
        raise ValueError("Invalid Actions artifact redirect")
    try:
        response = opener(Request(url, headers={"Accept-Encoding": "identity"}), timeout=10)
    except HTTPError as error:
        error.close()
        raise ValueError("Actions artifact download failed") from None
    with response:
        if response.status != 200:
            raise ValueError("Actions artifact download failed")
        remaining = MAX_ARCHIVE_BYTES
        with archive.open("xb") as output:
            while block := response.read(min(1024 * 1024, remaining + 1)):
                remaining -= len(block)
                if remaining < 0:
                    raise ValueError("Actions artifact exceeds the archive limit")
                output.write(block)
            if remaining == MAX_ARCHIVE_BYTES:
                raise ValueError("Actions artifact download is empty")


def publish(scratch):
    env = os.environ
    key = env.pop("ARCH_REPO_SIGNING_KEY", "").encode()
    passphrase = env.pop("ARCH_REPO_SIGNING_PASSPHRASE", "").encode()
    package = env["PUBLISH_PACKAGE"]
    gameshell = None
    if package == "gameshell":
        gameshell = GameShellOutputs(
            source_sha=env["GAMESHELL_SOURCE_SHA"], pkgver=env["GAMESHELL_PKGVER"],
            pkgrel=env["GAMESHELL_PKGREL"], package_file=env["GAMESHELL_PACKAGE_FILE"],
        )
    result_path = scratch / "result.json"
    with tempfile.TemporaryDirectory(prefix="package-gpg-", dir="/tmp", ignore_cleanup_errors=True) as directory:
        home = Path(directory)
        imported = False

        def sign(payload, signature):
            nonlocal imported
            if not imported:
                if not key or not passphrase:
                    raise ValueError("Missing protected signing credentials")
                gpg(home, "--import", input_data=key + b"\n")
                gpg(home, "--list-secret-keys", SIGNING_SUBKEY + "!")
                imported = True
            sign_detached(home, payload, signature, subkey=SIGNING_SUBKEY, passphrase=passphrase)

        try:
            with result_path.open("x") as output:
                code = run_publisher(
                    output=output, root=ROOT, package=package, inputs=json.loads(env["WORKFLOW_INPUTS"]),
                    selected_source=env["SELECTED_SOURCE"], artifact_id=runner_id(env, "CANDIDATE_ARTIFACT_ID"),
                    archive=scratch / "candidate.zip", sign=sign, gameshell=gameshell,
                )
        finally:
            with suppress(OSError, subprocess.SubprocessError):
                subprocess.run(["gpgconf", "--homedir", home, "--kill", "gpg-agent"],
                               capture_output=True, check=True, timeout=5)
    try:
        line, _ = load_result(scratch)
    except (OSError, RecursionError, ValueError):
        with suppress(OSError):
            print("::warning::Structured publication result unavailable")
        return code

    with suppress(OSError):
        print(f"publication_result={line}", flush=True)
    try:
        with Path(env["GITHUB_OUTPUT"]).open("a") as output:
            output.write(f"result={line}\n")
    except (KeyError, OSError):
        with suppress(OSError):
            print("::warning::Could not set the structured publication step output")
    return code


def read_result(scratch, step_status):
    """Use only the publisher's bounded, validated completion fields."""
    try:
        if scratch is None:
            raise ValueError
        _, report = load_result(scratch)
        status = {name: report[name] for name in RESULT_FIELDS}
        result = PublicationResult(**{
            name: status[name] for name in RESULT_FIELDS
            if name not in {"publication_verified", "restoration_verified"}
        }, package=report["package"])
        if (result.operation != "publication" or result.outcome not in OUTCOMES
                or result.package not in CONTRACTS
                or result.recovery not in {"not_needed", "verified", "unconfirmed", "failed"}
                or result.cleanup not in {"not_needed", "verified", "failed", "stopped", "preserved"}
                or (result.reason is not None and not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", result.reason))
                or type(result.owner_attention) is not bool
                or (result.public_converged is not None and type(result.public_converged) is not bool)
                or any(report[name] is not None and not OID.fullmatch(report[name]) for name in HEADS)
                or any(not isinstance(ids, list) or any(type(item) is not int or item <= 0 for item in ids)
                       for ids in (result.cleanup_removed, result.cleanup_unverified))
                or status["publication_verified"] is not result.publication_verified
                or status["restoration_verified"] is not result.restoration_verified
                or step_status != ("success" if result.publication_verified else "failure")
                or (result.publication_verified and (not result.public_converged or result.public_head is None
                    or result.public_head != report["successor"] or result.public_head != result.observed_head))
                or (result.restoration_verified and (not result.public_converged or result.restored is None
                    or result.public_head != result.restored))
                or report["notification"] != result.notification()):
            raise ValueError
        return status, report["notification"]
    except (KeyError, OSError, RecursionError, TypeError, ValueError):
        result = PublicationResult(outcome="unresolved", reason="result_unavailable",
                                   recovery="unknown", cleanup="unknown", owner_attention=True)
        summary = result.summary()
        return {name: summary[name] for name in RESULT_FIELDS}, result.notification()


def notify(notification, *, url_title="View publication run"):
    run_id = runner_id(os.environ, "GITHUB_RUN_ID")
    token = os.environ["PUSHOVER_APP_TOKEN"]
    user = os.environ["PUSHOVER_USER_KEY"]
    if not token or not user:
        raise ValueError("Missing Pushover credentials")
    form = urlencode(notification | {
        "token": token, "user": user,
        "url": f"https://github.com/{REPOSITORY}/actions/runs/{run_id}",
        "url_title": url_title,
    }).encode()
    request = Request(PUSHOVER_URL, data=form, headers={
        "Content-Type": "application/x-www-form-urlencoded",
    })
    try:
        response = build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=15)
    except HTTPError as error:
        error.close()
        raise ValueError("Pushover delivery was not confirmed") from None
    with response:
        data = response.read(65537)
        if response.status != 200 or len(data) > 65536:
            raise ValueError("Pushover delivery was not confirmed")
        result = json.loads(data)
        if not isinstance(result, dict) or result.get("status") != 1:
            raise ValueError("Pushover delivery was not confirmed")


def main(operation, directory):
    scratch = Path(directory) if re.fullmatch(r"/tmp/packages-actions\.[a-zA-Z0-9]{8}", directory) else None
    try:
        if operation == "download":
            if scratch is None or not os.environ.get("GITHUB_TOKEN"):
                raise ValueError("Missing Actions download configuration")
            download_archive(runner_id(os.environ, "CANDIDATE_ARTIFACT_ID"),
                             os.environ["GITHUB_TOKEN"], scratch / "candidate.zip")
        elif operation == "publish":
            if scratch is None:
                raise ValueError("Missing publisher scratch directory")
            return publish(scratch)
        else:
            status, notification = read_result(scratch, os.environ.get("PUBLISHER_STATUS"))
            if operation == "notify":
                notify(notification)
            elif operation == "summarize":
                delivery = {"success": "delivered", "failure": "failed"}.get(
                    os.environ.get("NOTIFICATION_STATUS"), "unconfirmed")
                with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as output:
                    output.write("## Package publication result\n\n")
                    for field, value in status.items():
                        label = field.replace("_", " ").capitalize()
                        output.write(f"- {label} — {value if value is not None else 'unknown'}\n")
                    output.write(f"- Pushover notification — {delivery}\n")
    except (KeyError, OSError, ValueError, http.client.HTTPException):
        print(f"::error::Package publisher workflow could not complete {operation}")
        return 1
    finally:
        if operation == "summarize" and scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
