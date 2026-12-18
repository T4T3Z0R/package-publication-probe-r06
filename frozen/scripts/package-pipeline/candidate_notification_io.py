#!/usr/bin/env python3
"""Send informational alerts for verified pending candidate reviews."""

import argparse
import json
import os
import re
import subprocess
import sys
from functools import partial
from pathlib import Path
from urllib.parse import urlencode

from candidate_notification_state import (
    ISSUE_MARKER, RECEIPT, TITLE, has_receipt, record_body, trusted,
)
from candidate_review import plan
from github_candidate_issues import REPOSITORY, issue_history
from github_validation_history import github_api

PUSHOVER_URL = "https://api.pushover.net/1/messages.json"
SHA = re.compile(r"[0-9a-f]{40}\Z")
OWNER = "T4T3Z0R"
IO_ERRORS = (ValueError, OSError, subprocess.SubprocessError)


def authorize(env, *, read, checkout):
    """Verify live production and workflow authorization before delivery."""
    for key, value in {
        "CANDIDATE_NOTIFICATION_WRITE_ENABLED": "1",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_RUN_ATTEMPT": "1",
    }.items():
        if env.get(key) != value:
            raise ValueError(f"Unauthorized notification context for {key}")

    event = env.get("GITHUB_EVENT_NAME")
    if event != "schedule" and (
        event != "workflow_dispatch"
        or env.get("GITHUB_ACTOR") != OWNER
        or env.get("GITHUB_TRIGGERING_ACTOR") != OWNER
        or env.get("REQUESTED_CONFIRMATION") != "CREATE REVIEW ISSUE"
    ):
        raise ValueError("Unauthorized notification event")

    run = env.get("GITHUB_RUN_ID", "")
    sha = env.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[1-9][0-9]*", run) or not SHA.fullmatch(sha):
        raise ValueError("Invalid workflow identity")

    for key in ("GH_TOKEN", "PUSHOVER_APP_TOKEN", "PUSHOVER_USER_KEY"):
        if not env.get(key):
            raise ValueError(f"Missing notification credential for {key}")

    if checkout() != sha or read(f"repos/{REPOSITORY}/branches/main")["commit"]["sha"] != sha:
        raise ValueError("Notification production revision changed")
    return int(run)


def issue_comments(read, endpoint, count):
    if type(count) is not int or not 0 <= count <= 10000:
        raise ValueError("Invalid issue comment count")
    comments = []
    for start in range(0, count, 100):
        page = read(f"{endpoint}/comments?per_page=100&page={start // 100 + 1}")
        if not isinstance(page, list) or len(page) != min(100, count - start):
            raise ValueError("Incomplete or changed issue comment history")
        comments.extend(page)
    return comments


def eligible(issue, number, package, candidate, title, config):
    if not isinstance(issue, dict) or type(issue.get("number")) is not int or issue["number"] != number:
        raise ValueError("Unexpected issue identity")
    if not trusted(issue) or "pull_request" in issue:
        return False
    body = issue.get("body")
    if issue.get("state") != "open" or not isinstance(body, str) or ISSUE_MARKER not in body:
        return False
    if issue.get("title") != title or body.count(ISSUE_MARKER) != 1 or ISSUE_MARKER not in body.splitlines():
        raise ValueError("Malformed candidate issue identity")
    if not isinstance(config, dict) or config.get("status") != "approved" or config.get("auto_publish") is not False:
        return False
    selected = config.get("source_ref")
    if candidate == selected or any(body.splitlines().count(line) != 1 for line in (
        f"- Package: `{package}`", f"- Candidate: `{candidate}`", f"- Selected: `{selected}`",
    )):
        raise ValueError("Candidate source evidence changed")
    labels = issue.get("labels")
    if not isinstance(labels, list) or any(
        not isinstance(label, dict) or not isinstance(label.get("name"), str) for label in labels
    ):
        raise ValueError("Malformed candidate issue labels")
    return not any(label["name"].startswith("candidate:") for label in labels)


def post_receipt(number, body, *, runner=subprocess.run):
    posted = json.loads(runner(
        ["gh", "api", "--method", "POST", f"repos/{REPOSITORY}/issues/{number}/comments",
         "--raw-field", f"body={body}"],
        check=True, capture_output=True, text=True, timeout=30,
    ).stdout)
    if not trusted(posted) or posted.get("body") != body or type(posted.get("id")) is not int or posted["id"] < 1:
        raise ValueError("Unconfirmed GitHub receipt")


def send_pushover(number, package, candidate, *, app_token, user_key, runner=subprocess.run):
    """Submit one bounded POST with credentials passed on stdin."""
    form = urlencode({
        "token": app_token,
        "user": user_key,
        "title": "Package candidate review required",
        "message": f"{package} candidate {candidate} needs manual review. No build or publication authorized.",
        "url": f"https://github.com/{REPOSITORY}/issues/{number}",
        "url_title": "Open candidate review",
    }).encode()
    response = runner(
        ["curl", "-q", "--fail", "--silent", "--max-time", "15", "--max-filesize", "65536",
         "--proto", "=https", "--data-binary", "@-", "--write-out", "\n%{http_code}", PUSHOVER_URL],
        input=form, capture_output=True, check=True, timeout=20,
        env={k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "PUSHOVER_APP_TOKEN", "PUSHOVER_USER_KEY")},
    ).stdout
    payload, _, status = response.rpartition(b"\n")
    if status != b"200" or len(payload) > 65536:
        raise ValueError("Unconfirmed Pushover delivery")
    result = json.loads(payload)
    receipt = result.get("request") if isinstance(result, dict) else None
    if not isinstance(receipt, str) or not RECEIPT.fullmatch(receipt) or type(result.get("status")) is not int or result["status"] != 1:
        raise ValueError("Unconfirmed Pushover delivery")
    return receipt


def deliver_batch(targets, registry, run_id, *, read, send, post):
    """Attempt eligible deliveries independently, with no repeat mutation."""
    rows = []
    seen = set()
    for target in targets:
        number = target.get("issue_number") if isinstance(target, dict) else None
        row = {"issue_number": number if type(number) is int and number > 0 else None}
        rows.append(row)
        failure = "issue_verification_failed"
        try:
            if row["issue_number"] is None or number in seen:
                raise ValueError("Invalid target issue number")
            seen.add(number)
            package, candidate = target["package"], target["candidate"]
            title = f"Package candidate: {package} @ {candidate}"
            if not isinstance(package, str) or not isinstance(candidate, str) or not TITLE.fullmatch(title):
                raise ValueError("Invalid target candidate")
            endpoint = f"repos/{REPOSITORY}/issues/{number}"
            config = registry.get(package)
            issue = read(endpoint)
            if not eligible(issue, number, package, candidate, title, config):
                row["outcome"] = "ineligible"
                continue
            # Read comments only for verified open targets.
            comments = issue_comments(read, endpoint, issue.get("comments"))
            if has_receipt(number, package, candidate, comments):
                row["outcome"] = "already_delivered"
                continue
            failure = "delivery_unconfirmed"
            receipt = send(number, package, candidate)
            if not isinstance(receipt, str) or not RECEIPT.fullmatch(receipt):
                raise ValueError("Invalid delivery receipt")
            failure = "receipt_unconfirmed"
            post(number, record_body(number, package, candidate, run_id, receipt))
            row["outcome"] = "delivered"
        except (KeyError, ValueError, OSError, subprocess.SubprocessError):
            row["outcome"] = failure
    return rows


def scheduled_targets(proposals, read):
    """Find current proposals in a single issue inventory."""
    by_title = {proposal["title"]: proposal for proposal in proposals}
    groups = {}
    for issue in issue_history(read):
        title = issue.get("title")
        if (
            isinstance(title, str) and title in by_title and trusted(issue)
            and "pull_request" not in issue and issue.get("state") == "open"
        ):
            groups.setdefault(title, []).append(issue["number"])
    targets = []
    for title, numbers in groups.items():
        proposal = by_title[title]
        targets.append({
            "issue_number": numbers[0] if len(numbers) == 1 else None,
            "package": proposal["package"],
            "candidate": proposal["candidate"],
        })
    return targets


def main():
    parser = argparse.ArgumentParser()
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--verified-writes", type=Path)
    sources.add_argument("--scheduled-report", type=Path)
    args = parser.parse_args()

    try:
        env = os.environ
        if args.scheduled_report:
            if env.get("GITHUB_EVENT_NAME") != "schedule":
                raise ValueError("Scheduled report requires a scheduled run")
            proposals = plan(json.loads(args.scheduled_report.read_text()))
            targets = proposals
        else:
            if env.get("GITHUB_EVENT_NAME") != "workflow_dispatch":
                raise ValueError("Verified write file requires manual dispatch")
            writes = json.loads(args.verified_writes.read_text())
            if not isinstance(writes, list):
                raise ValueError("Invalid verified issue results")
            targets = [row for row in writes if not isinstance(row, dict) or row.get("decision") == "pending"]
        if not targets:
            print('{"accepted_notifications": 0, "issues": []}')
            return 0

        read = partial(github_api, timeout=30)
        run = authorize(env, read=read, checkout=lambda: subprocess.check_output(
            ["git", "-c", f"safe.directory={env.get('GITHUB_WORKSPACE', '')}", "rev-parse", "HEAD"],
            text=True, timeout=10,
        ).strip())
        if args.scheduled_report:
            targets = scheduled_targets(proposals, read)
        registry = json.loads(Path("arch/packages/manifest.json").read_text())["packages"]
        if not isinstance(registry, dict):
            raise ValueError("Invalid package registry")
        rows = deliver_batch(
            targets, registry, run, read=read, post=post_receipt,
            send=partial(send_pushover, app_token=env["PUSHOVER_APP_TOKEN"], user_key=env["PUSHOVER_USER_KEY"]),
        )
    except (KeyError, TypeError, *IO_ERRORS):
        print('{"error": "candidate notification setup failed"}')
        return 1

    print(json.dumps({
        "accepted_notifications": sum(row["outcome"] == "delivered" for row in rows),
        "issues": rows,
    }, sort_keys=True))
    return int(any(row["outcome"].endswith(("_failed", "_unconfirmed")) for row in rows))


if __name__ == "__main__":
    sys.exit(main())
