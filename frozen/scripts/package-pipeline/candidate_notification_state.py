"""Trusted candidate delivery receipts, including historical acceptances."""

import json
import re

ISSUE_MARKER = "<!-- t4t3z0r:candidate-alert:v1 -->"
COMMENT_MARKER = "<!-- t4t3z0r:candidate-alert-state:v1 -->"
TRUSTED_AUTHOR = "github-actions[bot]"
TITLE = re.compile(r"Package candidate: [a-z0-9-]+ @ [A-Za-z0-9._+-]{1,100}\Z")
RECEIPT = re.compile(r"[A-Za-z0-9-]{1,100}\Z")


def trusted(record):
    author = record.get("user") if isinstance(record, dict) else None
    return isinstance(author, dict) and author.get("login") == TRUSTED_AUTHOR


def record_body(number, package, candidate, run_id, receipt):
    entry = {
        "state": "accepted", "issue_number": number, "package": package,
        "candidate": candidate, "run_id": run_id, "pushover_request": receipt,
    }
    return COMMENT_MARKER + "\n" + json.dumps(entry, sort_keys=True)


def has_receipt(number, package, candidate, comments):
    """Recognize successful delivery. Old claims alone never block delivery."""
    prefix = COMMENT_MARKER + "\n"
    fields = {"state", "issue_number", "package", "candidate", "run_id"}
    claims = {}
    legacy = []
    accepted = False

    for comment in comments:
        if not trusted(comment):
            continue
        body = comment.get("body")
        if not isinstance(body, str) or COMMENT_MARKER not in body:
            continue
        comment_id = comment.get("id")
        if not body.startswith(prefix) or body.count(COMMENT_MARKER) != 1:
            raise ValueError("Malformed delivery marker")
        record = json.loads(body[len(prefix):])
        if (
            not isinstance(record, dict)
            or set(record) not in (fields, fields | {"pushover_request"})
            or type(comment_id) is not int or comment_id < 1
            or type(record["run_id"]) is not int or record["run_id"] < 1
            or type(record["issue_number"]) is not int or record["issue_number"] != number
            or (record["package"], record["candidate"]) != (package, candidate)
        ):
            raise ValueError("Invalid delivery record identity")

        run = record["run_id"]
        if record["state"] == "claimed" and "pushover_request" not in record:
            claims[run] = min(comment_id, claims.get(run, comment_id))
        elif record["state"] == "accepted":
            if "pushover_request" not in record:
                legacy.append((run, comment_id))
            else:
                receipt = record["pushover_request"]
                if not isinstance(receipt, str) or not RECEIPT.fullmatch(receipt):
                    raise ValueError("Invalid Pushover receipt")
                accepted = True
        else:
            raise ValueError("Unknown delivery record state")

    for run, comment_id in legacy:
        if run not in claims or claims[run] >= comment_id:
            raise ValueError("Invalid historical acceptance")
    return accepted or bool(legacy)
