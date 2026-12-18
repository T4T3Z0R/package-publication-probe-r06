#!/usr/bin/env python3
"""Read-only classification of existing GitHub candidate issues."""

import re

TITLE = re.compile(r"Package candidate: ([a-z0-9-]+) @ ([A-Za-z0-9._+-]{1,100})\Z")
MARKER = "<!-- t4t3z0r:candidate-alert:v1 -->"
TRUSTED = {"T4T3Z0R", "github-actions[bot]"}
LEGACY_ISSUE = (6550654489, 16, "wezterm", "ee6f3044d09f83f21a32aead8dac2bc2a32e7fcb")


def matches_candidate(issue, title):
    """Match trusted review evidence, independently of the mutable title."""
    match = TITLE.fullmatch(title)
    if match is None:
        raise ValueError("Invalid candidate title")
    package, candidate = match.groups()
    author = issue.get("user")
    if (not isinstance(author, dict) or author.get("login") not in TRUSTED
            or "pull_request" in issue):
        return False
    body = issue.get("body")
    lines = body.splitlines() if isinstance(body, str) else []
    packages = [line for line in lines if line.startswith("- Package: ")]
    candidates = [line for line in lines if line.startswith("- Candidate: ")]
    expected_package = f"- Package: `{package}`"
    expected_candidate = f"- Candidate: `{candidate}`"
    if (issue.get("title") != title and not
            (expected_package in packages and expected_candidate in candidates)):
        return False
    legacy = (issue.get("id"), issue.get("number"), package, candidate) == LEGACY_ISSUE
    if (packages != [expected_package] or candidates != [expected_candidate]
            or (lines.count(MARKER) != 1 and not (legacy and MARKER not in lines))):
        raise ValueError("Malformed historical candidate identity")
    return True


DECISIONS = {
    "candidate:approved": "approved",
    "candidate:denied": "denied",
    "candidate:postponed": "postponed",
    "candidate:pinned": "pinned",
}


def classify(proposal, issues):
    """Resolve an existing candidate review or request creation.

    `issues` must contain both open and closed historical issues.
    This function does not fetch or mutate GitHub data.
    """
    if not isinstance(proposal, dict):
        raise ValueError("Invalid proposal")

    title = proposal.get("title")

    if not isinstance(title, str) or not TITLE.fullmatch(title):
        raise ValueError("Invalid candidate title")

    if not isinstance(issues, list):
        raise ValueError("Incomplete issue collection")

    matches = []

    for issue in issues:
        if not isinstance(issue, dict):
            raise ValueError("Malformed issue")

        if matches_candidate(issue, title):
            matches.append(issue)

    if not matches:
        return {
            "action": "create",
            "issue_number": None,
        }

    if len(matches) != 1:
        raise ValueError("Duplicate candidate issues")

    issue = matches[0]
    number = issue.get("number")
    state = issue.get("state")
    labels = issue.get("labels")

    if type(number) is not int or number <= 0:
        raise ValueError("Invalid issue number")

    if state not in ("open", "closed"):
        raise ValueError("Unknown issue state")

    if not isinstance(labels, list):
        raise ValueError("Missing issue labels")

    names = set()

    for label in labels:
        if isinstance(label, str):
            name = label
        elif isinstance(label, dict):
            name = label.get("name")
        else:
            raise ValueError("Malformed issue label")

        if not isinstance(name, str):
            raise ValueError("Invalid issue label name")

        names.add(name)

    decisions = names.intersection(DECISIONS)

    if len(decisions) > 1:
        raise ValueError("Conflicting candidate decisions")

    if not decisions:
        if state != "open":
            raise ValueError("Closed review has no decision")
        action = "pending"
    else:
        action = DECISIONS[next(iter(decisions))]

    return {
        "action": action,
        "issue_number": number,
    }
