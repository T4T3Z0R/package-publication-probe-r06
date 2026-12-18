#!/usr/bin/env python3
"""Read-only GitHub upstream source discovery."""

import argparse
import json
import os
import re
import urllib.request
from pathlib import Path
from urllib.parse import quote

import xfce_source
import mate_source

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "arch/packages/manifest.json"

UPSTREAM = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
STABLE_TAG = re.compile(r"(?:v)?[0-9]+(?:\.[0-9]+){2}(?:\.[0-9]+)?\Z")
COMMIT_SHA = re.compile(r"[0-9a-f]{40}\Z")
TRACKED_REF = re.compile(
    r"refs/(?:heads|tags)/[A-Za-z0-9][A-Za-z0-9._/-]*\Z"
)


def fetch_json(url):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "t4t3z0r-release-discovery",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def greeter_tag_identity(upstream, tag, fetch=fetch_json):
    """Resolve the signed annotated tag for an owner-reviewed Greeter proposal."""
    if (upstream != "noctalia-dev/noctalia-greeter"
            or not tag.startswith("v") or not STABLE_TAG.fullmatch(tag)):
        raise ValueError("Invalid Greeter release label")
    base = f"https://api.github.com/repos/{upstream}/git"
    ref = fetch(f"{base}/ref/tags/{tag}")
    obj = ref.get("object") if isinstance(ref, dict) else None
    if (not isinstance(obj, dict) or obj.get("type") != "tag"
            or ref.get("ref") != f"refs/tags/{tag}"
            or not isinstance(obj.get("sha"), str) or not COMMIT_SHA.fullmatch(obj["sha"])):
        raise ValueError("Greeter release must use an annotated tag")
    tag_sha = obj["sha"]
    detail = fetch(f"{base}/tags/{tag_sha}")
    target = detail.get("object") if isinstance(detail, dict) else None
    verification = detail.get("verification") if isinstance(detail, dict) else None
    if (not isinstance(target, dict) or target.get("type") != "commit"
            or not isinstance(target.get("sha"), str) or not COMMIT_SHA.fullmatch(target["sha"])
            or detail.get("tag") != tag or detail.get("sha") != tag_sha
            or not isinstance(verification, dict) or verification.get("verified") is not True
            or verification.get("reason") != "valid"):
        raise ValueError("Greeter tag signature or identity verification failed")
    return {"source_tag_object": tag_sha, "source_commit": target["sha"]}


def discover(name, config, fetch=fetch_json):
    upstream = config["upstream"]
    policy = config["release_policy"]
    selected = config["source_ref"]

    if policy == xfce_source.POLICY:
        candidate = xfce_source.discover(
            name, upstream, selected
        )

        return {
            "package": name,
            "upstream": upstream,
            "policy": policy,
            "selected": selected,
            "candidate": candidate,
            "channel": xfce_source.POLICY,
        }

    if policy == mate_source.POLICY:
        mate_source.validate_source(name, upstream, selected)
    elif name == mate_source.PACKAGE:
        raise ValueError("Engrampa requires the MATE source policy")

    if not UPSTREAM.fullmatch(upstream):
        raise ValueError(f"{name}: invalid upstream repository")

    base = f"https://api.github.com/repos/{upstream}"

    if policy in ("pinned-tag", "pinned-commit"):
        candidate = selected
        channel = "pinned"
    elif policy == "stable-tag":
        release = fetch(f"{base}/releases/latest")
        if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
            raise ValueError(f"{name}: invalid stable release response")
        candidate = release.get("tag_name")
        if not isinstance(candidate, str) or not STABLE_TAG.fullmatch(candidate):
            raise ValueError(f"{name}: invalid upstream stable tag")
        channel = "stable-release"
    elif policy in ("stable-git-tag", mate_source.POLICY):
        refs = fetch(
            f"{base}/git/matching-refs/tags/v"
        )
        if not isinstance(refs, list):
            raise ValueError(
                f"{name}: invalid Git tag response"
            )

        versions = []
        prefix = "refs/tags/"

        for item in refs:
            if not isinstance(item, dict):
                raise ValueError(
                    f"{name}: malformed Git tag entry"
                )
            ref = item.get("ref")
            if not isinstance(ref, str) or not ref.startswith(prefix):
                raise ValueError(
                    f"{name}: invalid Git tag reference"
                )

            tag = ref[len(prefix):]
            if policy == mate_source.POLICY:
                if mate_source.is_stable_tag(tag):
                    versions.append(tag)
            elif STABLE_TAG.fullmatch(tag):
                versions.append(tag)

        if not versions:
            raise ValueError(
                f"{name}: no stable version tags"
            )

        def version_key(tag):
            parts = [
                int(part)
                for part in tag.removeprefix("v").split(".")
            ]
            return tuple((parts + [0] * 4)[:4])

        candidate = max(
            versions,
            key=lambda tag: (version_key(tag), tag),
        )
        channel = policy
    elif policy in ("development-commit", "reviewed-commit"):
        tracking = config.get("tracking_ref")

        if tracking is None:
            repository = fetch(base)
            branch = repository.get("default_branch")
            if not isinstance(branch, str) or not branch:
                raise ValueError(f"{name}: missing default branch")
            commit = fetch(
                f"{base}/commits/{quote(branch, safe='')}"
            )
            candidate = commit.get("sha")
            channel = "default-branch"
        else:
            if (
                not isinstance(tracking, str)
                or not TRACKED_REF.fullmatch(tracking)
                or ".." in tracking
                or "//" in tracking
                or tracking.endswith("/")
            ):
                raise ValueError(f"{name}: invalid tracking reference")

            ref_path = quote(
                tracking.removeprefix("refs/"), safe="/"
            )
            ref = fetch(f"{base}/git/ref/{ref_path}")

            if (
                not isinstance(ref, dict)
                or ref.get("ref") != tracking
                or not isinstance(ref.get("object"), dict)
                or ref["object"].get("type") != "commit"
            ):
                raise ValueError(
                    f"{name}: tracking reference is not a direct commit"
                )

            candidate = ref["object"].get("sha")
            channel = "tracked-ref"

        if (
            not isinstance(candidate, str)
            or not COMMIT_SHA.fullmatch(candidate)
        ):
            raise ValueError(f"{name}: invalid upstream commit SHA")
    else:
        raise ValueError(f"{name}: unsupported discovery policy")

    return {
        "package": name,
        "upstream": upstream,
        "policy": policy,
        "selected": selected,
        "candidate": candidate,
        "channel": channel,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--package", required=True)
    args = parser.parse_args()

    data = json.loads(args.manifest.read_text())
    config = data["packages"][args.package]
    print(json.dumps(discover(args.package, config), sort_keys=True))


if __name__ == "__main__":
    main()
