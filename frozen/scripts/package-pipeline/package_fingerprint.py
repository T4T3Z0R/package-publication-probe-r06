#!/usr/bin/env python3
"""Read-only identity of one approved package's build inputs."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

from package_release_contract import SUPPORTED, TEMPLATE_PACKAGES, workflow_file
from validation_inputs import MANIFEST_PATH, MODEL_PATH, input_paths, manifest_inputs

SHA = re.compile(r"[0-9a-f]{40}\Z")


def git(root, *args, timeout=None):
    return subprocess.check_output(
        ["git", "-C", str(root), *args],
        stderr=subprocess.PIPE, timeout=timeout,
    ).decode().strip()


def fingerprint(root, revision, package):
    if package not in SUPPORTED:
        raise ValueError("Unsupported package")

    if not SHA.fullmatch(revision):
        raise ValueError("Full Git commit SHA required")

    git(root, "cat-file", "-e", f"{revision}^{{commit}}")

    manifest = json.loads(git(
        root, "show",
        f"{revision}:{MANIFEST_PATH}"
    ))

    config = manifest["packages"][package]

    if config.get("status") != "approved":
        raise ValueError("Package is not approved")

    if config.get("auto_publish") is not False:
        raise ValueError("Automatic publication is forbidden")

    recipe = (f"arch/{package}/PKGBUILD.in" if package in TEMPLATE_PACKAGES
              else f"arch/{package}/PKGBUILD")
    if config.get("recipe") != recipe:
        raise ValueError("Unexpected recipe path")
    git(root, "cat-file", "-e", f"{revision}:{recipe}")

    if git(root, "ls-tree", revision, "--", MODEL_PATH):
        # Include modes as well as object IDs (e.g. file versus symlink).
        paths = input_paths(package)
        entries = git(root, "ls-tree", revision, "--", *(path.rstrip("/") for path in paths))
        if len(entries.splitlines()) != len(paths):
            raise ValueError("Missing unsigned validation input")
        inputs = {
            "schema": 3,
            "package": package,
            "manifest": manifest_inputs(package, config),
            "inputs": entries,
        }
    else:
        # Historical evidence retains the exact schema-2 serialization.
        recipe_tree = git(root, "rev-parse", "--verify", f"{revision}:arch/{package}")
        workflow_blob = git(
            root, "rev-parse", "--verify", f"{revision}:.github/workflows/{workflow_file(package)}"
        )
        shared_pipeline_tree = git(root, "rev-parse", "--verify", f"{revision}:scripts/package-pipeline")
        if git(root, "cat-file", "-t", shared_pipeline_tree) != "tree":
            raise ValueError("Shared pipeline path is not a Git tree")
        inputs = {
            "schema": 2,
            "package": package,
            "manifest": config,
            "recipe_tree": recipe_tree,
            "workflow_blob": workflow_blob,
            "shared_pipeline_tree": shared_pipeline_tree,
        }

    encoded = json.dumps(
        inputs, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--revision", required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument(
        "--repo", type=Path,
        default=Path(__file__).resolve().parents[2],
    )
    args = parser.parse_args()

    root = args.repo.resolve()
    head = git(root, "rev-parse", "HEAD")

    if args.revision != head:
        parser.error(
            "--revision must equal the checked-out HEAD"
        )

    print(json.dumps({
        "revision": args.revision,
        "package": args.package,
        "fingerprint": fingerprint(
            root, args.revision, args.package
        ),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
