#!/usr/bin/env python3
"""Require unsigned manual validation to build the manifest-selected source."""
import argparse
import json
import re
from pathlib import Path

from package_release_contract import TEMPLATE_PACKAGES

DEFAULT_MANIFEST = Path(__file__).resolve().parents[2] / "arch/packages/manifest.json"

SHA = re.compile(r"[0-9a-f]{40}\Z")
BASE_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){2,3}\Z")
GREETER = "noctalia-greeter-t4t3z0r"
GREETER_TAG = re.compile(r"v[0-9]+(?:\.[0-9]+){2,3}\Z")
VERSION_FIELDS = ("version_base", "version_base_commit")
TAG_FIELDS = ("source_tag_object", "source_commit")
SOURCE_METADATA = {
    "noctalia-custom": VERSION_FIELDS,
    "gameshell": VERSION_FIELDS,
    GREETER: TAG_FIELDS,
}


def validate_metadata(package, config):
    for field in SOURCE_METADATA.get(package, ()):
        pattern = BASE_VERSION if field == "version_base" else SHA
        value = config.get(field)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ValueError(f"{package}: invalid {field}")


def selection(manifest, package, source):
    if package not in TEMPLATE_PACKAGES:
        raise ValueError("Unsupported generated-recipe package")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("packages"), dict):
        raise ValueError("Malformed manifest")
    config = manifest["packages"].get(package)
    if not isinstance(config, dict) or config.get("status") != "approved":
        raise ValueError("Package not approved")
    if config.get("auto_publish") is not False:
        raise ValueError("Automatic publication forbidden")
    expected = config.get("source_ref")
    if not isinstance(source, str) or not isinstance(expected, str):
        raise ValueError("Invalid source identity")
    pattern = GREETER_TAG if package == GREETER else SHA
    if not pattern.fullmatch(source):
        raise ValueError(f"{package}: invalid source identity")
    if source != expected:
        raise ValueError(f"{package}: source differs from manifest selection")
    validate_metadata(package, config)
    return config


def verify(manifest, package, source, *, tag_object=None, source_commit=None):
    config = selection(manifest, package, source)
    if package == GREETER and (
        tag_object != config["source_tag_object"] or source_commit != config["source_commit"]
    ):
        raise ValueError("Greeter tag object or commit differs from manifest selection")
    return {"package": package, "source": source, "verified": True}


def noctalia_version(config):
    return f'{config["version_base"]}.custom.{config["source_ref"][:8]}'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", required=True, choices=sorted(TEMPLATE_PACKAGES))
    parser.add_argument("--source")
    parser.add_argument("--tag-object")
    parser.add_argument("--source-commit")
    parser.add_argument("--workflow-env", action="store_true")
    args = parser.parse_args()
    manifest = json.loads(DEFAULT_MANIFEST.read_text())
    source = args.source
    if source is None:
        if args.package != "gameshell" or not args.workflow_env:
            parser.error("--source is required")
        source = manifest["packages"]["gameshell"]["source_ref"]
    result = verify(manifest, args.package, source,
                    tag_object=args.tag_object, source_commit=args.source_commit)
    if not args.workflow_env:
        print(json.dumps(result, sort_keys=True))
        return
    config = manifest["packages"][args.package]
    if args.package == GREETER:
        print(f"SOURCE_TAG={source}\nTAG_SHA={args.tag_object}\nSOURCE_SHA={args.source_commit}")
        print(f"PKGVER={source.removeprefix('v')}")
    else:
        print(f'SOURCE_SHA={source}\nBASE_SHA={config["version_base_commit"]}')
        print(f'BASE_VERSION={config["version_base"]}')
        if args.package == "noctalia-custom":
            print(f"PKGVER={noctalia_version(config)}")

if __name__ == "__main__":
    main()
