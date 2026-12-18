"""Verify the official Arch image and prepare a patch without editing the checkout."""
import argparse
import difflib
import json
import re
import subprocess
from pathlib import Path

REGISTRY = "ghcr.io/archlinux/archlinux"
IDENTITY = r"^https://gitlab\.archlinux\.org/archlinux/archlinux-docker//\.gitlab-ci\.yml@refs/tags/v[0-9]+\.0\.[0-9]+$"
ISSUER = "https://gitlab.archlinux.org"
DIGEST = r"sha256:[0-9a-f]{64}"


def workflows(root):
    return sorted((root / ".github/workflows").glob("*.y*ml"))


def current_image(root):
    refs = {ref for path in workflows(root)
            for ref in re.findall(r"^[ \t]*image: ([^\n]+)$", path.read_text(), re.M)}
    if len(refs) != 1 or not re.fullmatch(re.escape(REGISTRY) + "@" + DIGEST, next(iter(refs), "")):
        raise ValueError(f"Expected one immutable official Arch image; found {refs}")
    return refs.pop()


def verified_digest(reference, evidence):
    result = subprocess.run([
        "cosign", "verify", "--certificate-identity-regexp=" + IDENTITY,
        "--certificate-oidc-issuer=" + ISSUER, "--output=json", reference,
    ], capture_output=True, timeout=180)
    evidence.with_suffix(".log").write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError(f"Cosign verification failed: {result.stderr.decode(errors='replace')}")
    evidence.write_bytes(result.stdout)
    records = json.loads(result.stdout)
    if not isinstance(records, list) or not records:
        raise ValueError("Cosign did not return signature records")
    digests = set()
    for record in records:
        critical = record.get("critical") or record["Critical"]
        image = critical.get("image") or critical["Image"]
        digests.add(image.get("docker-manifest-digest") or image["Docker-manifest-digest"])
    if len(digests) != 1 or not re.fullmatch(DIGEST, next(iter(digests), "")):
        raise ValueError("Cosign did not verify one unambiguous digest")
    return digests.pop()


def proposal(root, output):
    old = current_image(root)
    output.mkdir(parents=True, exist_ok=False)
    digest = verified_digest(REGISTRY + ":latest", output / "tag-signature.json")
    new = REGISTRY + "@" + digest
    if new == old:
        return old, new
    if verified_digest(new, output / "digest-signature.json") != digest:
        raise ValueError("Verified immutable digest differs from proposed digest")
    patch = []
    for path in workflows(root):
        original = path.read_text()
        updated = re.sub(r"^([ \t]*image: )" + re.escape(old) + r"$", lambda m: m[1] + new, original, flags=re.M)
        if updated != original:
            name = path.relative_to(root).as_posix()
            patch.extend(difflib.unified_diff(original.splitlines(keepends=True), updated.splitlines(keepends=True),
                                              fromfile="a/" + name, tofile="b/" + name))
    (output / "arch-image.patch").write_text("".join(patch))
    return old, new


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New evidence directory outside the checkout")
    args = parser.parse_args()
    old, new = proposal(Path(__file__).resolve().parents[2], args.output)
    print(f"Current:  {old}\nVerified: {new}")
    print("Update available; review arch-image.patch" if old != new else "Already current")


if __name__ == "__main__":
    main()
