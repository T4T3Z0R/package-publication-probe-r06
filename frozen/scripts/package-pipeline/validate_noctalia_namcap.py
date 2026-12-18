#!/usr/bin/env python3
"""Run namcap and validate the retained reports for generated recipes."""

from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

# Verified in Actions run 44843354454. Preserve the raw report as evidence.
_ALLOWED_DIAGNOSTIC = re.compile(
    r"^noctalia-custom E: ELF file \('usr/libexec/noctalia/noctalia-pam-helper'\) "
    r"outside of a valid path\.$"
)


def is_allowed_diagnostic(line: str) -> bool:
    return _ALLOWED_DIAGNOSTIC.fullmatch(line.rstrip("\r\n")) is not None


def find_errors(paths: list[Path], *, allow_pam_helper: bool = True) -> list[str]:
    errors: list[str] = []
    for path in paths:
        if not path.is_file():
            errors.append(f"Missing expected namcap report: {path}")
            continue
        for line in path.read_text(errors="replace").splitlines():
            # Namcap 3.6.0 also prints input/load failures and can exit zero.
            if line.startswith("Error: ") or (
                " E: " in line and not (allow_pam_helper and is_allowed_diagnostic(line))
            ):
                errors.append(f"{path}: {line}")
    return errors


def run_namcap(target: Path, report: Path) -> list[str]:
    with report.open("wb") as output:
        try:
            result = subprocess.run(["namcap", target], stdout=output,
                                    stderr=subprocess.STDOUT, check=False)
        except OSError as exc:
            message = f"Could not execute namcap: {exc}"
            output.write(f"{message}\n".encode())
            return [f"{report}: {message}"]
    if result.returncode != 0:
        return [f"{report}: namcap failed with status {result.returncode}"]
    return []


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("--run", nargs=2, type=Path, metavar=("PKGBUILD", "PACKAGE"))
    parser.add_argument("--allow-pam-helper", action="store_true")
    args = parser.parse_args()

    errors = []
    if args.run:
        if len(args.reports) != len(args.run):
            parser.error("--run requires one report per input")
        for target, report in zip(args.run, args.reports):
            errors.extend(run_namcap(target, report))
    allow_pam_helper = args.allow_pam_helper or not args.run
    errors.extend(find_errors(args.reports, allow_pam_helper=allow_pam_helper))
    if errors:
        print("Namcap validation failed:")
        print("\n".join(errors))
        return 1

    if allow_pam_helper:
        for report in args.reports:
            for line in report.read_text(errors="replace").splitlines():
                if is_allowed_diagnostic(line):
                    print(f"Allowed verified Noctalia helper diagnostic (retained in report): {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
