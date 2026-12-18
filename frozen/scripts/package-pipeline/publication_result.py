"""Workflow reporting for the replacement publisher and operator recovery."""

import json
import re
from contextlib import suppress
from dataclasses import asdict, dataclass, field

from package_release_contract import CONTRACTS
from publication_admission import AdmissionError, runner_id


@dataclass
class PublicationResult:
    operation: str = "publication"
    outcome: str = "preparation_failed"
    reason: str | None = None
    run_id: int | None = None
    run_attempt: int | None = None
    package: str | None = None
    selected_source: str | None = None
    artifact_id: int | None = None
    artifact_digest: str | None = None
    approved_revision: str | None = None
    expected_head: str | None = None
    predecessor: str | None = None
    successor: str | None = None
    restored: str | None = None
    observed_head: str | None = None
    release_id: int | None = None
    packages: dict[str, str] = field(default_factory=dict)
    confirmed_assets: dict[str, int] = field(default_factory=dict)
    public_verified_assets: list[str] = field(default_factory=list)
    public_head: str | None = None
    public_converged: bool | None = None
    recovery: str = "not_needed"
    cleanup: str = "not_needed"
    cleanup_removed: list[int] = field(default_factory=list)
    cleanup_unverified: list[int] = field(default_factory=list)
    owner_attention: bool = False
    requests: dict = field(default_factory=dict)

    @classmethod
    def for_execution(cls, environ, *, operation="publication", package=None):
        result = cls(operation=operation)
        if isinstance(package, str) and package in CONTRACTS:
            result.package = package
        # Retain well-formed runner identifiers even when admission rejects the run.
        with suppress(AdmissionError):
            result.run_id = runner_id(environ, "GITHUB_RUN_ID")
        with suppress(AdmissionError):
            result.run_attempt = runner_id(environ, "GITHUB_RUN_ATTEMPT")
        return result

    def record_approved(self, approved):
        self.package = approved.package
        self.run_id, self.run_attempt = approved.run_id, approved.run_attempt
        self.approved_revision = approved.revision
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/+:-]{0,199}", approved.selected_source):
            self.selected_source = approved.selected_source
        self.artifact_id, self.artifact_digest = approved.artifact_id, approved.artifact_digest

    @property
    def publication_verified(self):
        return self.operation == "publication" and self.outcome == "published"

    @property
    def restoration_verified(self):
        return self.recovery == "verified"

    def summary(self):
        """Return validated identities and fixed reason codes without exception text."""
        return asdict(self) | {
            "publication_verified": self.publication_verified,
            "restoration_verified": self.restoration_verified,
        }

    def notification(self):
        """Build completion text for the existing Pushover workflow transport."""
        convergence = {None: "unchecked", False: "unconfirmed", True: "matched"}[self.public_converged]
        delivery = f"Public metadata {convergence}"
        if self.public_head is not None:
            delivery += f" at {self.public_head[:12]}"
        attention = "required" if self.owner_attention else "none"
        if self.operation == "operator_restoration":
            title = "Package repository recovery"
            status = self.outcome.replace("_", " ").capitalize() + "."
        else:
            title = "Package publication result"
            package = self.package or "Candidate"
            if self.publication_verified:
                status = f"{package} publication verified."
            elif not self.restoration_verified and self.outcome in {
                "committed_but_unconfirmed", "unresolved", "unexpected_competing_state",
            }:
                status = f"{package} publication unconfirmed ({self.outcome.replace('_', ' ')})."
            else:
                status = f"{package} publication failed ({self.outcome.replace('_', ' ')})."
        if self.reason:
            status += f" Reason {self.reason.replace('_', ' ')}."
        return {
            "title": title,
            "message": (
                f"{status} Recovery {self.recovery.replace('_', ' ')}. "
                f"Cleanup {self.cleanup.replace('_', ' ')}. "
                f"{delivery}. Owner intervention {attention}."
            ),
        }

    def write(self, output):
        report = self.summary() | {"notification": self.notification()}
        output.write(json.dumps(report, sort_keys=True) + "\n")
