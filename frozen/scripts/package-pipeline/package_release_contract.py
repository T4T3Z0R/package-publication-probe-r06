"""Single registry of approved package release-workflow contracts.

Package-specific builds remain in their respective publisher workflows.
This module contains no execution, signing, or publication authority.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class PackageContract:
    workflow: str
    validation_job: str
    recipe_style: str
    required: tuple[str, ...]
    optional: tuple[str, ...] = ()
    architecture: str = "x86_64"


CONTRACTS = {
    "engrampa": PackageContract(
        "publish-engrampa.yml",
        "Build and validate unsigned Engrampa", "fixed", ("engrampa",), ("engrampa-debug",)),
    "mousepad": PackageContract(
        "publish-mousepad.yml",
        "Build and validate unsigned Mousepad", "fixed", ("mousepad",), ("mousepad-debug",)),
    "thunar": PackageContract(
        "publish-thunar.yml",
        "Build and validate unsigned Thunar", "fixed", ("thunar",), ("thunar-debug",)),
    "broot": PackageContract(
        "publish-broot.yml",
        "Build and validate unsigned Broot", "fixed", ("broot",), ("broot-debug",)),
    "yazi": PackageContract(
        "publish-yazi.yml",
        "Build and validate unsigned Yazi", "fixed", ("yazi",), ("yazi-debug",)),
    "gameshell": PackageContract(
        "publish-gameshell.yml",
        "Validate unsigned candidate", "generated", ("gameshell",), architecture="any"),
    "ghostty": PackageContract(
        "publish-ghostty.yml",
        "Build and validate unsigned Ghostty split packages", "fixed",
        ("ghostty", "ghostty-shell-integration", "ghostty-terminfo", "ghostty-nautilus"),
        ("ghostty-debug",)),
    "keepassxc": PackageContract(
        "publish-keepassxc.yml",
        "Build and validate unsigned KeePassXC", "fixed", ("keepassxc",), ("keepassxc-debug",)),
    "moonlight-qt": PackageContract(
        "publish-moonlight-qt.yml",
        "Build and validate unsigned Moonlight Qt", "fixed", ("moonlight-qt",),
        ("moonlight-qt-debug",)),
    "noctalia-custom": PackageContract(
        "publish-noctalia-custom.yml",
        "Validate unsigned candidate", "generated", ("noctalia-custom",)),
    "noctalia-greeter-t4t3z0r": PackageContract(
        "publish-noctalia-greeter.yml",
        "Validate unsigned candidate", "generated", ("noctalia-greeter-t4t3z0r",)),
    "syncthing": PackageContract(
        "publish-syncthing.yml",
        "Build and validate unsigned Syncthing", "fixed",
        ("syncthing", "syncthing-discosrv", "syncthing-relaysrv"),
        ("syncthing-debug", "syncthing-discosrv-debug", "syncthing-relaysrv-debug")),
    "wezterm": PackageContract(
        "publish-wezterm.yml",
        "Build and validate unsigned WezTerm pair", "fixed", ("wezterm", "wezterm-debug")),
}

SUPPORTED = tuple(CONTRACTS)

TEMPLATE_PACKAGES = frozenset(
    name for name, spec in CONTRACTS.items()
    if spec.recipe_style == "generated"
)

VALIDATION_JOBS = {
    name: spec.validation_job
    for name, spec in CONTRACTS.items()
}


def workflow_file(package):
    if package not in SUPPORTED:
        raise ValueError("Unsupported package")
    return CONTRACTS[package].workflow
