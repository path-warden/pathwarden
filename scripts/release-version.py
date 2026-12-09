#!/usr/bin/env python3
"""Print the OCI version for a release tag after checking the tagged checkout."""
import re
import sys
import tomllib
from pathlib import Path


# OCI tags cannot carry SemVer's +build suffix. Never map two builds to one tag.
NUMBER = r"(?:0|[1-9][0-9]*)"
PRERELEASE = rf"(?:{NUMBER}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = re.compile(rf"v?({NUMBER}\.{NUMBER}\.{NUMBER}(?:-{PRERELEASE}(?:\.{PRERELEASE})*)?)", re.ASCII)
CHARTS = ("pathwarden-cluster", "pathwarden-kube-agent", "pathwarden-connector")


def checked_version(tag, root):
    match = VERSION.fullmatch(tag)
    if not match or len(match[1]) > 128:
        raise ValueError(f"not an OCI-compatible release version tag: {tag!r}")
    version = match[1]
    with (root / "Cargo.toml").open("rb") as manifest:
        if tomllib.load(manifest)["workspace"]["package"]["version"] != version:
            raise ValueError(f"Cargo workspace version does not match {version}")
    for chart in CHARTS:
        manifest = root / "deploy" / "helm" / chart / "Chart.yaml"
        # Every published chart manifest declares appVersion as a top-level scalar.
        # Refuse ambiguous declarations rather than picking the first match.
        values = re.findall(r"^appVersion:[ \t]*([^\n#]+)", manifest.read_text(), re.M)
        if len(values) != 1 or values[0].strip() not in (version, f'"{version}"', f"'{version}'"):
            raise ValueError(f"{chart} appVersion does not match {version}")
    return version


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 scripts/release-version.py TAG")
    try:
        print(checked_version(sys.argv[1], Path(__file__).resolve().parents[1]))
    except (OSError, ValueError, KeyError) as error:
        sys.exit(str(error))
