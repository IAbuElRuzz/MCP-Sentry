"""Check a release tag against the package version and print its changelog section."""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def section(changelog, version):
    """Return one version's notes; refuse a missing or empty section."""
    match = re.search(
        rf"^## {re.escape(version)}[ \t]*\n(.*?)(?=^## |\Z)",
        changelog,
        re.MULTILINE | re.DOTALL,
    )
    notes = match.group(1).strip() if match else ""
    if not notes:
        raise ValueError("CHANGELOG.md has no entries under '## " + version + "'")
    return notes + "\n"


def check_versions(tag, project=ROOT / "pyproject.toml"):
    """Return the version if tag, pyproject.toml and package all agree."""
    from mcpsentry import __version__

    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?", tag):
        raise ValueError("Release tags look like v1.2.3 or v1.2.3rc1")
    declared = tomllib.loads(Path(project).read_text(encoding="utf-8"))["project"]["version"]
    if not tag[1:] == declared == __version__:
        raise ValueError(
            f"Version mismatch: tag {tag}, pyproject.toml {declared}, package {__version__}"
        )
    return declared


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m scripts.release_notes v1.2.3")
    try:
        notes = section(
            (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
            check_versions(sys.argv[1]),
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    sys.stdout.write(notes)
