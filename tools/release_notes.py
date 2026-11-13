#!/usr/bin/env python3
"""The GitHub release body for a version, taken from CHANGELOG.md.

    python3 tools/release_notes.py 0.1.0 > release-notes.md

Prints the text under the changelog heading that starts with "## [0.1.0]",
up to the next "## [" heading, without the heading itself (the release has
its own title). Exits 1 and prints nothing to stdout when the section is
missing, has no text, or its heading says "unreleased" (any case): a release
is not published from a changelog that has not been dated. The release
workflow runs this before publishing, so a refusal stops the release.

Standard library only; Python 3.11+.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

CHANGELOG = Path(__file__).resolve().parents[1] / "CHANGELOG.md"


class NotesRefused(Exception):
    """The changelog has no usable section for the version; str() says why."""


def release_notes(changelog: str, version: str) -> str:
    """The section of ``changelog`` for ``version``, or NotesRefused."""
    opening = f"## [{version}]"
    lines = changelog.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith(opening)), None)
    if start is None:
        raise NotesRefused(f"CHANGELOG.md has no section headed '{opening}'")
    if "unreleased" in lines[start].lower():
        raise NotesRefused(f"the heading '{lines[start]}' says unreleased: date it before releasing")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")), len(lines))
    body = "\n".join(lines[start + 1:end]).strip()
    if not body:
        raise NotesRefused(f"the section '{opening}' has no text")
    return body + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print the CHANGELOG.md section of one version.")
    parser.add_argument("version", help="MAJOR.MINOR.PATCH, no leading v")
    parser.add_argument("--changelog", type=Path, default=CHANGELOG, help="the changelog to read")
    args = parser.parse_args(argv)
    try:
        notes = release_notes(args.changelog.read_text(encoding="utf-8"), args.version)
    except (NotesRefused, OSError) as exc:
        print(f"release_notes: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
