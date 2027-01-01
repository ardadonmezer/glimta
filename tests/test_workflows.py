"""What the workflows run that is not this repository's is named by content: an
action by its commit, a tool installed from the package index by its hash."""

from __future__ import annotations

import re
from pathlib import Path

GITHUB = Path(__file__).resolve().parent.parent / ".github"
WORKFLOWS = sorted((GITHUB / "workflows").glob("*.yml"))
#: owner/name@<commit>  # v<version>
PINNED = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}  # v\d+\.\d+\.\d+")


def _lines(pattern: str) -> list[tuple[str, str]]:
    found = [(path.name, m.group(1)) for path in WORKFLOWS
             for m in re.finditer(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)]
    assert found, pattern
    return found


def test_every_action_of_somebody_else_is_named_by_its_commit():
    used = [(name, value) for name, value in _lines(r"^\s*(?:- )?uses: (.+?)\s*$") if not value.startswith("./")]
    assert [u for u in used if not PINNED.fullmatch(u[1])] == []


def test_one_action_has_one_commit_everywhere():
    commits: dict[str, set[str]] = {}
    for _, value in _lines(r"^\s*(?:- )?uses: ([^.\s].+?)\s*$"):
        action, _, pin = value.partition("@")
        commits.setdefault(action, set()).add(pin)
    assert {action: pins for action, pins in commits.items() if len(pins) > 1} == {}


def test_the_linter_is_installed_by_its_hash():
    installs = [command for _, command in _lines(r"^\s*(\S+/ruff/bin/pip\"? install .+)$")]
    assert all("--require-hashes -r .github/ruff-requirements.txt" in command for command in installs)
    lines = [line for line in (GITHUB / "ruff-requirements.txt").read_text(encoding="utf-8").splitlines()
             if not line.startswith("#")]
    assert lines and all(re.fullmatch(r"ruff==\S+ --hash=sha256:[0-9a-f]{64}", line) for line in lines)
