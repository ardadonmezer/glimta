"""tools/release_notes.py: the release body comes from CHANGELOG.md, and a
changelog that is not ready stops the release."""

import subprocess
import sys
from pathlib import Path

import pytest

from tools.release_notes import NotesRefused, main, release_notes

ROOT = Path(__file__).resolve().parents[1]

CHANGELOG = """# Changelog

## [0.2.0] - 2026-12-01

Second.

### Fixed

- Something.

## [0.1.0] - 2026-11-01

The first release.

### Scanning

- Scans.

## [0.0.9] - 2026-10-01

Older.
"""


def test_a_present_section_is_printed_without_its_heading_or_the_next_one():
    notes = release_notes(CHANGELOG, "0.1.0")
    assert notes == "The first release.\n\n### Scanning\n\n- Scans.\n"


def test_the_last_section_runs_to_the_end_of_the_file():
    assert release_notes(CHANGELOG, "0.0.9") == "Older.\n"


def test_a_version_is_matched_whole_not_as_a_prefix():
    with pytest.raises(NotesRefused, match="no section"):
        release_notes(CHANGELOG, "0.1")


def test_a_missing_section_is_refused():
    with pytest.raises(NotesRefused, match="no section"):
        release_notes(CHANGELOG, "0.3.0")


def test_an_empty_section_is_refused():
    with pytest.raises(NotesRefused, match="no text"):
        release_notes("## [0.1.0] - 2026-11-01\n\n\n## [0.0.9] - 2026-10-01\n\nOlder.\n", "0.1.0")


@pytest.mark.parametrize("word", ["unreleased", "Unreleased", "UNRELEASED"])
def test_an_unreleased_heading_is_refused(word):
    with pytest.raises(NotesRefused, match="unreleased"):
        release_notes(f"## [0.1.0] - {word}\n\nText.\n", "0.1.0")


def test_the_command_prints_the_notes_and_exits_zero(tmp_path, capsys):
    path = tmp_path / "CHANGELOG.md"
    path.write_text(CHANGELOG, encoding="utf-8")
    assert main(["0.1.0", "--changelog", str(path)]) == 0
    assert capsys.readouterr().out.startswith("The first release.")


def test_the_command_refuses_with_a_message_on_stderr_and_nothing_on_stdout(tmp_path, capsys):
    path = tmp_path / "CHANGELOG.md"
    path.write_text("## [0.1.0] - unreleased\n\nText.\n", encoding="utf-8")
    assert main(["0.1.0", "--changelog", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "unreleased" in captured.err


def test_a_missing_changelog_file_is_refused(tmp_path, capsys):
    assert main(["0.1.0", "--changelog", str(tmp_path / "nope.md")]) == 1
    assert capsys.readouterr().out == ""


def test_the_script_runs_as_a_file_the_way_the_workflow_runs_it(tmp_path):
    path = tmp_path / "CHANGELOG.md"
    path.write_text(CHANGELOG, encoding="utf-8")
    done = subprocess.run([sys.executable, str(ROOT / "tools" / "release_notes.py"), "0.2.0",
                           "--changelog", str(path)], capture_output=True, text=True)
    assert done.returncode == 0
    assert done.stdout.startswith("Second.")


def test_the_repository_changelog_is_not_ready_to_release_until_it_is_dated():
    """While the 0.1.0 heading says "unreleased" the script refuses it - that
    is the stop the release workflow relies on. Dating the heading is part of
    tagging; when it is dated this test is the one to update."""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = next(line for line in text.splitlines() if line.startswith("## [0.1.0]"))
    if "unreleased" in heading.lower():
        with pytest.raises(NotesRefused):
            release_notes(text, "0.1.0")
    else:
        assert release_notes(text, "0.1.0").strip()
