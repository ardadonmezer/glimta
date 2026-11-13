"""One version number, in one place - checked rather than agreed on.

`web/app.py` used to carry its own "0.1.0" beside the one in `pyproject.toml`.
Nothing compared them, so the OpenAPI document could have announced a version
the package did not have, and the first person to notice would have been a user
reading /docs. These tests are the comparison, in the same spirit as
`test_helper.py`'s check that the polkit policy names the path the caller
actually invokes: two files that must agree, made to prove it.
"""

from __future__ import annotations

import importlib.metadata
import tomllib
from pathlib import Path

import pytest

from glimta import version as version_module
from glimta.core.scanner.mock import MockScanner
from glimta.version import UNKNOWN, version
from glimta.web.app import create_app

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "glimta"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
DECLARED = PYPROJECT["project"]["version"]


def test_the_app_reports_the_installed_version():
    """The duplicate, gone. If somebody writes a literal back into create_app,
    this fails as soon as the two differ - which is the only moment it matters."""
    assert create_app(MockScanner()).version == importlib.metadata.version("glimta")


def test_the_installed_version_is_the_declared_one():
    """Guards the test above: it compares the app against package metadata, and
    would still pass if the metadata itself had drifted from pyproject.toml
    (a stale editable install does exactly that)."""
    assert importlib.metadata.version("glimta") == DECLARED


def test_no_source_file_repeats_the_version_number():
    """The drift this module exists to stop, caught at its source rather than
    at its symptom. A second copy of the number is a second thing to remember
    to change at release, and it is remembered exactly once."""
    modules = sorted(PACKAGE.rglob("*.py"))
    # Guards the loop: an empty glob would make this pass without reading
    # anything, which is how a path-based check quietly stops working.
    assert len(modules) > 10

    offenders = [
        path.relative_to(ROOT)
        for path in modules
        if DECLARED in path.read_text(encoding="utf-8")
    ]
    assert offenders == [], (
        f"{DECLARED!r} is written out in {offenders}; ask glimta.version.version()"
    )


def test_an_uninstalled_source_tree_says_unknown(monkeypatch):
    """Run from a checkout with no install, there is no version to report. It
    says so rather than inventing a plausible one - the same rule the scanner
    follows for a field `iw` did not print."""

    def not_installed(name):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", not_installed)
    assert version() == UNKNOWN
    assert version_module.UNKNOWN == "unknown"


def test_the_unknown_answer_is_not_a_version_number():
    """A fallback that looked like a version would be indistinguishable from a
    real one in a bug report."""
    assert not any(character.isdigit() for character in UNKNOWN)
