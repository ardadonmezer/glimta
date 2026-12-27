"""Where the tests find the recorded iw output.

Most recordings are in fixtures/ at the repository root, for the tests only.
The five that --mock reads by default are package data in
glimta/core/scanner/mock_fixtures/, so that an installed package has them too
(glimta.core.scanner.mock.default_fixture). A test reaches a recording by name
through fixture(), and a sweep over every recording uses every_recording(), so
that the five count as often as they did when they were in fixtures/.
"""

from __future__ import annotations

from pathlib import Path

from glimta.core.scanner.mock import (
    DEFAULT_DEV_FIXTURE,
    DEFAULT_LINK_FIXTURE,
    DEFAULT_PHY_FIXTURE,
    DEFAULT_SCAN_FIXTURE,
    DEFAULT_STATION_FIXTURE,
    default_fixture,
)

#: The recordings that are not package data.
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

#: The five recordings --mock reads by default, by file name.
MOCK_DEFAULTS = (
    DEFAULT_SCAN_FIXTURE,
    DEFAULT_DEV_FIXTURE,
    DEFAULT_LINK_FIXTURE,
    DEFAULT_PHY_FIXTURE,
    DEFAULT_STATION_FIXTURE,
)


def fixture(name: str) -> Path:
    """A recording by its file name, wherever it is kept."""
    return default_fixture(name) if name in MOCK_DEFAULTS else FIXTURES / name


def every_recording() -> list[Path]:
    """fixtures/*.txt and the five packaged defaults, sorted by file name."""
    paths = [*FIXTURES.glob("*.txt"), *(default_fixture(name) for name in MOCK_DEFAULTS)]
    return sorted(paths, key=lambda path: path.name)
