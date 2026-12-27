"""The five recordings --mock reads by default are package data.

They are in glimta/core/scanner/mock_fixtures/ and are read through
importlib.resources (glimta.core.scanner.mock.default_fixture), so a wheel, a
.deb, an .rpm or any other install has them. Every other recording stays in
fixtures/ at the repository root, which no package carries.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from importlib.resources import files
from pathlib import Path

import glimta
from fixture_files import FIXTURES, MOCK_DEFAULTS, fixture
from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.phy_parser import parse_iw_phy
from glimta.core.scanner.station_parser import parse_station_dump

PACKAGED = files("glimta.core.scanner") / "mock_fixtures"


def test_the_package_holds_exactly_the_five_defaults():
    assert sorted(entry.name for entry in PACKAGED.iterdir()) == sorted(MOCK_DEFAULTS)
    assert len(set(MOCK_DEFAULTS)) == 5
    assert all(entry.is_file() for entry in PACKAGED.iterdir())


def test_no_default_is_also_in_the_top_level_fixtures():
    """One copy of each: a second one in fixtures/ could drift from the
    packaged one while the tests kept reading it."""
    assert [name for name in MOCK_DEFAULTS if (FIXTURES / name).exists()] == []


def _mock_world() -> dict:
    """What MockScanner() with no arguments reads, summed up."""
    scanner = MockScanner()
    scan = scanner.scan()
    link = scanner.link()
    return {
        "networks": len(scan.networks),
        "interface": scan.interface,
        "cards": [i.name for i in parse_iw_dev(scanner._read(scanner.dev_fixture))],
        "link_connected": link.connected,
        "link_bssid": link.bssid,
        "phys": len(parse_iw_phy(scanner.raw_phy())),
        "stations": len(parse_station_dump(scanner.raw_station_dump(scan.interface))),
    }


def _check_world(world: dict) -> None:
    assert world["networks"] > 0
    assert world["interface"] == "wlx025a563e91c4"
    assert "wlx025a563e91c4" in world["cards"]
    assert world["link_connected"] is True and world["link_bssid"] == "04:d9:f5:83:7a:50"
    assert world["phys"] > 0
    assert world["stations"] > 0


def test_the_defaults_are_read_from_the_package_whatever_the_working_directory(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    scanner = MockScanner()
    for path in (scanner.scan_fixture, scanner.dev_fixture, scanner.link_fixture,
                 scanner.phy_fixture, scanner.station_fixture):
        assert path.parent.name == "mock_fixtures" and path.is_file()
    _check_world(_mock_world())
    assert list(empty.iterdir()) == []


_CHILD = """
import json, sys
from pathlib import Path
import glimta
from glimta.core.scanner.mock import MockScanner
here = Path(glimta.__file__).resolve().parent
assert here.parent == Path(sys.argv[1]).resolve(), (here, sys.argv[1])
assert not (here.parent / "fixtures").exists()
sys.path.append(sys.argv[2])
from test_mock_fixtures import _mock_world
print(json.dumps(_mock_world()))
"""


def test_the_defaults_resolve_where_no_fixtures_directory_is_beside_the_package(tmp_path):
    """The package copied on its own into an empty directory and imported
    from there by a child python: nothing two levels up from glimta/ is
    called fixtures, as in any installed package."""
    site = tmp_path / "site"
    shutil.copytree(Path(glimta.__file__).resolve().parent, site / "glimta",
                    ignore=shutil.ignore_patterns("__pycache__"))
    work = tmp_path / "work"
    work.mkdir()
    env = {**os.environ, "PYTHONPATH": str(site)}
    run = subprocess.run([sys.executable, "-c", _CHILD, str(site), str(Path(__file__).resolve().parent)],
                         cwd=work, env=env, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    _check_world(json.loads(run.stdout))


# --- the source label: "mock:" and a file name, never a path -----------------

_DRIVE = re.compile(r"^[A-Za-z]:")


def _assert_bare_name(label: str, name: str) -> None:
    assert label == f"mock:{name}", label
    rest = label.removeprefix("mock:")
    assert "/" not in rest and "\\" not in rest and not _DRIVE.match(rest), label


def test_the_default_labels_are_file_names():
    scanner = MockScanner()
    scan = scanner.scan()
    link = scanner.link()
    _assert_bare_name(scan.source, "ax56-scan-2.4-5ghz-boottime.txt")
    _assert_bare_name(link.source, "ax56-link-ht-2.4ghz.txt")
    _assert_bare_name(scanner.source_label(None), "ax56-scan-2.4-5ghz-boottime.txt")
    _assert_bare_name(scanner.link_source_label(None), "ax56-link-ht-2.4ghz.txt")
    _assert_bare_name(scanner._label(scanner.dev_fixture), "intel-ax56-iw-dev-dongle-connected.txt")


def test_a_recording_given_by_its_absolute_path_is_labelled_by_its_name(tmp_path):
    """--fixture and --link-fixture with a full path: the path stays on this
    machine, only the name goes into the result."""
    folder = tmp_path / "some where" / "deeper"
    folder.mkdir(parents=True)
    scan_file = folder / "my-scan.txt"
    link_file = folder / "my-link.txt"
    shutil.copyfile(fixture("ax56-scan-paired.txt"), scan_file)
    shutil.copyfile(fixture("ax56-link-paired.txt"), link_file)
    scanner = MockScanner(scan_fixture=scan_file.resolve(), link_fixture=str(link_file.resolve()))
    _assert_bare_name(scanner.scan().source, "my-scan.txt")
    _assert_bare_name(scanner.link().source, "my-link.txt")
    assert str(tmp_path) not in scanner.scan().source


def test_the_api_carries_the_name_only(tmp_path):
    from fastapi.testclient import TestClient

    from glimta.web.app import create_app

    scan_file = tmp_path / "given-scan.txt"
    shutil.copyfile(fixture("ax56-scan-2.4-5ghz-boottime.txt"), scan_file)
    with TestClient(create_app(MockScanner(scan_fixture=scan_file))) as c:
        _assert_bare_name(c.get("/api/scan").json()["source"], "given-scan.txt")
        _assert_bare_name(c.get("/api/link").json()["source"], "ax56-link-ht-2.4ghz.txt")
