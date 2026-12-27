"""A site or area whose name slugs to a Windows device name gets a suffixed id.

Windows keeps CON, PRN, AUX, NUL, COM0-COM9 and LPT0-LPT9 for devices: a
directory named "nul" there seems to be made and is not, and the record
written into it fails (measured: a 500, nothing on disk). So an id the
generator would produce that is one of these counts as taken - on every
platform, so that a record's id does not depend on where it was made - and
gets the "-2" ("-3", ...) a taken id gets. The name shown is the one given.
Records made earlier with such an id are neither renamed nor refused.

NEGATIVE CONTROL: empty WINDOWS_DEVICE_NAMES in glimta/core/snapshots.py
and every "-2" expectation here fails.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import (
    AREA_META_NAME,
    AREAS_DIRNAME,
    SITE_META_NAME,
    WINDOWS_DEVICE_NAMES,
    create_area,
    create_site,
    list_areas,
    list_sites,
    slugify_name,
)
from glimta.web.app import create_app

RESERVED = ["CON", "PRN", "AUX", "NUL", *(f"COM{n}" for n in range(10)), *(f"LPT{n}" for n in range(10))]


def test_the_list_is_the_windows_device_names():
    assert WINDOWS_DEVICE_NAMES == {name.lower() for name in RESERVED}


@pytest.mark.parametrize("name", RESERVED)
def test_a_new_site_with_a_device_name_gets_the_suffix(tmp_path, name):
    site = create_site(name, root=tmp_path)
    assert site.site_id == f"{name.lower()}-2"
    assert site.site_name == name
    assert (tmp_path / site.site_id / SITE_META_NAME).is_file()
    # The listing, not exists(): on Windows a path ending in "nul" "exists" -
    # it is the device.
    assert [p.name for p in tmp_path.iterdir()] == [site.site_id]


@pytest.mark.parametrize("name", ["NUL", "Con", "com1", "LPT9"])
def test_a_new_area_with_a_device_name_gets_the_suffix(tmp_path, name):
    site = create_site("Synthetic Site", root=tmp_path)
    area = create_area(site.site_id, name, root=tmp_path)
    assert area.area_id == f"{name.lower()}-2"
    assert area.area_name == name
    assert (tmp_path / site.site_id / AREAS_DIRNAME / area.area_id / AREA_META_NAME).is_file()


@pytest.mark.parametrize("name, slug", [
    ("nUl", "nul-2"),
    ("  NUL  ", "nul-2"),
    (" cOm1 ", "com1-2"),
    ("COM¹", "com1-2"),     # superscript one: NFKD makes it com1
    ("LPT²", "lpt2-2"),
    ("aux.", "aux-2"),            # the dot never reaches the slug
])
def test_case_spaces_and_superscripts(tmp_path, name, slug):
    assert create_site(name, root=tmp_path).site_id == slug


@pytest.mark.parametrize("name, slug", [("NUL", "nul-2"), (" Com1 ", "com1-2"), ("null", "null"), ("Con 2", "con-2")])
def test_the_generator_gives_the_id_such_a_name_gets(name, slug):
    """slugify_name is also what the endpoints compare a new name with the
    existing ids through - so it says "nul-2" itself."""
    assert slugify_name(name) == slug


def test_the_next_free_suffix_is_taken(tmp_path):
    (tmp_path / "nul-2").mkdir()
    assert create_site("NUL", root=tmp_path).site_id == "nul-3"
    assert create_site("Nul", root=tmp_path).site_id == "nul-4"


@pytest.mark.parametrize("name, slug", [
    ("null", "null"),
    ("com10", "com10"),
    ("console", "console"),
    ("Nul Area", "nul-area"),
    ("nul.txt", "nul-txt"),
    ("Con 2", "con-2"),
    ("CONIN$", "conin"),
    ("lpt", "lpt"),
])
def test_names_next_to_device_names_are_unchanged(tmp_path, name, slug):
    assert create_site(name, root=tmp_path).site_id == slug


def _legacy_site(root, site_id: str) -> None:
    """A site made before this rule: its directory and site.json written
    directly, under an id that is a device name."""
    made = create_site("Synthetic Legacy", root=root)
    site_dir = root / site_id
    site_dir.mkdir()
    meta = json.loads((root / made.site_id / SITE_META_NAME).read_text(encoding="utf-8"))
    meta["site_id"] = site_id
    meta["site_name"] = site_id.upper()
    (site_dir / SITE_META_NAME).write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")


def _legacy_site_is_listed_and_opened(root, site_id: str) -> None:
    _legacy_site(root, site_id)
    entry = next(s for s in list_sites(root=root) if s["site_id"] == site_id)
    assert entry["broken"] is False and entry["site_name"] == site_id.upper()
    area = create_area(site_id, "Synthetic Area", root=root)
    assert [a["area_id"] for a in list_areas(site_id, root=root)] == [area.area_id]


@pytest.mark.parametrize("site_id", ["con", "com1", "lpt9"])
def test_an_existing_record_with_a_device_name_id_is_still_listed_and_opened(tmp_path, site_id):
    """These ids are directories the file system accepts on Windows 11 too
    (measured); NUL is not - next test."""
    _legacy_site_is_listed_and_opened(tmp_path, site_id)


@pytest.mark.linux_only(reason="a directory named nul: Windows makes nothing there (its NUL device)")
def test_an_existing_record_named_nul_is_still_listed_and_opened(tmp_path):
    _legacy_site_is_listed_and_opened(tmp_path, "nul")


def test_through_the_api_a_site_and_an_area_named_nul_are_made():
    """The measured case: POST create_site / create_area "NUL" was a 500
    with nothing on disk on Windows."""
    with TestClient(create_app(MockScanner())) as client:
        site = client.post("/api/sites", json={"action": "create_site", "name": "NUL"})
        assert site.status_code == 200, site.text
        assert site.json()["site_id"] == "nul-2" and site.json()["site_name"] == "NUL"
        area = client.post("/api/snapshots", json={"action": "create_area", "name": "NUL", "site_id": "nul-2"})
        assert area.status_code == 200, area.text
        assert area.json()["area_id"] == "nul-2"
        listed = client.get("/api/snapshots", params={"site_id": "nul-2"}).json()["areas"]
        assert [(a["area_id"], a["area_name"], a["broken"]) for a in listed] == [("nul-2", "NUL", False)]
        # The same name again is taken, as any repeated name is - not a
        # second "NUL" under nul-3.
        again = client.post("/api/sites", json={"action": "create_site", "name": "nul"})
        assert again.status_code == 409, again.text
        again = client.post("/api/snapshots", json={"action": "create_area", "name": " Nul ", "site_id": "nul-2"})
        assert again.status_code == 409, again.text
        assert [s["site_id"] for s in client.get("/api/sites").json()["sites"] if s["site_id"].startswith("nul")] == ["nul-2"]
