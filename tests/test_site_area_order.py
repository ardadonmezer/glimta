"""Sites and areas made in the same second keep one order.

`created_at` is written to the second, so two sites (or two areas) made
in the same second carry the same value, and the newest-first sort left
them in whatever order the directory listing gave - which differs between
filesystems and between runs. Ties go by id, ascending, whichever way the
listing comes; records whose created_at differs keep the order they had.

The listing is shuffled here by re-ordering Path.iterdir's answer, so the
test does not depend on the order this filesystem happens to use.

NEGATIVE CONTROL (made, the tie tests failed, undone): the sort by id
taken out of list_sites and list_areas.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from glimta.core.snapshots import (
    AREA_META_NAME,
    AREAS_DIRNAME,
    SITE_META_NAME,
    create_area,
    create_site,
    list_areas,
    list_sites,
)

SAME = "2026-12-07T10:00:00+01:00"

#: Three ways a directory listing may come: as sorted, reversed, rotated.
ORDERS = {
    "sorted": lambda items: items,
    "reversed": lambda items: items[::-1],
    "rotated": lambda items: items[1:] + items[:1],
    "rotated twice": lambda items: items[2:] + items[:2],
}


def _set_created(meta_file: Path, created_at: str) -> None:
    data = json.loads(meta_file.read_text(encoding="utf-8"))
    data["created_at"] = created_at
    meta_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")


@pytest.fixture
def listing(monkeypatch):
    """Makes every directory listing come in the order `order` gives."""

    original = Path.iterdir

    def use(order):
        monkeypatch.setattr(Path, "iterdir", lambda self: iter(order(sorted(original(self)))))

    return use


def _sites(root: Path, created: dict[str, str]) -> None:
    for name, created_at in created.items():
        meta = create_site(name, root=root)
        _set_created(root / meta.site_id / SITE_META_NAME, created_at)


def _areas(root: Path, created: dict[str, str]) -> str:
    site = create_site("Ev", root=root)
    for name, created_at in created.items():
        meta = create_area(site.site_id, name, root=root)
        _set_created(root / site.site_id / AREAS_DIRNAME / meta.area_id / AREA_META_NAME, created_at)
    return site.site_id


@pytest.mark.parametrize("order", sorted(ORDERS))
def test_sites_made_in_the_same_second_come_by_id(tmp_path, listing, order):
    _sites(tmp_path, {"Charlie": SAME, "Alpha": SAME, "Bravo": SAME})
    listing(ORDERS[order])
    assert [site["site_id"] for site in list_sites(root=tmp_path)] == ["alpha", "bravo", "charlie"]


@pytest.mark.parametrize("order", sorted(ORDERS))
def test_areas_made_in_the_same_second_come_by_id(tmp_path, listing, order):
    site_id = _areas(tmp_path, {"Charlie": SAME, "Alpha": SAME, "Bravo": SAME})
    listing(ORDERS[order])
    assert [area["area_id"] for area in list_areas(site_id, root=tmp_path)] == ["alpha", "bravo", "charlie"]


MIXED = {
    "Alpha": "2026-12-05T09:00:00+01:00",
    "Delta": "2026-12-07T10:00:00+01:00",
    "Bravo": "2026-12-07T10:00:00+01:00",
    "Charlie": "2026-12-06T12:30:00+01:00",
}


@pytest.mark.parametrize("order", sorted(ORDERS))
def test_newest_first_still_decides_and_the_id_breaks_only_ties(tmp_path, listing, order):
    _sites(tmp_path / "sites", MIXED)
    site_id = _areas(tmp_path / "areas", MIXED)
    listing(ORDERS[order])
    expected = ["bravo", "delta", "charlie", "alpha"]
    assert [site["site_id"] for site in list_sites(root=tmp_path / "sites")] == expected
    assert [area["area_id"] for area in list_areas(site_id, root=tmp_path / "areas")] == expected


@pytest.mark.parametrize("order", sorted(ORDERS))
def test_records_with_different_times_keep_the_order_they_had(tmp_path, listing, order):
    """No two equal: the order is the newest-first sort alone, exactly what
    it was before ties had a rule."""
    distinct = {
        "Alpha": "2026-12-05T09:00:00+01:00",
        "Bravo": "2026-12-07T10:00:01+01:00",
        "Charlie": "2026-12-06T12:30:00+01:00",
        "Delta": "2026-12-07T10:00:00+01:00",
    }
    _sites(tmp_path, distinct)
    listing(ORDERS[order])
    sites = list_sites(root=tmp_path)
    newest_first_alone = sorted(sites, key=lambda item: item.get("created_at", ""), reverse=True)
    assert sites == newest_first_alone
    assert [site["site_id"] for site in sites] == ["bravo", "delta", "charlie", "alpha"]


@pytest.mark.parametrize("order", sorted(ORDERS))
def test_broken_entries_come_last_and_by_id(tmp_path, listing, order):
    """A site whose site.json cannot be read has no created_at: those sort
    after every readable one, and among themselves by id like any tie."""
    _sites(tmp_path, {"Alpha": SAME})
    for name in ("zulu", "yankee"):
        (tmp_path / name).mkdir()
    listing(ORDERS[order])
    assert [site["site_id"] for site in list_sites(root=tmp_path)] == ["alpha", "yankee", "zulu"]
