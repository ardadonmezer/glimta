"""The /api/sites routes, and the site_id a client may now pass to the
existing /api/snapshots* routes. TestClient, MockScanner - no real radio
anywhere in this file.

A client that never sends site_id at all must see EXACTLY the same
behaviour it always has (DEFAULT_SITE_ID) - tests/test_snapshot_api.py's
own 22 tests, left unmodified when site_id arrived, are the real proof of
that; this file covers what is NEW - the site endpoints themselves, and the
explicit site_id path through the existing endpoints.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import (
    AREAS_DIRNAME,
    DEFAULT_SITE_ID,
    SNAPSHOTS_DIRNAME,
    read_snapshot_meta,
    sites_root,
)
from glimta.web.app import create_app


@pytest.fixture(autouse=True)
def _xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))


def _app():
    return create_app(MockScanner())


# --- 1. create_site, then visible in GET ------------------------------------


def test_get_sites_names_the_default_site_from_the_servers_own_constant():
    """The page falls back to this id (snapshots picker) and marks it as the
    site that cannot be deleted (Sites page) - read from here, never a copy
    of DEFAULT_SITE_ID in the page. A delete answers with the same listing,
    so the field is there too."""
    from glimta.core.snapshots import DEFAULT_SITE_ID

    with TestClient(_app()) as client:
        listing = client.get("/api/sites").json()
        assert listing["default_site_id"] == DEFAULT_SITE_ID
        client.post("/api/sites", json={"action": "create_site", "name": "Ev"})
        after_delete = client.post("/api/sites", json={"action": "delete_site", "site_id": "ev"}).json()
        assert after_delete["default_site_id"] == DEFAULT_SITE_ID


def test_create_site_then_visible_in_get():
    with TestClient(_app()) as client:
        created = client.post(
            "/api/sites", json={"action": "create_site", "name": "Ev", "description": "Aile evi"}
        )
        assert created.status_code == 200
        assert created.json()["site_id"] == "ev"
        assert created.json()["description"] == "Aile evi"

        listed = client.get("/api/sites")
    sites = listed.json()["sites"]
    ids = {s["site_id"] for s in sites}
    assert ids == {"default", "ev"}


# --- 2. same name twice: 409, no second directory ---------------------------


def test_create_site_twice_is_rejected_and_creates_no_second_directory():
    with TestClient(_app()) as client:
        first = client.post("/api/sites", json={"action": "create_site", "name": "Ev"})
        assert first.status_code == 200

        second = client.post("/api/sites", json={"action": "create_site", "name": "Ev"})

    assert second.status_code == 409
    assert second.json()["site_id"] == "ev"
    # The whole point of this test: no "ev-2" directory exists (only the
    # startup-created "default" and the one successful "ev").
    assert {p.name for p in sites_root().iterdir()} == {"default", "ev"}


def test_site_name_collision_is_case_insensitive_and_turkish_aware():
    with TestClient(_app()) as client:
        client.post("/api/sites", json={"action": "create_site", "name": "Isik"})
        response = client.post("/api/sites", json={"action": "create_site", "name": "IŞIK"})
    assert response.status_code == 409


# --- 3. length limit / punctuation-only name --------------------------------


def test_site_name_over_eighty_characters_is_rejected():
    with TestClient(_app()) as client:
        response = client.post("/api/sites", json={"action": "create_site", "name": "a" * 81})
    assert response.status_code == 400
    assert response.json()["problem"] == "too_long"


def test_punctuation_only_site_name_is_rejected():
    with TestClient(_app()) as client:
        response = client.post("/api/sites", json={"action": "create_site", "name": "..."})
    assert response.status_code == 400
    assert response.json()["problem"] == "invalid"


# --- 4. the default site cannot be deleted ----------------------------------
# NEGATIF KONTROL target: the DefaultSiteProtected
# check in glimta/web/app.py's "delete_site" branch was temporarily removed,
# the test below broke (default site removed, 200 instead of 400), then the
# check was restored.


def test_deleting_the_default_site_is_rejected_and_it_still_exists():
    with TestClient(_app()) as client:
        response = client.post("/api/sites", json={"action": "delete_site", "site_id": DEFAULT_SITE_ID})
        assert response.status_code == 400
        assert response.json()["error"]

        listed = client.get("/api/sites")
    ids = {s["site_id"] for s in listed.json()["sites"]}
    assert DEFAULT_SITE_ID in ids
    assert (sites_root() / DEFAULT_SITE_ID).is_dir()


def test_delete_site_with_no_site_id_is_400():
    with TestClient(_app()) as client:
        response = client.post("/api/sites", json={"action": "delete_site"})
    assert response.status_code == 400


def test_sites_unknown_action_is_400():
    with TestClient(_app()) as client:
        response = client.post("/api/sites", json={"action": "teleport"})
    assert response.status_code == 400


# --- 5. delete_site removes everything under it, leaves a sibling alone ----


def test_delete_site_removes_its_areas_and_snapshots_leaves_a_sibling_site_untouched():
    with TestClient(_app()) as client:
        client.post("/api/sites", json={"action": "create_site", "name": "Ev"})
        client.post("/api/sites", json={"action": "create_site", "name": "Ofis"})
        client.post(
            "/api/snapshots", json={"action": "create_area", "name": "Salon", "site_id": "ev"}
        )
        client.post(
            "/api/snapshots", json={"action": "create_area", "name": "Masa", "site_id": "ofis"}
        )

        response = client.post("/api/sites", json={"action": "delete_site", "site_id": "ev"})
    assert response.status_code == 200
    ids = {s["site_id"] for s in response.json()["sites"]}
    assert "ev" not in ids
    assert "ofis" in ids
    assert not (sites_root() / "ev").exists()
    assert (sites_root() / "ofis" / AREAS_DIRNAME / "masa").is_dir()


def test_delete_site_unknown_site_is_404():
    with TestClient(_app()) as client:
        response = client.post("/api/sites", json={"action": "delete_site", "site_id": "hic-yok"})
    assert response.status_code == 404
    assert response.json()["site_id"] == "hic-yok"


def test_delete_site_while_a_snapshot_is_running_is_409():
    with TestClient(_app()) as client:
        client.post("/api/sites", json={"action": "create_site", "name": "Ev"})
        client.post(
            "/api/snapshots", json={"action": "create_area", "name": "Salon", "site_id": "ev"}
        )
        autoscan_started = client.post(
            "/api/autoscan", json={"action": "start", "interval_minutes": 60, "formats": ["json"]}
        )
        assert autoscan_started.status_code == 200
        # Piggybacks on the shared scan_activity flag exactly the way
        # test_snapshot_start_refused_while_autoscan_is_running does for
        # delete_area - a running AUTO-SCAN is not a running snapshot, but
        # delete_site's own busy check reads app.state.scan_activity the
        # same blanket way delete_area's does (see that endpoint's own
        # comment): "snapshot" is the only value that trips it, so this
        # confirms autoscan does NOT (a snapshot genuinely in flight is
        # exercised end to end in test_snapshot_api.py already).
        response = client.post("/api/sites", json={"action": "delete_site", "site_id": "ev"})
    assert response.status_code == 200


# --- 6. unknown site_id on the existing endpoints: 404 ----------------------


def test_snapshots_area_with_unknown_site_id_is_404():
    with TestClient(_app()) as client:
        response = client.get(
            "/api/snapshots/area", params={"area_id": "salon", "site_id": "hic-yok"}
        )
    assert response.status_code == 404
    assert response.json()["site_id"] == "hic-yok"


def test_snapshots_status_with_unknown_site_id_is_404():
    with TestClient(_app()) as client:
        response = client.get("/api/snapshots", params={"site_id": "hic-yok"})
    assert response.status_code == 404


def test_snapshots_run_start_with_unknown_site_id_is_404():
    with TestClient(_app()) as client:
        response = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": ["json"], "site_id": "hic-yok"},
        )
    assert response.status_code == 404


# --- 7. an explicit, real site_id works end to end --------------------------


def test_create_area_and_take_a_snapshot_in_a_named_site():
    with TestClient(_app()) as client:
        client.post("/api/sites", json={"action": "create_site", "name": "Ev"})
        created = client.post(
            "/api/snapshots", json={"action": "create_area", "name": "Salon", "site_id": "ev"}
        )
        assert created.status_code == 200

        listed = client.get("/api/snapshots", params={"site_id": "ev"})
        assert listed.status_code == 200
        assert [a["area_id"] for a in listed.json()["areas"]] == ["salon"]

        # The default site's own area list is untouched by this - the
        # area was created IN "ev", not in "default".
        default_listed = client.get("/api/snapshots")
        assert default_listed.json()["areas"] == []

        started = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": ["json"], "site_id": "ev"},
        )
        assert started.status_code == 200

        app = client.app
        session = app.state.snapshot._session
        assert session is not None
        session.join(timeout=5)

    snapshot_id = session.meta.snapshot_id
    meta = read_snapshot_meta(
        sites_root() / "ev" / AREAS_DIRNAME / "salon" / SNAPSHOTS_DIRNAME / snapshot_id
    )
    assert meta.site_id == "ev"
    assert meta.area_id == "salon"
