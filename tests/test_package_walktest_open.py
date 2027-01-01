"""A walk-test out of a package that is looked at once: what the server says of
it is what its own page says of the one it was made of, and what the History
page draws of it, in every language. Nothing of it is on the disk."""

from __future__ import annotations

import json
import random
import re

import pytest
from fastapi import Response
from fastapi.testclient import TestClient

import package_records as records
import walktest_variants as variants
from glimta import i18n
from glimta.core.package import session_package, walktest_package
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from test_package_open_api import record, scan, view
from test_package_open_page import _STEPS, LANGS, clock, page, said, snapshot_raw, tree
from test_package_reader import _swap, collection, remade
from test_page_pins import render


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as client:
        yield client


@pytest.fixture(params=LANGS)
def lang(request, monkeypatch):
    monkeypatch.setattr(i18n, "_current", i18n.Translator(request.param))
    return request.param


def packaged(folder) -> bytes:
    return walktest_package(*records.walktest_ids(folder)).data


def own(client, folder) -> dict:
    site, walktest = records.walktest_ids(folder)
    return client.get(f"/api/walktests/{walktest}", params={"site_id": site}).json()


def looked(client, raw: bytes) -> dict:
    answer = view(client, raw)
    assert answer.status_code == 200, answer.json()
    return record(client, answer.json()["ref"])["item"]


# --- what the server says ------------------------------------------------------


@pytest.mark.parametrize("said_of_it", [
    {}, {"capture_mode": "snapshot"}, {"environment_scan": False}, {"done": 1},
    {"done": 1, "status": "aborted", "abort_reason": "disk_full", "last_error_code": "disk_full"}])
def test_its_numbers_are_the_ones_of_its_own_page(client, said_of_it):
    folder = records.walktest(**said_of_it)
    mine, item = own(client, folder), looked(client, packaged(folder))
    body = item["walktest"]
    assert item["kind"] == "walktest" and len(mine["areas"]) == len(body["areas"]) == 3
    for one, other in zip(mine["areas"], body["areas"], strict=True):
        assert one["status"] == other["status"]
        if one["status"] == "done":
            assert one["report"] == other["report"]
            assert (one["sample_count"], one["bad_line_count"]) == (other["sample_count"], other["bad_line_count"])
    for key in ("started_at", "ended_at", "environment_scan", "duration_cap_s", "last_error_code"):
        assert mine[key] == body[key], key


def test_nothing_of_a_place_of_this_computer_is_said(client):
    folder = records.walktest()
    item = looked(client, packaged(folder))
    text = json.dumps(item)
    assert item["site_name"] == "Sample Site"
    for own_id in (*records.walktest_ids(folder), *json.loads(
            (folder / "walktest-meta.json").read_text(encoding="utf-8"))["planned_areas"], records.CARD):
        assert own_id not in text
    assert "site_id" not in text and "snapshot_id" not in text


def test_its_closing_scans_are_scans(client):
    ref = view(client, packaged(records.walktest(capture_mode="snapshot"))).json()["ref"]
    item = record(client, ref)["item"]
    assert [line["number"] for line in item["scans"]] == [1, 2, 3, 4, 5, 6]
    assert all(scan(client, f"{item['ref']}/{n}").status_code == 200 for n in range(1, 7))
    assert scan(client, f"{item['ref']}/7").status_code == scan(client, f"{item['ref']}/0").status_code == 404


@pytest.mark.parametrize("mode", ["single", "snapshot"])
def test_a_closing_scan_that_cannot_be_read_leaves_the_rest(client, mode):
    def edit(manifest, files):
        area = manifest["meta"]["areas"][0]
        name = area["closing_scan_file"] or area["closing_snapshot"]["scan_files"][1]
        for held in files.values():
            # One without a time it was heard at leaves a snapshot uncounted.
            if "networks" in held:
                held["networks"] = [one for one in held["networks"] if one.get("last_seen_boottime_s") is not None]
        files[name].clear()
    item = looked(client, remade(packaged(records.walktest(capture_mode=mode)), edit))
    first, second, _ = item["walktest"]["areas"]
    assert "surroundings" not in first["report"] and first["report"]["surroundings_error"]
    assert second["report"]["surroundings"]["heard"] > 0 and len(first["report"]["signal_series"]["points"]) == 10
    assert len(item["left_out"]) == 1


def test_a_closing_snapshot_of_one_scan_counts_nothing(client):
    def edit(manifest, files):
        held = manifest["meta"]["areas"][0]["closing_snapshot"]
        for name in held["scan_files"][1:]:
            del files[name]
        del held["scan_files"][1:]
    item = looked(client, remade(packaged(records.walktest(capture_mode="snapshot")), edit))
    assert item["walktest"]["areas"][0]["report"]["surroundings_error"]


def test_a_session_and_a_snapshot_say_what_they_said(client):
    """Not a word of a walk-test in the others."""
    records.session()
    ref = view(client, collection(session_package(records.SESSION).data, snapshot_raw())).json()["ref"]
    for place in (0, 1):
        assert "walktest" not in record(client, f"{ref}/{place}")["item"]


def test_what_somebody_else_wrote_is_no_failure_of_this_program(client):
    """Any value anywhere is refused, left out, or shown - and drawn from."""
    raws = [packaged(records.walktest(f"Site {mode}", capture_mode=mode)) for mode in ("single", "snapshot")]
    chance, shown = random.Random(7), 0
    for turn in range(240):
        raw = remade(raws[turn % 2], lambda manifest, files: _swap(
            chance.choice([manifest, manifest["meta"]["areas"], *files.values()]), chance))
        answer = view(client, raw)
        assert answer.status_code in (200, 400), turn
        if answer.status_code == 200:
            shown += record(client, answer.json()["ref"])["item"] is not None
    assert 40 < shown < 240


# --- what the page shows -------------------------------------------------------

_WALK = """
const cells = (row) => [...row.cells].map((c) => c.innerText.trim());
const walk = () => ({
  ...shown(), there: seen("history-walk") !== null, chart: d.querySelectorAll("#history-walk-chart path, #history-walk-chart polyline").length,
  bands: d.querySelectorAll("#history-walk-chart .walktest-band").length, names: [...d.querySelectorAll("#history-walk-chart text")].map((n) => n.textContent),
  titles: [seen("history-walk-title"), seen("history-areas-title")],
  areas: [...d.querySelectorAll("#history-areas-table tbody tr")].map(cells),
  pressable: d.querySelectorAll("#history-walk a, #history-walk button, #history-walk tr.open").length,
  markup: d.querySelectorAll("#history-selected img, #history-selected b b").length,
});
"""


def subtitle(lang: str, facts: str) -> str:
    one = said(lang, "web.history_record_subtitle", source=said(lang, "web.hedy_card_walktest"), networks=facts)
    return said(lang, "web.history_upload_subtitle", networks=one)


def test_a_walktest_is_shown_as_its_own_page_shows_it(lang):
    folder = records.walktest()
    site, walktest = records.walktest_ids(folder)
    whole = packaged(folder)
    broken = remade(whole, lambda _manifest, files: files["area1-samples.json"].clear())
    early = remade(whole, lambda manifest, _files: manifest["meta"].update(state="completed"))
    stopped = remade(whole, lambda manifest, _files: manifest["meta"].update(state="stopped"))
    failed = remade(whole, lambda manifest, _files: manifest["meta"].update(state="aborted", end_code="disk_full"))
    crashed = remade(whole, lambda manifest, _files: manifest["meta"].update(state="interrupted", ended_at=None))
    bare = packaged(records.walktest("Link Site", environment_scan=False))
    snapshot = packaged(records.walktest("Snapshot Site", capture_mode="snapshot"))
    several = collection(snapshot_raw(), whole)
    app = create_app(MockScanner())
    before = tree()
    got = page({"whole": whole, "broken": broken, "early": early, "stopped": stopped, "failed": failed,
                "crashed": crashed, "bare": bare, "both": several, "snapshot": snapshot}, _WALK + """
for (const [name, number] of Object.entries(SAMPLES)) {
  await choose(number, "holiday.txt");
  await press("import-view", answered);
  if (name === "both") {
    out.list = shown().items;
    d.querySelectorAll("#history-items button")[1].click();
    await wait(() => seen("history-walk")); await settle();
  }
  out[name] = walk();
  if (name === "whole") { await go(2); out.second = walk(); }
  if (name === "snapshot") { await go(5); out.fifth = walk(); }
  await back();
}
""", app=app)
    assert tree() == before
    own_page = render(f"/walktests#/walktests/{site}/{walktest}", """
await wait(() => d.querySelector("#walktests-end-table tbody tr"));
out.areas = [...d.querySelectorAll("#walktests-end-table tbody tr")].map((row) => [...row.cells].map((c) => c.innerText.trim()));
""", app=create_app(MockScanner()))

    first = got["whole"]
    mode = said(lang, "web.walktest_mode_with_env")
    planned = said(lang, "web.count_areas", count=3)
    finished = said(lang, "web.walktest_finished_early", done=2, planned=planned)
    assert (first["title"], first["places"], first["crumb"], first["notes"]) == (
        clock(records.at(0)), "Sample Site", None, [])
    assert first["subtitle"] == subtitle(lang, finished + " · " + said(
        lang, "web.walktest_site_meta_early", duration="00:18", mode=mode))
    assert first["there"] and first["bands"] == 2 and first["chart"] > 0
    assert {"Sample Area A", "Sample Area B"} <= set(first["names"])
    assert first["titles"][0].startswith(said(lang, "web.walktest_graph_title"))
    assert first["titles"][1] == said(lang, "web.walktest_areas_title")
    # The rows are the rows of its own page, but for the way into an area.
    assert first["areas"] == [row[:-1] if len(row) > 2 else row for row in own_page["areas"]]
    assert first["pressable"] == 0
    assert (first["counter"], got["second"]["counter"], first["drawn"]) == ("1/2", "2/2", 4)
    assert first["failed"] is first["error"] is first["download"] is None
    assert (first["frame"], got["second"]["frame"]) == ("Sample Area A", "Sample Area B")
    assert got["snapshot"]["frame"] == "Sample Area A · " + said(lang, "web.snapshots_turn_warmup", turn=1, total=3)
    assert got["fifth"]["frame"] == "Sample Area B"

    assert said(lang, "web.record_unknown") in got["broken"]["areas"][0][0]
    assert [row[0] for row in got["broken"]["areas"][1:]] == [row[0] for row in first["areas"][1:]]
    line = said(lang, "web.walktest_site_meta", done=2, planned=planned, duration="00:18", mode=mode)
    cancelled = said(lang, "web.walktest_cancelled_title", count=2, n=2)
    assert got["early"]["subtitle"] == first["subtitle"]
    assert got["stopped"]["subtitle"] == subtitle(lang, cancelled + " · " + line)
    assert got["failed"]["subtitle"] == subtitle(lang, cancelled + " · " + line)
    assert got["failed"]["notes"] == [said(lang, "web.run_error_disk_full")]
    assert got["crashed"]["subtitle"] == subtitle(lang, said(lang, "web.history_status_interrupted") + " · " + line)
    # Without a closing scan there is no player and nothing of a scan.
    assert (got["bare"]["counter"], got["bare"]["drawn"], got["bare"]["there"]) == (None, False, True)
    assert got["bare"]["areas"][0][-1] == said(lang, "web.walktest_sur_cell_off")
    assert got["list"][1][1:4] == [said(lang, "web.hedy_card_walktest"), said(lang, "web.history_status_completed"),
                                   said(lang, "web.count_scans", count=2)]
    assert got["both"]["areas"] == first["areas"]


def test_names_are_text_and_nothing_stays_for_the_next_record():
    bad = "<img src=x onerror=alert(1)><b>x</b>"

    def edit(manifest, files):
        manifest["meta"]["site"]["name"] = manifest["meta"]["areas"][0]["area"]["name"] = bad
        for sample in files["area1-samples.json"]["samples"]:
            if sample["connected"]:
                sample["ssid"] = bad
    raw = remade(packaged(records.walktest()), edit)
    got = page({"bad": raw, "snapshot": snapshot_raw()}, _WALK + """
await choose(SAMPLES.bad, "a.zip");
await press("import-view", answered);
out.bad = walk();
await back();
await choose(SAMPLES.snapshot, "a.zip");
await press("import-view", answered);
out.next = walk();
""")
    assert got["bad"]["markup"] == 0 and got["bad"]["places"] == bad
    assert got["bad"]["areas"][0][0] == bad and bad in got["bad"]["names"]
    assert got["next"]["there"] is False


@pytest.mark.parametrize("width", [1400, 390])
def test_it_fits(lang, width):
    raw = packaged(records.walktest("A site with a rather long name of its own", capture_mode="snapshot"))
    app = create_app(MockScanner())

    @app.get("/sample/{number}")
    def sample(number: int):
        return Response(raw, media_type="application/octet-stream")
    got = render("/history", _STEPS + """
await choose(0, "a.zip");
await press("import-view", answered);
const box = d.querySelector("#history-areas-table").parentElement;
// The page's own links are wider than a phone in two languages, whatever is open.
const edge = d.documentElement.clientWidth;
out.beyond = [...d.querySelectorAll("#history-selected, #history-selected *")].filter((n) =>
  n.getClientRects().length && !n.closest("table") && n.getBoundingClientRect().right > edge + 1).map((n) => n.id || n.tagName);
out.table = [box.scrollWidth, box.clientWidth];
""", app=app, width=width)
    assert got["beyond"] == []
    if width == 1400:
        assert got["table"][0] <= got["table"][1]


def test_what_another_program_leaves_out_is_not_known_on_the_page():
    """Packages with less in them, or other words and times, than this
    program's own (walktest_variants)."""
    every = {**variants.EACH, **variants.ALSO}
    raws = {name: variants.made(edit, site=f"Site {n}") for n, (name, edit) in enumerate(every.items())}

    def nothing_known(manifest, files):
        variants.aborted(manifest, files)
        variants.unsampled(0, 1)(manifest, files)
        for key in ("started_at", "ended_at"):
            del manifest["meta"]["areas"][1][key]
        manifest["meta"]["areas"][2]["state"] = "paused"
    raws["nothing known"] = variants.made(nothing_known, site="Last Site")
    got = page(raws, _WALK + """
for (const [name, number] of Object.entries(SAMPLES)) {
  await choose(number, "a.zip");
  await press("import-view", answered);
  const box = d.getElementById("history-selected");
  const svg = d.getElementById("history-walk-chart");
  const drawn = [...svg.querySelectorAll("*")].flatMap((n) => [...n.attributes].map((a) => a.value));
  if (svg.onmousemove && seen("history-walk-graph") !== null) {
    const r = svg.getBoundingClientRect();
    for (const part of [.1, .4, .7, .95]) {
      svg.onmousemove({ clientX: r.left + r.width * part, clientY: r.top + 40 });
      drawn.push(svg.textContent);
    }
  }
  out[name] = { ...walk(), graph: seen("history-walk-graph") !== null, gap: seen("history-walk-gap-note") !== null,
    said: [box.innerText, svg.textContent, ...[...box.querySelectorAll("[title]")].map((n) => n.title), ...drawn] };
  await back();
}
""", app=create_app(MockScanner()), budget=120000)
    for name in raws:
        assert got[name]["there"] and got[name]["error"] is got[name]["failed"] is None, name
        assert len(got[name]["areas"]) == 3 and got[name]["drawn"] == 4, name
        for text in got[name]["said"]:
            assert not re.search(r"undefined|NaN|null|Infinity|\[object|RESERVED", text), (name, text)
    first, second, _ = got["6a-least-samples"]["areas"]
    assert first[1:9] == ["00:10", "-", "-", "-", "-", "-", "1", "0"]
    assert second[2].startswith("example-home") and second[3] != "-" and second[5:7] == ["-", "-"]
    assert got["6b-uneven-samples"]["gap"] and not got["interval 10.0"]["gap"]
    unsampled = got["6c-no-samples"]
    assert (unsampled["bands"], unsampled["graph"], unsampled["counter"]) == (1, True, "1/2")
    assert unsampled["areas"][0][:9] == ["Sample Area A", "00:10", *["-"] * 7]
    assert (got["no samples at all"]["bands"], got["no samples at all"]["graph"]) == (0, False)
    stopped = got["6e-aborted-area"]
    assert stopped["areas"][1][0].split("\n") == ["Sample Area B", said("en", "web.walktest_status_cancelled")]
    assert stopped["areas"][1][1:] == got["6d-other-words"]["areas"][1][1:] and stopped["bands"] == 2
    assert [row[0] for row in got["6f-area-twice"]["areas"]] == ["Sample Area A", "Sample Area A", "Sample Area C"]
    assert got["6f-area-twice"]["names"].count("Sample Area A") == 2
    bare = got["nothing known"]
    assert bare["areas"][1][1] == "-" and bare["areas"][2][1] == "-" and " · - · " in bare["subtitle"]
