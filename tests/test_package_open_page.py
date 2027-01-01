"""A package opened on the History page, through the page's own file box and
buttons, in every language: what is in it is shown as what it is, and what is
wrong with it is said in a sentence. Nothing of one that is only looked at is
on the disk afterwards; one that is imported is in the list. Every name and address is invented."""

from __future__ import annotations

import json

import pytest
from fastapi import Response

import package_records as records
from browser_run import page_clock
from glimta import i18n
from glimta.core import package_reader, package_store
from glimta.core.package import session_package, snapshot_package
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import ensure_default_site
from glimta.web.app import create_app
from test_package_reader import _lying, collection, packed, remade, single, unzip
from test_page_pins import render

LANGS = ("en", "tr", "sv", "de")

#: Puts a sample into the file box as somebody's choice does, and presses a
#: button; and what the page has on screen then.
_STEPS = """
const seen = (id) => { const n = d.getElementById(id); return n && !n.closest("[hidden]") && n.getClientRects().length ? n.innerText.trim() : null; };
const rows = (id) => [...d.querySelectorAll("#" + id + " tbody tr")].map((tr) => [...tr.cells].map((c) => c.innerText.trim()));
const choose = async (number, name) => {
  const bytes = await (await fetch("/sample/" + number)).arrayBuffer();
  const held = new w.DataTransfer();
  held.items.add(new w.File([bytes], name));
  const box = d.getElementById("import-file");
  box.files = held.files;
  box.dispatchEvent(new w.Event("change"));
};
const press = async (id, done) => {
  await wait(() => !d.getElementById(id).disabled);
  d.getElementById(id).click();
  await wait(done, 30000);
  await settle();
};
const open = () => seen("history-selected") !== null;
const answered = () => open() || seen("import-error") !== null;
const shown = () => ({
  error: seen("import-error"), title: seen("history-selected-name"), subtitle: seen("history-selected-subtitle"),
  crumb: seen("history-crumb-kind"), places: seen("history-places"), notes: [...d.querySelectorAll("#history-notes p")].map((p) => p.innerText),
  skipped: rows("history-skipped"), skippedLine: seen("history-skipped"), items: rows("history-items"),
  counter: seen("scrub-counter"), frame: seen("history-frame-note"), failed: seen("history-open-error"),
  drawn: seen("table") !== null && d.querySelectorAll("#table tbody tr").length, download: seen("history-package"),
});
const go = async (index) => {
  const range = d.getElementById("scrub");
  range.value = String(index);
  range.dispatchEvent(new w.Event("input"));
  await settle();
};
const back = async () => { d.getElementById("history-crumb-root").click(); await wait(() => !open()); };
await wait(() => d.querySelector("#history-body h2, #history-body .empty"));
"""


@pytest.fixture(params=LANGS)
def lang(request, monkeypatch):
    monkeypatch.setattr(i18n, "_current", i18n.Translator(request.param))
    return request.param


def said(lang: str, key: str, **params) -> str:
    return i18n.Translator(lang)(key, **params)


def clock(stamp: str) -> str:
    return page_clock(stamp).strftime("%Y-%m-%d %H:%M:%S")


def tree() -> dict[str, tuple[int, int]]:
    """Every file and folder of the data directory, with its size and time. The
    site every start of the program makes is there first."""
    ensure_default_site()
    root = records.scans_root().parent
    return {str(path.relative_to(root)): (path.stat().st_size if path.is_file() else -1, path.stat().st_mtime_ns)
            for path in sorted(root.rglob("*"))}


def page(samples: dict[str, bytes], steps: str, budget: int = 60000, app=None) -> dict:
    app = app or create_app(MockScanner())
    held = list(samples.values())

    @app.get("/sample/{number}")
    def sample(number: int) -> Response:
        return Response(held[number], media_type="application/octet-stream", headers={"Cache-Control": "no-store"})

    names = json.dumps({name: number for number, name in enumerate(samples)})
    return render("/history", f"const SAMPLES = {names};\n" + _STEPS + steps, budget=budget, app=app)


def masked(manifest, scans):
    manifest["masked"] = True
    for scan in scans.values():
        for network in scan["networks"]:
            for key in ("bssid", "mld_address"):
                if key in network:
                    network[key] = ":".join(["02", "4d", "4b", *network[key].split(":")[3:]])


def session_raw() -> bytes:
    """Seven turns, one skipped, six scans made, the fifth of them unreadable."""
    folder = records.session()
    (folder / "scan_05.json").write_text("{", encoding="utf-8")
    return session_package(records.SESSION).data


def snapshot_raw() -> bytes:
    return snapshot_package(*records.ids(records.snapshot(measured=3))).data


def test_each_good_package_shows_what_it_holds(lang):
    session, snapshot = session_raw(), snapshot_raw()
    samples = {"session": session, "snapshot": snapshot, "both": collection(session, snapshot),
               "broken": remade(snapshot, lambda _manifest, scans: list(scans.values())[2].clear()),
               "masked": remade(snapshot, masked), "single": single(snapshot)}
    app = create_app(MockScanner())
    before = tree()
    # The names say nothing: what a file is, is told by what is in it.
    got = page(samples, """
for (const [name, number] of Object.entries(SAMPLES)) {
  await choose(number, "holiday.txt");
  out[name + "-note"] = seen("import-note");
  out[name + "-import"] = d.getElementById("import-add").disabled;
  await press("import-view", answered);
  out[name] = shown();
  if (name === "session") { await go(4); out.fourth = shown(); await go(5); out.fifth = shown(); await go(6); out.sixth = shown(); }
  if (name === "snapshot") { await go(2); out.second = shown(); }
  if (name === "broken") { await go(3); out.third = shown(); }
  if (name === "both") {
    d.querySelectorAll("#history-items button")[1].click();
    await wait(() => seen("scrub-counter")); await settle();
    out.item = shown();
    out.itemButtons = [...d.querySelectorAll("#history-items button")].map((b) => b.disabled);
  }
  await back();
}
await choose(SAMPLES.session, "a.zip");
await press("import-view", answered);
out.address = w.location.hash;
out.list = d.getElementById("history").hidden;
""", app=app)
    assert tree() == before

    def scans(count):
        return said(lang, "web.count_scans", count=count)

    def subtitle(kind, facts):
        both = said(lang, "web.history_record_subtitle", source=said(lang, f"web.hedy_card_{kind}"), networks=facts)
        return said(lang, "web.history_upload_subtitle", networks=both)

    every = said(lang, "web.autoscan_interval_option", minutes=5)
    of_session = subtitle("session", said(lang, "web.history_session_subtitle", interval=every, scans=scans(6),
                                          status=said(lang, "web.history_status_completed")))
    left_out = said(lang, "web.package_scans_left_out", count=1, total=6)
    first = got["session"]
    assert (first["title"], first["subtitle"], first["notes"]) == (clock(records.at(0)), of_session, [left_out])
    assert (first["counter"], first["drawn"], first["frame"], first["places"]) == ("1/6", 4, None, None)
    assert first["error"] is first["failed"] is first["crumb"] is first["download"] is None
    assert first["items"] == []
    assert first["skippedLine"].startswith(said(lang, "web.autoscan_skipped", count=1))
    assert first["skipped"] == [["4/7", clock(records.at(900)), said(lang, "web.run_error_scan_in_progress")]]
    assert (got["fourth"]["counter"], got["fourth"]["drawn"], got["fourth"]["frame"]) == ("4/6", 4, None)
    # The scan nobody could read has its place, a sentence, and nothing drawn.
    assert (got["fifth"]["counter"], got["fifth"]["drawn"]) == ("5/6", False)
    assert got["fifth"]["frame"] == said(lang, "web.record_unknown")
    assert (got["sixth"]["drawn"], got["sixth"]["frame"]) == (4, None)

    for name in ("snapshot", "single", "masked"):
        one = got[name]
        assert (one["title"], one["subtitle"]) == (clock(records.at(0)), subtitle("snapshot", scans(4)))
        assert (one["places"], one["counter"], one["drawn"]) == ("Sample Site / Sample Area A", "1/4", 4)
        assert one["frame"] == said(lang, "web.snapshots_turn_warmup", turn=1, total=4)
        assert one["notes"] == ([said(lang, "web.package_masked")] if name == "masked" else [])
        assert (one["skipped"], one["items"]) == ([], [])
    assert (got["second"]["counter"], got["second"]["frame"]) == ("2/4", None)

    # One this program cannot read has the sentence of its kind.
    assert (got["third"]["counter"], got["third"]["drawn"]) == ("3/4", False)
    assert got["third"]["frame"] == said(lang, "web.record_invalid")

    lines = [[clock(records.at(0)), said(lang, "web.hedy_card_session"), said(lang, "web.history_status_completed"),
              scans(6), said(lang, "web.open")],
             [clock(records.at(0)) + "\nSample Site / Sample Area A", said(lang, "web.hedy_card_snapshot"), "",
              scans(4), said(lang, "web.open")]]
    assert got["both"]["items"] == got["item"]["items"] == lines
    assert (got["both"]["counter"], got["both"]["drawn"], got["both"]["notes"]) == (None, False, [])
    assert got["item"]["subtitle"] == subtitle("snapshot", scans(4))
    assert got["itemButtons"] == [False, True]
    # What the two buttons do is said of a package as of a scan file.
    assert all(got[name + "-note"] == said(lang, "web.import_note") and not got[name + "-import"] for name in samples)
    assert got["address"].startswith("#/history/upload%3Apackage%2F") and got["list"] is True


def bad_samples() -> dict[str, tuple[bytes, str]]:
    """A file for every code a package is refused with, and its sentence."""
    snapshot = snapshot_raw()
    files, listed = unzip(snapshot), unzip(session_raw())
    name = next(name for name in listed if name != "manifest.json")

    def empty(_manifest, scans):
        for held in scans.values():
            held.clear()
    encrypted = bytearray(snapshot)
    for mark, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        encrypted[encrypted.find(mark) + at] |= 1
    return {
        "too large": (b"PK\x03\x04" + bytes(package_reader.MAX_PACKAGE_BYTES - 3), "web.package_open_too_large"),
        "single too large": (single(snapshot) + b" " * package_reader.MAX_FILE_BYTES, "web.package_open_too_large"),
        "unpacks to too much": (packed({"s0.json": bytes(9 << 20)}), "web.package_open_too_large"),
        "size that lies": (_lying(packed({"s0.json": bytes(9 << 20)}), b"s0.json", 1000), "web.package_open_too_large"),
        "damaged": (snapshot[:len(snapshot) // 2], "web.package_open_damaged"),
        "manifest": (packed({**files, "manifest.json": b"{"}), "web.package_open_damaged"),
        "other file": (packed({**listed, name: listed[name] + b" "}), "web.package_open_damaged"),
        "encrypted": (bytes(encrypted), "web.package_open_encrypted"),
        "path": (packed({**files, "../up.json": b"{}"}), "web.package_open_entry"),
        "nested": (packed({**files, "inner.zip": snapshot}), "web.package_open_entry"),
        "newer": (remade(snapshot, lambda manifest, _scans: manifest.update(bundle_version=2)), "web.package_open_newer"),
        "kind": (remade(snapshot, lambda manifest, _scans: manifest.update(kind="later")), "web.package_open_kind"),
        "no scan": (remade(snapshot, empty), "web.package_no_readable_scan"),
        "no kind": (packed({"manifest.json": b"{}"}), "web.package_open_damaged"),
        "table": (b"ssid,bssid\nexample,1", "api.import_rejected"),
        "encoding": (single(snapshot).decode("utf-8").encode("utf-16"), "api.import_rejected"),
        "nothing": (b"", "api.import_rejected"),
    }


def test_each_bad_package_says_its_sentence(lang):
    samples = bad_samples()
    app = create_app(MockScanner())
    before = tree()
    got = page({name: raw for name, (raw, _key) in samples.items()}, """
for (const [name, number] of Object.entries(SAMPLES)) {
  await choose(number, "holiday.zip");
  d.getElementById("import-error").hidden = true;
  await press("import-view", answered);
  out[name] = { error: seen("import-error"), open: open() };
}
""", app=app, budget=120000)
    assert tree() == before
    def sentence(key: str) -> str:
        # A file that is no package at all: why, beside the general sentence.
        return said(lang, key) + (" " + said(lang, "api.import_not_json") if key == "api.import_rejected" else "")
    assert got == {name: {"error": sentence(key), "open": False} for name, (_raw, key) in samples.items()}


def test_what_is_left_out_of_a_package_of_several_is_said(lang):
    session, snapshot = session_raw(), snapshot_raw()

    def unknown(manifest, _scans):
        manifest["items"][1]["kind"] = manifest["items"][2]["kind"] = "later"
        manifest["items"][3]["bundle_version"] = 2
    raw = remade(collection(session, snapshot, snapshot, snapshot), unknown)
    # It says that it is masked, and an address in it is none of those that are made up.
    lie = remade(snapshot, lambda manifest, _scans: manifest.update(masked=True))
    got = page({"several": raw, "lie": lie}, """
for (const [name, number] of Object.entries(SAMPLES)) {
  await choose(number, "a.zip");
  await press("import-view", answered);
  out[name] = shown();
  await back();
}
""")
    assert got["several"]["notes"] == [said(lang, "web.package_records_left_out", count=3, total=4),
                                       said(lang, "web.package_open_kind"), said(lang, "web.package_open_newer")]
    assert [line[1] for line in got["several"]["items"]] == [said(lang, "web.hedy_card_session")]
    assert got["lie"]["notes"] == [said(lang, "web.package_open_damaged")] and got["lie"]["counter"] == "1/4"


def test_names_from_a_package_are_text(monkeypatch):
    name = "<img src=x onerror=alert(1)> \u202e../../etc"

    def renamed(manifest, scans):
        manifest["meta"]["site"]["name"] = name
        manifest["meta"]["area"]["name"] = "a" * 60
        for scan in scans.values():
            scan["networks"][0]["ssid"] = "<b>x</b>"
    got = page({"one": remade(snapshot_raw(), renamed)}, """
await choose(0, "a.zip");
await press("import-view", answered);
out.places = d.getElementById("history-places").textContent;
out.tags = [...d.querySelectorAll("#history-places *")].map((n) => n.tagName);
out.bold = [...d.querySelectorAll("#table b, #panels b")].filter((n) => n.textContent === "x").length;
out.wide = d.documentElement.scrollWidth <= w.innerWidth;
""")
    assert got == {"places": name + " / " + "a" * 60, "tags": ["BDI", "BDI"], "bold": 0, "wide": True}


def test_the_history_page_says_what_it_opens_and_what_its_buttons_do(lang):
    """The sentence under the buttons names both, and the page the copy is on,
    exactly as they are called on the screen."""
    got = render("/history", """
await wait(() => d.querySelector("#history-body h2, #history-body .empty"));
for (const id of ["import-label", "import-note", "import-add", "import-view", "history-intro"]) out[id] = d.getElementById(id).innerText;
out.nav = d.querySelector('#nav a[href="/history"]').innerText;
""")
    assert (got["import-label"], got["import-note"]) == (said(lang, "web.import_label"), said(lang, "web.import_note"))
    assert said(lang, "web.history_intro") in got["history-intro"]
    assert all(got[name] and got[name] in got["import-note"] for name in ("import-add", "import-view", "nav"))


def test_a_link_to_a_package_that_is_gone_says_so(lang):
    got = render("/history#/history/upload%3Apackage%2Fgone%2F0", _STEPS + """
await wait(open);
out.shown = shown();
""")
    assert got["shown"]["failed"] == said(lang, "api.history_not_found") and got["shown"]["counter"] is None


def test_an_ordinary_scan_after_a_package_shows_nothing_of_it():
    raw = json.dumps(records.scan(0, 300).to_record()).encode()
    got = page({"package": session_raw(), "scan": raw}, """
await choose(0, "a.zip");
await press("import-view", answered);
await back();
await choose(1, "b.json");
await settle();
out.note = seen("import-note") === null;
out.add = d.getElementById("import-add").disabled;
await press("import-view", answered);
out.shown = shown();
""")
    assert (got["note"], got["add"]) == (False, False)
    one = got["shown"]
    assert (one["notes"], one["skipped"], one["counter"], one["frame"], one["drawn"]) == ([], [], None, None, 4)


def test_an_imported_package_is_in_the_list_and_opens_from_there(lang):
    """One record: it is opened, and the second time the same one is. Several:
    they are in the list. Then a page loaded anew shows them all."""
    session, snapshot = session_raw(), snapshot_raw()
    other = remade(snapshot, lambda manifest, _scans: manifest["meta"]["area"].update(name="Sample Area B"))
    several = remade(collection(session, other, other),
                     lambda manifest, _scans: manifest["items"][2].update(kind="later"))
    app = create_app(MockScanner())
    got = page({"one": snapshot, "several": several, "masked": remade(snapshot, masked)}, """
const heads = () => [...d.querySelectorAll("#history-body h2")].map((h) => h.innerText);
for (const time of ["first", "second"]) {
  await choose(SAMPLES.one, "a.json");
  await press("import-add", answered);
  out[time] = { ...shown(), address: w.location.hash };
  await back();
  await settle();
  out[time + "-focus"] = d.activeElement.dataset.ref || null;
}
await choose(SAMPLES.several, "b.zip");
await press("import-add", () => rows("history-packages-table").length === 3);
out.open = open();
out.heads = heads();
out.rows = rows("history-packages-table");
out.notes = [...d.querySelectorAll("#import-package-notes p")].map((p) => p.innerText);
out.focus = d.activeElement.dataset.ref;
await choose(SAMPLES.masked, "c.zip");
out.cleared = d.getElementById("import-package-notes").textContent;
await press("import-add", answered);
out.refused = seen("import-error");
await press("import-view", open);
out.looked = shown().notes;
""", app=app)
    kinds = {kind: said(lang, f"web.hedy_card_{kind}") for kind in ("session", "snapshot")}
    imported = said(lang, "web.history_source_imported")
    first, second = got["first"], got["second"]
    assert first == second and first["title"] == clock(records.at(0))
    assert (first["crumb"], first["counter"], first["drawn"], first["places"]) == (
        imported, "1/4", 4, "Sample Site / Sample Area A")
    of = said(lang, "web.history_record_subtitle", source=kinds["snapshot"], networks=said(lang, "web.count_scans", count=4))
    assert first["subtitle"] == said(lang, "web.history_record_subtitle", source=imported, networks=of)
    assert got["first-focus"] == got["second-focus"] and got["first-focus"].startswith("package:")
    assert got["open"] is False and got["heads"][-1] == imported and len(got["heads"]) == 3
    assert sorted((row[0].partition("\n")[2], row[1]) for row in got["rows"]) == sorted([
        ("", kinds["session"]), ("Sample Site / Sample Area A", kinds["snapshot"]),
        ("Sample Site / Sample Area B", kinds["snapshot"])])
    assert got["notes"] == [said(lang, "web.package_records_left_out", count=1, total=3),
                            said(lang, "web.package_open_kind")] and got["cleared"] == ""
    assert got["focus"].startswith("package:") and got["focus"] != got["first-focus"]
    assert got["refused"] == said(lang, "web.package_masked") == got["looked"][0]

    ref = got["focus"].replace(":", "%3A")
    again = render(f"/history#/history/{ref}", _STEPS + """
await wait(() => seen("scrub-counter"));
out.shown = shown();
await back();
out.rows = rows("history-packages-table").length;
""")
    assert again["rows"] == 3 and again["shown"]["counter"] == "1/6" and again["shown"]["crumb"] == imported
    assert again["shown"]["notes"] == [said(lang, "web.package_scans_left_out", count=1, total=6)]


def test_no_room_for_more_is_said_and_a_look_is_not_refused(lang, monkeypatch):
    monkeypatch.setattr(package_store, "MAX_RECORDS", 1)
    got = page({"one": snapshot_raw(), "two": session_raw()}, """
await choose(0, "a.zip");
await press("import-add", open);
await back();
await choose(1, "b.zip");
await press("import-add", answered);
out.refused = seen("import-error");
out.open = open();
out.rows = rows("history-packages-table").length;
await press("import-view", open);
out.looked = seen("scrub-counter");
await back();
await choose(0, "a.zip");
await press("import-add", open);
out.again = seen("scrub-counter");
""")
    assert got == {"refused": said(lang, "web.package_store_full"), "open": False, "rows": 1, "looked": "1/6", "again": "1/4"}


def test_a_stored_record_that_cannot_be_read_has_its_sentence(lang):
    from glimta.core.package_items import opened
    from glimta.core.package_reader import read_package
    from glimta.core.package_store import PACKAGE_META_NAME, PackageStore
    ((ref, _new),) = PackageStore().store(opened(read_package(snapshot_raw())).items)
    (records.scans_root() / "imported" / ref.partition(":")[2] / PACKAGE_META_NAME).write_text("{", encoding="utf-8")
    got = render("/history", _STEPS + """
out.rows = rows("history-packages-table");
out.buttons = d.querySelectorAll("#history-packages-table button").length;
""")
    assert got == {"rows": [[said(lang, "web.record_not_json"), "", "", "", ""]], "buttons": 0}


#: What the list of imported records looks like, and the question at a row or
#: under an open record.
_REMOVING = """
const list = () => [...d.querySelectorAll("#history-packages-table tbody tr")].map((tr) => ({
  asks: tr.className === "confirm-delete", text: tr.cells[0].innerText, buttons: [...tr.querySelectorAll("button")].map((b) => b.innerText) }));
const button = (row, n) => d.querySelectorAll("#history-packages-table tbody tr")[row].querySelectorAll("button")[n];
const wide = () => d.documentElement.scrollWidth;
"""


def _stored(*packages: bytes) -> list[str]:
    from glimta.core.package_items import opened
    from glimta.core.package_reader import read_package
    return [ref for raw in packages for ref, _new in package_store.PackageStore().store(opened(read_package(raw)).items)]


def _imported() -> list[str]:
    return sorted("package:" + path.name for path in (records.scans_root() / "imported").iterdir())


@pytest.mark.parametrize("width", [1400, 390])
def test_an_imported_record_is_removed_from_the_list_after_a_question(lang, width):
    records.session()  # of this computer: nothing to remove there
    snapshot = snapshot_raw()
    other = remade(snapshot, lambda manifest, _scans: manifest["meta"]["area"].update(name="Sample Area B"))
    refs = _stored(snapshot, other)
    app = create_app(MockScanner())
    got = render("/history", _STEPS + _REMOVING + """
const before = wide();
out.before = list();
out.elsewhere = [...d.querySelectorAll("#history-sessions-table button")].map((b) => b.innerText);
out.asked = button(0, 0).dataset.ref;
button(0, 1).click();
out.question = list();
out.focus = d.activeElement.innerText;
out.wide = [before, wide()];
d.activeElement.click();
out.kept = list();
out.back = d.activeElement.dataset.ref;
button(0, 1).click();
button(0, 0).click();
await wait(() => list().length === 1 && d.activeElement.id === "history-packages-title");
out.after = list();
out.error = seen("history-remove-error");
button(0, 1).click();
button(0, 0).click();
await wait(() => d.querySelector("#history-sessions-title") && !d.querySelector("#history-packages-title"));
out.none = d.activeElement.id;
""", app=app, width=width)
    remove, keep, open_ = said(lang, "web.license_remove"), said(lang, "web.walktest_keep"), said(lang, "web.open")
    assert [(row["asks"], row["buttons"]) for row in got["before"]] == [(False, [open_, remove])] * 2
    assert got["elsewhere"] == [open_]
    question = {"asks": True, "text": said(lang, "web.package_remove_confirm"), "buttons": [remove, keep]}
    assert got["question"] == [question, got["before"][1]] and got["focus"] == keep
    assert got["wide"][0] == got["wide"][1]
    assert got["kept"] == got["before"] and got["back"] == got["asked"] and got["asked"] in refs
    assert got["after"] == [got["before"][1]] and got["error"] is None
    assert got["none"] == "history-sessions-title" and _imported() == []
    assert (records.scans_root() / records.SESSION).is_dir()


def test_an_open_imported_record_is_removed_from_its_page(lang):
    session, snapshot = session_raw(), snapshot_raw()
    first, second = _stored(snapshot, session)
    got = page({"session": session}, _REMOVING + f"""
const FIRST = {json.dumps(first)}, SECOND = {json.dumps(second)};
""" + """
d.querySelector(`#history-packages-table button[data-ref="${FIRST}"]`).click();
await wait(() => seen("scrub-counter")); await settle();
out.button = seen("history-remove");
d.getElementById("history-remove").click();
out.question = seen("history-remove-confirm");
out.hidden = seen("history-remove");
out.focus = d.activeElement.innerText;
d.activeElement.click();
out.kept = [seen("history-remove-confirm"), d.activeElement.id];
d.getElementById("history-remove").click();
d.querySelector("#history-remove-confirm button.danger").click();
await wait(() => !open() && d.activeElement.id === "history-packages-title");
out.list = list().length;
out.address = w.location.hash;
// Back to the address it had: it is gone, and that is said; nothing to remove there.
w.history.back();
await wait(open);
out.gone = shown().failed;
out.goneButton = seen("history-remove");
await back();
// A session of this computer, and a package that is only looked at, have no such button.
d.querySelector("#history-sessions-table button").click();
await wait(open); await settle();
out.session = seen("history-remove");
await back();
await choose(0, "a.zip");
await press("import-view", open);
out.looked = seen("history-remove");
await back();
// Removed elsewhere in the meantime: the list is true, and why is said.
button(0, 1).click();
await w.fetch("/api/history/record?ref=" + encodeURIComponent(SECOND), { method: "DELETE" });
button(0, 0).click();
await wait(() => seen("history-remove-error"));
out.twice = seen("history-remove-error");
out.left = d.querySelector("#history-packages-table") === null;
""", app=create_app(MockScanner()))
    remove, keep = said(lang, "web.license_remove"), said(lang, "web.walktest_keep")
    assert (got["button"], got["hidden"], got["focus"]) == (remove, None, keep)
    assert got["question"].startswith(said(lang, "web.package_remove_confirm"))
    assert got["kept"] == [None, "history-remove"]
    assert (got["list"], got["address"]) == (1, "") and _imported() == []
    assert (got["gone"], got["goneButton"]) == (said(lang, "api.history_not_found"), None)
    assert got["session"] is got["looked"] is None
    assert got["twice"] == said(lang, "api.history_not_found") and got["left"] is True
