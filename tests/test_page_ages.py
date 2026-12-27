"""The "Last heard" column of the networks table, the mark on an old entry and
the note above a scan whose entries are mostly old: what the server says about
them (GET /api/scan and /api/history/scan, `ages`), and what the page draws -
live, in an opened History scan and in a card of the AI analysis page. The
page runs in a headless browser (test_page_pins.render)."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from glimta.core.models import ScanResult
from glimta.core.models.network import Network
from glimta.core.scan_age import OLD_AFTER_S
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app, scan_payload

from test_page_pins import render

NOTE = ("Most of these networks were last heard more than 15 s before this scan was read. "
        "The card may not have scanned. Rescan to try again.")
#: The same where the page offers no rescan.
NOTE_NO_RESCAN = NOTE.removesuffix(" Rescan to try again.")
SCANNED_AT = "2026-01-01T12:00:00+00:00"


def net(n: int, age_s: float | None, associated: bool = False) -> Network:
    return Network(bssid=f"02:00:00:00:00:{n:02x}", ssid=f"net-{n}", hidden=False, freq_mhz=2412, band="2.4",
                   channel=1, signal_dbm=-40.0 - n, age_s=age_s, associated=associated)


def scan_of(networks: list[Network]) -> ScanResult:
    return ScanResult(networks=list(networks), interface="wlan0", source="mock:ages", scanned_at=SCANNED_AT)


#: Young, exactly the threshold, old, old by the minute, unknown, and the
#: connected network with an old entry: two of four judged ages are old.
MIXED = [net(1, 3.9), net(2, 15.0), net(3, 45.2), net(4, 150.0), net(5, None), net(6, 90.0, associated=True)]
#: Three of four judged ages are old.
MOSTLY_OLD = [net(1, 3.9), net(2, 16.0), net(3, 45.2), net(4, 150.0), net(5, None), net(6, 90.0, associated=True)]


class Aged(MockScanner):
    """The mock, answering with the networks it was given."""

    def __init__(self, networks: list[Network]) -> None:
        super().__init__()
        self._networks = networks

    def scan(self, requested=None) -> ScanResult:
        return scan_of([Network.from_dict(n.to_dict()) for n in self._networks])


# --- what the server says --------------------------------------------------------


def test_the_scan_answer_carries_the_written_ages_beside_the_record():
    with TestClient(create_app(Aged(MIXED))) as client:
        body = client.get("/api/scan").json()
    ages = {n["bssid"]: entry for n, entry in zip(body["networks"], body["ages"]["entries"], strict=True)}
    assert [ages[n.bssid] for n in MIXED] == [
        {"unit": "seconds", "count": 3, "old": False},
        {"unit": "seconds", "count": 15, "old": False},
        {"unit": "seconds", "count": 45, "old": True},
        {"unit": "minutes", "count": 2, "old": True},
        None,
        {"unit": "minutes", "count": 1, "old": False},  # the connected one
    ]
    assert body["ages"]["mostly_old"] is False
    assert body["ages"]["old_after"] == {"unit": "seconds", "count": OLD_AFTER_S}


def test_the_record_in_the_scan_answer_and_the_json_export_gain_nothing():
    with TestClient(create_app(Aged(MOSTLY_OLD))) as client:
        body = client.get("/api/scan").json()
        exported = json.loads(client.get("/api/export.json").text)
    record = scan_of(MOSTLY_OLD).to_dict()
    assert set(body) - set(record) == {"ages", "elements", "spectrum"}
    assert set(exported) == set(record)
    assert {frozenset(n) for n in body["networks"]} == {frozenset(n) for n in record["networks"]}
    assert exported["networks"] == body["networks"]


def test_an_opened_scan_is_judged_by_its_own_ages():
    with TestClient(create_app(MockScanner())) as client:
        ref = client.post("/api/history/import?mode=view", content=json.dumps(scan_of(MOSTLY_OLD).to_dict())).json()["ref"]
        body = client.get("/api/history/scan", params={"ref": ref}).json()
    assert body["scan"]["ages"] == scan_payload(scan_of(MOSTLY_OLD))["ages"]
    assert body["scan"]["ages"]["mostly_old"] is True


# --- what the page draws ------------------------------------------------------------

# table: its rows as { ssid: [the age cell's own text, the tag's word or null] },
# and whatever of the failed scan's dimming is on them.
_READ = """
    const heads = (table) => [...table.querySelectorAll("thead th")].map((th) => th.firstChild.textContent);
    const at = (table) => heads(table).indexOf("Last heard");
    const rows = (table) => [...table.querySelectorAll("tbody tr")].map((tr) => {
      const cell = tr.children[at(table)], tag = cell.querySelector(".tag");
      return [tr.dataset.bssid.slice(-2), cell.firstChild.textContent, tag ? tag.textContent : null];
    });
    const dimmed = (table) => [table, ...table.querySelectorAll("*")].filter((node) =>
      node.classList.contains("stale") || w.getComputedStyle(node).opacity !== "1").length;
    const note = d.getElementById("scan-age-note"), table = d.getElementById("table");
"""

_MIXED_ROWS = [["01", "3 s", None], ["02", "15 s", None], ["03", "45 s", "old"], ["04", "2 min", "old"],
               ["05", "-", None], ["06", "1 min", None]]


def test_the_table_shows_each_age_after_the_signal_and_marks_the_old_entries_with_a_word():
    out = render("/", _READ + """
    await wait(() => table.querySelector("tbody tr"));
    out.heads = heads(table); out.rows = rows(table); out.dimmed = dimmed(table);
    out.none = [...table.querySelectorAll("tbody tr")].map((tr) => tr.children[at(table)].classList.contains("none"));
    out.note = note.hidden;
    out.stale = d.getElementById("stale").hidden;
""", app=create_app(Aged(MIXED)))
    assert out["heads"][out["heads"].index("Signal") + 1] == "Last heard"
    assert out["rows"] == _MIXED_ROWS
    assert out["none"] == [False, False, False, False, True, False]
    assert out["note"] is True                          # half of the judged ages is not most
    assert out["dimmed"] == 0 and out["stale"] is True  # that is what a failed scan looks like


def test_the_age_column_sorts_both_ways_with_the_unknown_last():
    out = render("/", _READ + """
    await wait(() => table.querySelector("tbody tr"));
    const click = () => table.querySelectorAll("thead th")[at(table)].click();
    click(); out.up = rows(table).map((r) => r[0]);
    click(); out.down = rows(table).map((r) => r[0]);
""", app=create_app(Aged(MIXED)))
    assert out["up"] == ["01", "02", "03", "06", "04", "05"]
    assert out["down"] == ["04", "06", "03", "02", "01", "05"]


def test_a_mostly_old_scan_has_a_note_above_its_table_and_keeps_every_row():
    out = render("/", _READ + """
    await wait(() => table.querySelector("tbody tr"));
    out.note = [note.hidden, note.textContent, w.getComputedStyle(note).display];
    out.rescan = d.getElementById("rescan").checkVisibility();
    out.above = Boolean(note.compareDocumentPosition(table) & w.Node.DOCUMENT_POSITION_FOLLOWING)
      && note.getBoundingClientRect().bottom <= table.getBoundingClientRect().top;
    out.rows = rows(table).length; out.dimmed = dimmed(table);
    out.text = table.querySelectorAll("tbody tr")[2].children[at(table)].textContent;
    // the verdict is the scan's, not the filter's
    d.querySelector('.filter[data-band="5"]').click();
    out.filtered = [rows(table).length, note.hidden];
""", app=create_app(Aged(MOSTLY_OLD)))
    assert out["note"] == [False, NOTE, "block"] and out["rescan"] is True
    assert out["above"] is True
    assert out["rows"] == len(MOSTLY_OLD) and out["dimmed"] == 0
    assert out["text"] == "45 s old"
    assert out["filtered"] == [0, False]


@pytest.mark.parametrize("networks", [
    [net(1, 45.0), net(2, 45.0)],                                   # two entries say too little
    [net(1, 45.0), net(2, 45.0), net(3, 45.0, associated=True)],     # nor is the connected one the third
    [net(1, None), net(2, None), net(3, None)],
], ids=["two", "two and the connected one", "unknown"])
def test_no_note_where_there_is_too_little_to_judge(networks):
    out = render("/", _READ + """
    await wait(() => table.querySelector("tbody tr"));
    out.note = [note.hidden, note.textContent];
""", app=create_app(Aged(networks)))
    assert out["note"] == [True, ""]


def test_the_note_goes_with_the_scan_that_had_it():
    scanner = Aged(MOSTLY_OLD)
    app = create_app(scanner)

    @app.post("/test-heard-again")
    def heard_again() -> dict:
        scanner._networks = [net(n, 1.0) for n in range(1, 5)]
        return {}

    out = render("/", _READ + """
    await wait(() => table.querySelector("tbody tr"));
    out.before = note.hidden;
    await w.fetch("/test-heard-again", { method: "POST" });
    d.getElementById("rescan").click();
    await wait(() => table.querySelectorAll("tbody tr").length === 4);
    out.after = [note.hidden, rows(table)[3]];
""", app=app)
    assert out["before"] is False
    assert out["after"] == [True, ["04", "1 s", None]]


_OPEN = """
    await wait(() => d.getElementById("history-body"));
    out.atFirst = note.hidden;
    const ref = async (record) => (await (await w.fetch("/api/history/import?mode=view",
      { method: "POST", body: JSON.stringify(record) })).json()).ref;
"""


def test_an_opened_history_scan_shows_its_own_ages_and_a_note_that_does_not_say_rescan():
    aged = json.dumps(scan_of(MOSTLY_OLD).to_dict())
    bare = json.dumps(scan_of([net(n, None) for n in range(1, 5)]).to_dict())
    out = render("/history", _READ + _OPEN + f"""
    await w.openHistoryScan(await ref({aged}));
    out.aged = [rows(table), note.hidden, note.textContent, dimmed(table)];
    out.rescan = d.getElementById("rescan").checkVisibility();
    await w.openHistoryScan(await ref({bare}));
    out.bare = [rows(table), note.hidden];
    await w.openHistoryScan(await ref({aged}));
    w.showHistoryList();
    out.list = note.hidden;
""")
    assert out["atFirst"] is True
    assert out["aged"] == [[["01", "3 s", None], ["02", "16 s", "old"], *_MIXED_ROWS[2:]], False, NOTE_NO_RESCAN, 0]
    assert out["rescan"] is False
    assert "age_s" not in bare
    assert out["bare"] == [[[f"{n:02x}", "-", None] for n in range(1, 5)], True]
    assert out["list"] is True


def test_a_card_of_the_ai_analysis_page_shows_the_same_column_and_mark_and_a_note_that_does_not_say_rescan():
    out = render("/", _READ + """
    const box = d.createElement("div"); box.className = "panel hedy-card"; d.body.appendChild(box);
    w.hedyDrawScan(box, await (await w.fetch("/api/scan")).json());
    const drawn = box.querySelector("table"), above = box.querySelector(".stale-note");
    out.rows = rows(drawn); out.dimmed = dimmed(drawn);
    const cell = drawn.querySelectorAll("tbody tr")[2].children[at(drawn)], words = d.createRange();
    words.selectNodeContents(cell.firstChild);
    out.gap = cell.querySelector(".tag").getBoundingClientRect().left - words.getBoundingClientRect().right;
    out.note = [above.hidden, above.textContent, Boolean(above.compareDocumentPosition(drawn) & w.Node.DOCUMENT_POSITION_FOLLOWING)];
""", app=create_app(Aged(MOSTLY_OLD)))
    assert out["rows"] == [["01", "3 s", None], ["02", "16 s", "old"], *_MIXED_ROWS[2:]]
    assert out["note"] == [False, NOTE_NO_RESCAN, True] and out["dimmed"] == 0
    assert out["gap"] > 2  # the word does not touch the number, though a card's tag has no margin


def test_a_failed_scan_still_dims_the_table_and_an_old_entry_does_not():
    """Two meanings, two looks: the dimming says that the scan just asked for
    did not run (markStale)."""
    out = render("/", _READ + """
    await wait(() => table.querySelector("tbody tr"));
    out.before = table.classList.contains("stale");
    w.showError("no");
    out.after = table.classList.contains("stale");
    out.note = note.hidden;
""", app=create_app(Aged(MOSTLY_OLD)))
    assert out == {"before": False, "after": True, "note": False}
