"""A card's own retry counter (Link.retry_counter): shown, stored, read back
and sent under its own name, and never taken for the connection's own
retries. Linux's scanner gives none, and then nothing of it is anywhere."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta import cli, i18n
from glimta.core.anonymise import anonymise
from glimta.core.hedy_payload import build_scan_payload, build_walktest_payload, check_payload
from glimta.core.models.link import Link
from glimta.core.models.vocabulary import RETRY_COUNTER_BASES, RETRY_COUNTER_CARD_PHY_TOTAL
from glimta.core.scanner.mock import MockScanner
from glimta.core.walktest_report import area_report, card_retries, reliability
from glimta.core.walktests import append_walk_sample, build_walk_sample, read_walk_samples
from glimta.web.app import LinkService, build_walktest_sample_factory, create_app, link_payload
from multi_link import BSSIDS, PLAIN, link, plain_link, scan, station
from test_scanner_without_text import Textless
from test_web_api import _full_page_js

NOTE = "Counted by the card for everything it sends on this band, not only for this connection."
BASIS = RETRY_COUNTER_CARD_PHY_TOTAL


@pytest.fixture(autouse=True)
def english(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    i18n.use("en")


def counted(value, read=None, **fields) -> Link:
    return replace(read or plain_link(), retry_counter=value, retry_counter_basis=BASIS, **fields)


def walk(*reads, retries=None, step_s=30):
    out = []
    for at, read in enumerate(reads):
        entry = replace(station(read.key), tx_retries=retries)
        minute, second = divmod(at * step_s, 60)
        out.append(build_walk_sample(read, [entry] if read.connected else [],
                                     f"2026-01-02T10:{minute:02d}:{second:02d}.000+00:00"))
    return out


# --- the model -------------------------------------------------------------------


def test_the_basis_is_one_word_and_goes_with_the_counter():
    assert RETRY_COUNTER_BASES == ("card_phy_total",)
    assert Link(connected=True, retry_counter_basis=BASIS).retry_counter_basis is None
    assert counted(0).to_dict()["retry_counter"] == 0 and counted(0).to_dict()["retry_counter_basis"] == BASIS


def test_linux_gives_none_and_nothing_of_it_is_anywhere():
    scanner = MockScanner()
    with TestClient(create_app(MockScanner())) as client:
        client.get("/api/scan")
        read = client.get("/api/link").json()
        assert read["connected"] and "retry_counter" not in json.dumps([read, client.get("/api/anonymised").json()])
    _, sample = build_walktest_sample_factory(type("S", (), {"scanner": scanner})(), None)
    taken = sample()
    assert taken.retry_counter is taken.retry_counter_basis is None and "retry_counter" not in taken.to_dict()
    assert "card_retries" not in area_report([taken, taken])
    assert "Card retries" not in cli.render_link(scanner.link())


# --- Live and the command line -----------------------------------------------------


def live(read: Link) -> list:
    return _full_page_js(
        "LINK = " + json.dumps(link_payload(read, LinkService(MockScanner()))) + "; renderLink();",
        "[...el('link-fields').querySelectorAll('dt')].filter((dt) => dt.textContent === 'Card retries')"
        ".map((dt) => [dt.nextElementSibling.textContent, dt.nextElementSibling.title])", 1200)


@pytest.mark.parametrize("value", [0, 1234])
def test_live_and_the_command_line_show_the_counter_with_its_note(value):
    assert live(counted(value)) == [[str(value), NOTE]]
    line = next(line for line in cli.render_link(counted(value)).splitlines() if line.startswith("Card retries"))
    assert line.split()[-1] == str(value)


def test_live_has_no_such_row_without_the_counter():
    assert live(plain_link()) == []


# --- the walk test -----------------------------------------------------------------


def test_the_counter_is_stored_and_read_back(tmp_path):
    samples = walk(counted(7), plain_link(), counted(9), Link())
    for sample in samples:
        append_walk_sample(tmp_path, sample)
    lines = [json.loads(line) for line in (tmp_path / "samples.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(line.get("retry_counter"), line.get("retry_counter_basis")) for line in lines] == [
        (7, BASIS), (None, None), (9, BASIS), (None, None)]
    assert ["retry_counter" in line for line in lines] == [True, False, True, False]
    assert list(read_walk_samples(tmp_path).samples) == samples


def test_a_sample_whose_station_entry_is_missing_keeps_the_cards_counter():
    assert build_walk_sample(counted(7), []).retry_counter == 7


@pytest.mark.parametrize("values, delta, per_min, measured", [
    ((100, 110, 130), 30, 30.0, 60.0),
    ((100, 110, 5, 20), 25, 25.0, 60.0),   # it began again: the fall is skipped, never negative
    ((5, 5), 0, 0.0, 30.0),
    ((100, 3), None, None, 0.0),
    ((100,), None, None, 0.0),
    ((100, None, 130), 30, 30.0, 60.0),    # a reading without it in between
])
def test_the_differences(values, delta, per_min, measured):
    reads = [plain_link() if v is None else counted(v) for v in values]
    assert card_retries(walk(*reads)) == {"delta": delta, "per_min": per_min, "measured_s": measured, "basis": BASIS}


def test_the_counter_is_the_bands_and_the_cards():
    """Another band is another counter, an unknown one says nothing; another
    access point on the same band, or a time without a connection, is not."""
    on_24 = plain_link(BSSIDS[0], 2412)
    assert card_retries(walk(counted(10), counted(500, on_24), counted(505, on_24)))["delta"] == 5
    unknown = replace(plain_link(), freq_mhz=None)
    assert card_retries(walk(counted(10, unknown), counted(20, unknown)))["delta"] is None
    assert card_retries(walk(counted(10), counted(14, plain_link(PLAIN[:-2] + "99", 5500))))["delta"] == 4
    assert card_retries(walk(counted(10), Link(), counted(14)))["delta"] == 4
    first, second = walk(counted(10), counted(14))
    assert card_retries([first, replace(second, retry_counter_basis="another")])["delta"] is None


def test_nobody_reads_it_as_the_connections_own_retries():
    samples = walk(counted(100), counted(900))
    assert reliability(samples)["tx_retries_delta"] is None and reliability(samples)["tx_retries_per_min"] is None
    both = walk(counted(100), counted(900), retries=3)
    assert reliability(both)["tx_retries_delta"] == 0 and card_retries(both)["delta"] == 800
    assert card_retries(walk(plain_link(), plain_link(), retries=3)) is None


def end_table(*areas, width=1400, lang="en") -> dict:
    body = {"walktest_id": "2026-01-02_10-00-00", "site_id": "default", "status": "done", "abort_reason": None,
            "environment_scan": True, "planned_areas": [f"a{i}" for i in range(len(areas) + 1)],
            "areas": [{"area_id": f"a{i}", "area_name": f"A{i}", "status": "done", "incomplete": False,
                       "sample_count": len(samples), "scan_error": None, "truncated": False,
                       "report": area_report(samples, scan())} for i, samples in enumerate(areas)]
            + [{"area_id": f"a{len(areas)}", "area_name": "Z", "status": None, "incomplete": False}]}
    return _full_page_js(
        f"const BODY = {json.dumps(body)}; for (const id of ['link', 'walktests']) if (el(id)) el(id).hidden = false;"
        "showWalktestScreen('end'); renderWalktestEnd(BODY); fitTables();"
        "const TABLE = el('walktests-end-table'), PAGE = document.documentElement;"
        "const SIZES = { page: [PAGE.scrollWidth, PAGE.clientWidth], box: [TABLE.parentElement.scrollWidth, TABLE.parentElement.clientWidth] };"
        "renderWalktestArea(BODY, 'a0');",
        "(() => { const head = [...document.querySelectorAll('#walktests-end-table thead th')], rows = [...document.querySelectorAll('#walktests-end-table tbody tr')];"
        "  const at = head.findIndex((th) => th.title);"
        "  return { ...SIZES, heads: head.map((th) => th.textContent), at, title: at < 0 ? null : head[at].title,"
        "    cells: at < 0 ? null : rows.slice(0, -1).map((tr) => tr.children[at].textContent),"
        "    wide: rows.map((tr) => [...tr.children].reduce((n, td) => n + td.colSpan, 0)),"
        "    fields: [...el('walktests-fields-reliability').querySelectorAll('dt')].map((dt) => [dt.textContent, dt.nextElementSibling.textContent, dt.nextElementSibling.title]) }; })()",
        width, lang=lang)


def test_the_table_has_the_column_where_a_sample_has_the_counter():
    shown = end_table(walk(counted(100), counted(130)), walk(plain_link(), plain_link()))
    assert shown["heads"][shown["at"]] == "Card retries / min" and shown["heads"][shown["at"] - 1] == "Retries / min"
    assert shown["title"] == NOTE and shown["cells"] == ["60", "-"]
    assert shown["wide"] == [len(shown["heads"])] * 3
    assert shown["fields"][0][:2] == ["TX retries", "-"]
    assert shown["fields"][1] == ["Card retries", "+30 · 60 / min", NOTE]


@pytest.mark.parametrize("width", [1100, 700, 400])
@pytest.mark.parametrize("lang", ["en", "de", "sv", "tr"])
def test_the_column_never_makes_the_page_wider_than_the_window(lang, width):
    shown = end_table(walk(counted(100), counted(130)), width=width, lang=lang)
    assert shown["title"] == i18n.Translator(lang)("link.card_retries_note")
    assert shown["box"][1] > 0, "the table is not on the screen"
    assert shown["page"][0] <= shown["page"][1], shown["page"]
    if width == 1100:  # narrower than this the table scrolls in its box without the column too
        assert shown["box"][0] <= shown["box"][1], shown["box"]


def test_the_table_is_what_it_was_without_the_counter():
    shown = end_table(walk(plain_link(), plain_link(), retries=2))
    assert shown["at"] == -1 and "Card retries / min" not in shown["heads"]
    assert shown["wide"] == [len(shown["heads"])] * 2
    assert [name for name, _, _ in shown["fields"]] == ["TX retries", "TX failed", "Beacon loss"]


# --- what is sent -------------------------------------------------------------------


def test_the_link_block_has_the_counter_with_its_basis():
    payload, mapping = build_scan_payload(scan(), link=counted(41))
    assert (payload["link"]["retry_counter"], payload["link"]["retry_counter_basis"]) == (41, "card_phy_total")
    without, _ = build_scan_payload(scan(), link=plain_link())
    assert set(payload["link"]) - set(without["link"]) == {"retry_counter", "retry_counter_basis"}
    assert payload["findings"] == without["findings"], "a rule read the counter"
    mapping.new_area_token("card_phy_total")   # a user's name that is the word itself
    check_payload(payload, mapping)
    assert anonymise(scan(), link=counted(41))[0]["link"]["retry_counter"] == 41


def test_a_walk_tests_block_is_the_same_with_and_without_it():
    """The sums of retries are not sent, and neither is this one."""
    with_it, _ = build_walktest_payload({"a": area_report(walk(counted(1), counted(900)), scan())})
    without, _ = build_walktest_payload({"a": area_report(walk(plain_link(), plain_link()), scan())})
    assert with_it == without


def test_no_rule_and_no_reliability_code_names_the_counter():
    core = Path(cli.__file__).parent / "core"
    for path in [*(core / "rules").glob("*.py"), core / "session_summary.py"]:
        assert not re.search(r"retry_counter|card_retries", path.read_text(encoding="utf-8")), path.name


# --- a scanner that supplies it, through the application -----------------------------


class Counting(Textless):
    value = 10

    def read_link(self, interface):
        self.value += 5
        return replace(super().read_link(interface), retry_counter=self.value, retry_counter_basis=BASIS)


def test_through_the_application():
    with TestClient(create_app(Counting())) as client:
        assert client.get("/api/link").json()["retry_counter"] == 15
        client.get("/api/scan")
        assert client.get("/api/anonymised").json()["link"]["retry_counter_basis"] == BASIS
    _, sample = build_walktest_sample_factory(type("S", (), {"scanner": Counting()})(), None)
    first, second = sample(), sample()
    assert (first.retry_counter, second.retry_counter) == (15, 20)
