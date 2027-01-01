"""A multi-link connection on the page and on the command line: its links, the
address of the whole under its own label, and the note. An ordinary one shows
what it always did. The page runs whole, with its own English text."""

from __future__ import annotations

import json

import pytest

from glimta import cli, i18n
from glimta.core.models.link import Link, LinkPart
from glimta.core.scanner.mock import MockScanner
from glimta.core.walktest_report import area_report
from glimta.core.walktests import build_walk_sample
from glimta.web.app import LinkService, connection_record, link_payload
from multi_link import BSSIDS, MLD, OTHER_BSSIDS, OTHER_MLD, PLAIN, link, parts, plain_link, scan, station
from test_web_api import _full_page_js, _messages

NOTE = ("This connection uses several links. The system does not say which one the signal and the rates "
        "belong to.")
ROWS = [
    f"Link 0: 2.4 GHz, channel 1, {BSSIDS[0]}",
    f"Link 1: 5 GHz, channel 100, {BSSIDS[1]}",
    f"Link 2: 6 GHz, channel 69, {BSSIDS[2]}",
]


@pytest.fixture(autouse=True)
def english():
    i18n.use("en")


def clean(shown) -> None:
    text = json.dumps(shown, ensure_ascii=False).replace(": null", "")
    assert "null" not in text and "undefined" not in text and "NaN" not in text


# --- the panel ------------------------------------------------------------------------


def panel(read: Link, lang: str = "en") -> dict:
    payload = link_payload(read, LinkService(MockScanner()))
    shown = _full_page_js(
        "LINK = " + json.dumps(payload) + "; renderLink();",
        "{ status: el('link-status').textContent,"
        "  rows: [...el('link-fields').querySelectorAll('dt')].map((dt) => [dt.textContent,"
        "    dt.nextElementSibling.children.length ? [...dt.nextElementSibling.children].map((n) => n.textContent)"
        "    : dt.nextElementSibling.textContent]),"
        "  notes: [...el('link-notes').querySelectorAll('p')].map((p) => p.textContent) }", 1400, lang=lang)
    clean(shown)
    return {**shown, "labels": [label for label, _ in shown["rows"]], "rows": dict(shown["rows"])}


def test_the_panel_lists_the_links_and_says_what_is_not_known():
    shown = panel(link())
    assert shown["status"] == "example-1"
    assert shown["labels"][:5] == ["SSID", "BSSID", "Links", "Multi-link address", "Interface"]
    assert shown["rows"]["Links"] == ROWS and shown["rows"]["Multi-link address"] == MLD
    assert [shown["rows"][label] for label in ("BSSID", "Band", "Channel", "Frequency")] == ["-"] * 4
    assert shown["rows"]["Signal"] == "-69 dBm" and shown["notes"] == [NOTE]
    assert [label for label, value in shown["rows"].items() if value == MLD] == ["Multi-link address"]


def test_one_link_is_shown_with_its_band_and_no_note():
    shown = panel(link(links=parts(only=[1])))
    assert shown["status"] == f"example-1 | {BSSIDS[1]}" and shown["notes"] == []
    assert shown["rows"]["Links"] == ROWS[1:2] and shown["rows"]["Multi-link address"] == MLD
    assert (shown["rows"]["BSSID"], shown["rows"]["Band"], shown["rows"]["Channel"]) == (BSSIDS[1], "5 GHz", "100")


def test_a_link_without_an_id_or_a_frequency_has_the_unknown_sign():
    shown = panel(link(links=(LinkPart(BSSIDS[0]), LinkPart(BSSIDS[1], 1, 5500))))
    assert shown["rows"]["Links"] == [f"Link -: -, channel -, {BSSIDS[0]}", ROWS[1]]


def test_a_link_without_an_address_has_the_unknown_sign():
    read = link(links=(LinkPart(None, 0, 2412), *parts(only=[1])))
    shown = panel(read)
    assert shown["rows"]["Links"] == ["Link 0: 2.4 GHz, channel 1, -", ROWS[1]]
    assert "Link 0: 2.4 GHz, channel 1, -" in cli.render_link(read)
    # The one link there is, and its address not known.
    alone = panel(link(links=(LinkPart(None, 1, 5500),)))
    assert alone["rows"]["Links"] == "Link 1: 5 GHz, channel 100, -" or alone["rows"]["Links"] == [
        "Link 1: 5 GHz, channel 100, -"]
    assert (alone["rows"]["BSSID"], alone["rows"]["Band"], alone["rows"]["Channel"]) == ("-", "5 GHz", "100")


def test_a_connection_that_names_no_link_says_so():
    shown = panel(link(links=()))
    assert shown["rows"]["Links"] == "-" and shown["notes"] == []


def test_an_ordinary_connection_has_no_links_row_and_no_note():
    shown = panel(plain_link())
    assert shown["status"] == f"example-1 | {PLAIN}" and shown["notes"] == []
    assert "Links" not in shown["labels"] and "Multi-link address" not in shown["labels"]
    assert shown["labels"][:3] == ["SSID", "BSSID", "Interface"]


@pytest.mark.parametrize("lang", ["de", "sv", "tr"])
def test_the_panel_in_the_other_languages(lang):
    messages = _messages(lang)
    shown = panel(link(), lang)
    assert shown["notes"] == [messages["web.note_link_multi"]]
    assert len(shown["rows"][messages["link.label.links"]]) == 3
    assert shown["rows"][messages["link.label.mld_address"]] == MLD


# --- the command line --------------------------------------------------------------------


def test_the_command_line_lists_the_links():
    lines = cli.render_link(link()).splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("Links "))
    width = len("Multi-link address") + 2
    assert [line[width:] for line in lines[start:start + 4]] == [*ROWS, MLD]
    assert [line[:width].strip() for line in lines[start - 1:start + 4]] == ["BSSID", "Links", "", "", "Multi-link address"]
    assert lines[start - 1][width:] == "-" and "None" not in "\n".join(lines)


def test_the_command_line_shows_an_ordinary_connection_as_before():
    text = cli.render_link(plain_link())
    assert "Links" not in text and "Multi-link" not in text
    assert text.splitlines()[1].split() == ["BSSID", PLAIN]


# --- the walk test --------------------------------------------------------------------------


def live(read: Link) -> str:
    sample = build_walk_sample(read, [station(read.key)])
    data = {"connected": True, "ssid": sample.ssid, "hidden": sample.hidden, "bssid": sample.bssid,
            "signal_dbm": sample.signal_dbm, "freq_mhz": sample.freq_mhz, "channel": read.channel,
            "rx_mbit": None, "tx_mbit": None}
    if sample.link_unknown:
        data["link_bands"] = list(sample.link_bands)
    shown = _full_page_js(f"renderWalktestLiveLine({json.dumps(data)});", "el('walktests-live').textContent", 1400)
    clean(shown)
    return shown


def test_the_live_row_names_the_bands_of_the_links():
    assert live(link()) == "Connected to example-1 (multi-link: 2.4 GHz, 5 GHz, 6 GHz) · -69 dBm"
    assert live(link(links=())) == "Connected to example-1 (multi-link: -) · -69 dBm"
    assert live(link(links=parts(only=[1]))) == "Connected to example-1 (5 GHz, ch 100) · -69 dBm"
    assert live(plain_link()) == "Connected to example-1 (5 GHz, ch 36) · -69 dBm"


def area(*reads) -> dict:
    samples = [build_walk_sample(read, [station(read.key, since=since)], f"2026-01-02T10:00:{at:02d}.000+00:00")
               for at, (read, since) in enumerate(reads)]
    body = {"walktest_id": "2026-01-02_10-00-00", "site_id": "default", "status": "done", "abort_reason": None,
            "environment_scan": True, "planned_areas": ["a"], "areas": [{
                "area_id": "a", "area_name": "A", "status": "done", "incomplete": False, "sample_count": len(samples),
                "scan_error": None, "truncated": False, "report": area_report(samples, scan())}]}
    shown = _full_page_js(
        f"const BODY = {json.dumps(body)}; walktestSurShowAll = true; renderWalktestArea(BODY, 'a'); renderWalktestEnd(BODY);"
        "drawWalktestSiteChart(el('walktests-site-chart'), BODY, BODY.areas, 900, el('walktests-site-legend'), walktestAreaName);",
        "{ name: el('walktests-area-net').textContent, meta: el('walktests-area-net-meta').textContent,"
        "  list: [...el('walktests-area-net-list').children].map((n) => n.textContent),"
        "  events: [...document.querySelectorAll('#walktests-area-events tbody tr')].map((tr) => tr.lastElementChild.textContent),"
        "  marks: (() => { const svg = svgEl('svg', {}); document.body.appendChild(svg);"
        "    walktestDrawEvents(svg, BODY.areas[0].report.events, (t) => 50 * t, { x: 40, y: 0, w: 400, h: 90 }, true);"
        "    return [...svg.querySelectorAll('text')].map((n) => n.textContent); })(),"
        "  legends: ['area', 'end'].map((name) => [...el(name === 'area' ? 'walktests-area-legend' : 'walktests-site-legend').children].map((n) => n.textContent)),"
        "  connected: [...document.querySelectorAll('#walktests-area-sur tbody tr')].filter((tr) => tr.querySelector('.tag.now')).length,"
        "  table: document.querySelector('#walktests-end-table tbody tr').textContent }", 1400)
    clean(shown)
    return shown


OTHER = link(mld=OTHER_MLD, links=parts(OTHER_BSSIDS))
FIRST, SECOND = (f"multi-link access point ({address[-5:]})" for address in (MLD, OTHER_MLD))


def test_the_network_row_lists_the_links_and_every_link_is_marked_as_connected():
    shown = area((link(), 10.0), (link(), 10.0))
    assert shown["name"] == "example-1" and shown["meta"] == "multi-link · " + ", ".join(BSSIDS)
    assert shown["events"] == [] and shown["connected"] == 3


def test_a_roam_names_the_two_access_points():
    shown = area((link(), 10.0), (OTHER, 20.0), (plain_link(), 30.0))
    assert shown["events"] == [f"{FIRST} → {SECOND} · -69 → -69 dBm", f"{SECOND} → {PLAIN[-5:]} · -69 → -69 dBm"]
    assert shown["marks"] == ["roam", "roam"]
    assert len(shown["list"]) == 3 and f"example-1 multi-link · {', '.join(BSSIDS)} · 33%" in shown["list"]


def test_a_reconnect_names_the_access_point():
    assert area((link(), 10.0), (link(), 20.0))["events"] == [f"{FIRST} · same network"]


def test_a_change_of_links_is_named_with_the_bands_of_both_sets():
    before, after = link(links=parts(only=[0, 2])), link(links=parts(only=[1]))
    shown = area((before, 10.0), (after, 20.0))
    assert shown["events"] == ["2.4 GHz + 6 GHz → 5 GHz · same connection"]
    assert shown["marks"] == ["links 2.4 GHz + 6 GHz → 5 GHz"]
    assert shown["legends"] == [["signal", "roam", "reconnect", "drop", "link change"], ["roam", "reconnect", "drop", "link change"]]
    unknown = area((link(links=(LinkPart(BSSIDS[0]), LinkPart(BSSIDS[1], 1, 5500))), 10.0), (after, 10.0))
    assert unknown["events"] == [f"{BSSIDS[0][-5:]} + 5 GHz → 5 GHz · same connection"]
    # A side whose links have no address: their bands, one of them not known.
    nameless = area((link(links=(LinkPart(None, 0, 2412), LinkPart(None, 2))), 10.0), (after, 10.0))
    assert nameless["events"] == ["2.4 GHz + - → 5 GHz · same connection"]


def test_a_mark_too_narrow_for_the_two_sets_says_what_happened():
    event = {"kind": "link_change", "t_s": 1, "from_link_bssids": list(BSSIDS), "to_link_bssids": list(BSSIDS[:1]),
             "from_bands": ["2.4", "5", "6"], "to_bands": ["2.4"]}
    shown = _full_page_js(
        "const svg = svgEl('svg', {}); document.body.appendChild(svg);"
        f"walktestDrawEvents(svg, [{json.dumps(event)}], (t) => 50 * t, {{ x: 40, y: 0, w: 120, h: 90 }}, true);",
        "[...svg.querySelectorAll('text')].map((n) => n.textContent)", 1400)
    assert shown == ["link change"]


def test_an_ordinary_walk_is_shown_as_before():
    shown = area((plain_link(BSSIDS[1], 5500), 10.0), (plain_link(), 20.0), (plain_link(), 30.0))
    assert shown["events"] == [f"{BSSIDS[1][-5:]} → {PLAIN[-5:]} · -69 → -69 dBm", f"{PLAIN[-5:]} · same network"]
    assert shown["marks"] == [f"roam {BSSIDS[1][-5:]} → {PLAIN[-5:]}", "reconnect"]
    assert shown["legends"] == [["signal", "roam", "reconnect", "drop"], ["roam", "reconnect", "drop"]]
    assert shown["meta"] == f"5 GHz · ch 36 · {PLAIN}"
    assert "multi-link" not in json.dumps(shown)
    assert area((plain_link(BSSIDS[1], 5500), 10.0))["connected"] == 1


def test_a_snapshots_connection_without_a_name_is_named_by_its_links():
    records = [connection_record(read).to_dict() for read in (link(), link(ssid=None), plain_link(ssid=None))]
    shown = _full_page_js("", f"{json.dumps(records)}.map(_connectionText)", 1400)
    clean(shown)
    assert shown == ["example-1", ", ".join(BSSIDS), PLAIN]
