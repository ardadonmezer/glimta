"""MCS, streams and width that were worked out from the link rate
(Bitrate.mark "approximate"): shown with a sign, stored and sent with the
mark, and compared with nothing. Linux's scanner never sets the mark, and
then everything is what it was."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from glimta import cli, i18n
from glimta.core.hedy_payload import build_scan_payload, check_payload
from glimta.core.models.link import Bitrate
from glimta.core.models.vocabulary import RATE_APPROXIMATE, RATE_MARKS
from glimta.core.rates import MARKS
from glimta.core.rules import evaluate_scan
from glimta.core.scanner.mock import MockScanner
from glimta.core.walktest_report import area_report, rate
from glimta.core.walktests import append_walk_sample, build_walk_sample, read_walk_samples
from glimta.web.app import LinkService, build_walktest_sample_factory, create_app, link_payload
from multi_link import plain_link, scan, station
from test_rules_single import _link, _net
from test_scanner_without_text import Textless, client_for
from test_web_api import _full_page_js

NOTE = "Worked out from the link rate. The system does not report it."


@pytest.fixture(autouse=True)
def english(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    i18n.use("en")


def solved(mark="approximate", mcs=9, raw=None) -> Bitrate:
    return Bitrate(mbps=1441.0, mcs=mcs, nss=2, width_mhz=160, mark=mark, raw=raw)


def read(rx=None, tx=None):
    return replace(plain_link(), rx=rx or solved(), tx=tx or solved(mark=None))


def sample(rx, tx, at="2026-01-02T10:00:00.000+00:00"):
    link = plain_link()
    return build_walk_sample(link, [replace(station(link.key), rx_bitrate=rx, tx_bitrate=tx)], at)


def test_the_marks_are_the_solvers():
    assert RATE_MARKS == MARKS and RATE_APPROXIMATE in MARKS
    assert [mark for mark in MARKS if Bitrate(mark=mark).approximate] == [RATE_APPROXIMATE]


# --- Live and the command line ---------------------------------------------------


def live(link, lang="en"):
    return _full_page_js(
        "LINK = " + json.dumps(link_payload(link, LinkService(MockScanner()))) + "; renderLink();",
        "[...el('link-fields').querySelectorAll('dt')].filter((dt) => /X /.test(dt.textContent) && /bitrate/i.test(dt.textContent))"
        ".map((dt) => [dt.nextElementSibling.textContent, dt.nextElementSibling.title])", 1200, lang=lang)


def test_live_shows_the_sign_before_each_worked_out_value():
    rx, tx = live(read())
    assert rx == ["1441 MBit/s MCS \u2248 9 \u2248 160 MHz NSS \u2248 2", NOTE]
    assert tx == ["1441 MBit/s MCS 9 160 MHz NSS 2", ""]


def test_the_hint_keeps_the_systems_own_line():
    rx, _ = live(read(rx=solved(raw="synthetic line")))
    assert rx[1] == "synthetic line\n" + NOTE


@pytest.mark.parametrize("mark", [m for m in MARKS if m != "approximate"])
def test_the_other_marks_have_no_sign(mark):
    assert "\u2248" not in live(read(rx=solved(mark)))[0][0]
    assert "\u2248" not in cli.render_link(read(rx=solved(mark)))


def test_a_mark_without_a_value_says_nothing():
    assert live(read(rx=Bitrate(mbps=54.0, mark="approximate")))[0] == ["54 MBit/s", ""]


def test_the_command_line_has_the_sign_too():
    printed = cli.render_link(read())
    assert "MCS \u2248 9 \u2248 160 MHz NSS \u2248 2" in printed and "MCS 9 160 MHz NSS 2" in printed


# --- the walk test ---------------------------------------------------------------


def test_a_sample_carries_the_mark_beside_the_mcs_it_belongs_to(tmp_path):
    taken = sample(solved(), solved(mark=None))
    assert taken.to_dict()["rx_mark"] == "approximate" and "tx_mark" not in taken.to_dict()
    append_walk_sample(tmp_path, taken)
    back = read_walk_samples(tmp_path).samples[0]
    assert (back.rx_mcs, back.rx_mark, back.tx_mcs, back.tx_mark) == (9, "approximate", 9, None)
    assert "rx_mark" not in sample(Bitrate(mbps=54.0, mark="approximate"), solved(None)).to_dict()


def test_a_range_is_approximate_when_one_sample_of_it_is():
    mixed = [sample(solved(None, 3), solved(None, 4)), sample(solved(mcs=7), solved(None, 5))]
    found = rate(mixed)
    assert (found["rx_mcs_min"], found["rx_mcs_max"], found["rx_mcs_approximate"]) == (3, 7, True)
    assert "tx_mcs_approximate" not in found
    unmarked = rate([replace(s, rx_mark=None) for s in mixed])
    assert unmarked == {k: v for k, v in found.items() if k != "rx_mcs_approximate"}


@pytest.mark.parametrize("lang, rx", [("en", "MCS \u2248 3\u20137"), ("de", "MCS \u2248 3\u20137"),
                                      ("sv", "MCS \u2248 3\u20137"), ("tr", "MCS \u2248 3\u20137")])
def test_the_area_shows_it(lang, rx):
    report = area_report([sample(solved(None, 3), solved(None, 4)), sample(solved(mcs=7), solved(None, 5))])
    body = {"walktest_id": "2026-01-02_10-00-00", "site_id": "default", "status": "done", "abort_reason": None,
            "environment_scan": True, "planned_areas": ["a0"],
            "areas": [{"area_id": "a0", "area_name": "A", "status": "done", "incomplete": False, "sample_count": 2,
                       "scan_error": None, "truncated": False, "report": report}]}
    ranges, titles, lines = _full_page_js(
        f"const BODY = {json.dumps(body)}; for (const id of ['link', 'walktests']) if (el(id)) el(id).hidden = false;"
        "renderWalktestArea(BODY, 'a0');",
        "[[...document.querySelectorAll('#walktests-fields-rate .mcs-range')].map((s) => s.textContent),"
        " [...document.querySelectorAll('#walktests-fields-rate dd')].slice(0, 2).map((d) => d.title),"
        " [...document.querySelectorAll('#walktests-fields-rate .mcs-range')].map((s) => s.getClientRects().length)]",
        1100, lang=lang)
    assert ranges == [rx, "MCS 4\u20135"]
    assert titles == [i18n.Translator(lang)("web.rate_approximate_note"), ""]
    assert max(lines) <= 1


# --- what is sent, and the rule -----------------------------------------------------


def test_the_link_block_has_the_mark_beside_the_values():
    payload, mapping = build_scan_payload(scan(), link=read())
    assert payload["link"]["rx_mark"] == "approximate" and "tx_mark" not in payload["link"]
    without, _ = build_scan_payload(scan(), link=read(rx=solved(None)))
    assert set(payload["link"]) - set(without["link"]) == {"rx_mark"}
    other, _ = build_scan_payload(scan(), link=read(rx=solved(None), tx=solved("measured")))
    assert other["link"]["tx_mark"] == "measured" and "rx_mark" not in other["link"]
    mapping.new_area_token("approximate")   # a user's name that is the word itself
    check_payload(payload, mapping)


def verdict(rx, tx, bss=160):
    link = replace(_link(), rx=rx, tx=tx)
    result = evaluate_scan([_net(width_mhz=bss)], link).results["link.width_vs_advertised"]
    return result.cls or result.reason


@pytest.mark.parametrize("rx, tx, bss, expected", [
    (solved(), solved(), 160, "width_approximate"),
    (solved(), solved(), 320, "width_approximate"),
    (solved(None), solved(), 160, "width_approximate"),
    (solved(), Bitrate(), 160, "width_approximate"),
    (solved(), solved(), None, "width_unknown"),
    (solved(None), solved(None), 160, "equal"),
    (solved(None), solved("measured"), 320, "narrower"),
    (solved(None), Bitrate(mbps=54.0, mark="approximate"), 160, "equal"),
])
def test_the_rule_concludes_nothing_from_a_worked_out_width(rx, tx, bss, expected):
    assert verdict(rx, tx, bss) == expected


def test_no_other_rule_answers_otherwise_for_it():
    def answers(mark):
        found = evaluate_scan([_net(width_mhz=160)], replace(_link(), rx=solved(mark), tx=solved(mark))).results
        return {name: result.to_dict() for name, result in found.items()}
    plain, marked = answers(None), answers("approximate")
    assert {name for name in plain if plain[name] != marked[name]} == {"link.width_vs_advertised"}


# --- Linux, and a scanner that sets the mark ------------------------------------------


def test_linux_sets_no_mark_and_nothing_of_it_is_anywhere():
    scanner = MockScanner()
    with TestClient(create_app(scanner)) as client:
        client.get("/api/scan")
        sent = json.dumps([client.get("/api/link").json(), client.get("/api/anonymised").json()])
    _, take = build_walktest_sample_factory(type("S", (), {"scanner": scanner})(), None)
    taken = take()
    assert taken.rx_mcs is not None or taken.tx_mcs is not None
    written = json.dumps([taken.to_dict(), area_report([taken, taken])])
    for word in ("approximate", "_mark", '"mark"'):
        assert word not in sent and word not in written
    assert "\u2248" not in cli.render_link(scanner.link())


class Solving(Textless):
    def read_link(self, interface):
        return replace(super().read_link(interface), rx=solved(), tx=solved())


def test_through_the_application():
    with client_for(create_app(Solving())) as client:
        assert client.get("/api/link").json()["rx"]["mark"] == "approximate"
        client.get("/api/scan")
        assert client.get("/api/anonymised").json()["link"]["tx_mark"] == "approximate"
