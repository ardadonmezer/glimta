"""Network.associated has three values: the card uses this BSS, it does not,
and None - the platform did not say. In a record None is the key being
absent. What reads the mark treats None like False."""

from __future__ import annotations

import copy
from datetime import timezone

import pytest

from glimta.core.export import CSV_COLUMNS, scan_to_csv
from glimta.core.hedy_payload import build_scan_payload, build_session_payload, build_snapshot_payload
from glimta.core.models.network import Network, ScanResult
from glimta.core.scan_schema import InvalidScanRecord, read_record, validate

ADDRESSES = [":".join(["02"] + ["00"] * 4 + [last]) for last in ("01", "02")]
TIMES = ("2026-01-01T10:00:00+00:00", "2026-01-01T10:01:00+00:00")


def scan(*marks, at: str = TIMES[0]) -> ScanResult:
    networks = [Network(bssid=address, ssid="example", band="2.4", channel=1, freq_mhz=2412, signal_dbm=-50.0,
                        last_seen_boottime_s=10.0, associated=mark,
                        generation_basis={"ie": None, "ignored": None})
                for address, mark in zip(ADDRESSES, marks, strict=False)]
    return ScanResult(networks=networks, interface="wlan0", source="iw:wlan0", scanned_at=at)


def test_a_network_built_in_code_without_the_argument_is_not_associated():
    assert Network(bssid=ADDRESSES[0]).associated is False


@pytest.mark.parametrize("mark", [True, False, None])
def test_the_mark_goes_through_a_record_unchanged(mark):
    written = scan(mark).to_dict()
    assert written["networks"][0].get("associated", "absent") == ("absent" if mark is None else mark)
    assert read_record(written).result == scan(mark)
    assert read_record(written).result.to_dict() == written
    validate(written)


@pytest.mark.parametrize("value", [None, 1, 0, "true", [True], {}])
def test_a_mark_that_is_no_bool_was_not_given(value):
    written = scan(True).to_dict()
    written["networks"][0]["associated"] = value
    assert read_record(copy.deepcopy(written)).result.networks[0].associated is None
    with pytest.raises(InvalidScanRecord):
        validate(written)


@pytest.mark.parametrize("mark, cell", [(True, "true"), (False, "false"), (None, "")])
def test_the_csv_cell(mark, cell):
    row = scan_to_csv(scan(mark).to_dict()).splitlines()[1].split(",")
    assert row[CSV_COLUMNS.index("associated")] == cell


@pytest.mark.parametrize("marks, like", [
    ((None, None), (False, False)), ((True, None), (True, False)), ((None, True), (False, True))])
def test_a_scan_and_a_snapshot_payload_do_not_read_the_mark(marks, like):
    def payloads(*given):
        scans = [scan(*given, at=at) for at in TIMES]
        return [build_scan_payload(scans[0].networks, source=scans[0].source)[0],
                build_snapshot_payload(scans, "s", tz=timezone.utc)[0]]

    assert payloads(*marks) == payloads(*like)


def test_a_session_payload_tells_unknown_from_not_connected():
    def session(*given):
        payload = build_session_payload([scan(*given, at=at) for at in TIMES], tz=timezone.utc)[0]
        found = payload["findings"]["results"]["series.connection"]["value"]
        return ({s["connection"] for s in payload["session"]["scans"]},
                [ap["connection_unknown_in"] for ap in payload["session"]["aps"]],
                len(found["not_connected"]), len(found["connection_unknown"]))

    n = len(TIMES)
    assert session(None, None) == ({"unknown"}, [n, n], 0, n)
    assert session(False, False) == ({"not_connected"}, [0, 0], n, 0)
    assert session(True, None) == ({"connected"}, [0, n], 0, 0)
