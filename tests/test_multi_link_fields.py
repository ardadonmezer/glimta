"""mld_address and mlo_link_id: what a record says of the Basic Multi-Link
element of a WiFi 7 access point.

A scan writes both keys where the address was read, the link id as null when it
alone could not be read, and neither key otherwise. The two stay in the record: no payload, no anonymised
file and no CSV has them."""

from __future__ import annotations

import json
from datetime import timezone

import pytest

from glimta.core.anonymise import anonymise
from glimta.core.export import CSV_COLUMNS, scan_to_csv
from glimta.core.hedy_payload import build_scan_payload, build_session_payload, build_snapshot_payload
from glimta.core.models.network import MLD_FIELDS, Network, ScanResult
from glimta.core.scan_schema import read_record
from glimta.core.scanner.bss import networks_of
from scanner_seam import bssid, element, entry

MLD = ":".join(["02"] + ["00"] * 4 + ["ab"])
TIMES = ("2026-01-01T10:00:00+00:00", "2026-01-01T10:01:00+00:00")
ABSENT = "absent"


def multi_link(control: int, info: bytes) -> bytes:
    return element(255, bytes([107]) + control.to_bytes(2, "little") + info)


def common(link: int) -> bytes:
    return bytes([8]) + bytes.fromhex(MLD.replace(":", "")) + bytes([link])


def record(**network) -> dict:
    basis = {"ie": None, "ignored": None}
    return {"schema_version": 3, "scanned_at": TIMES[0], "source_platform": "android", "interface": None,
            "source": "wifimanager:api37", "networks": [{"bssid": bssid(1), "generation_basis": basis, **network}]}


def keys_of(network: dict) -> tuple:
    return tuple(network.get(key, ABSENT) for key in MLD_FIELDS)


# --- a live scan -----------------------------------------------------------------------


@pytest.mark.parametrize("more, written", [
    (b"", (ABSENT, ABSENT)),
    (multi_link(0x10, common(3)), (MLD, 3)),
    (multi_link(0x10, common(15)), (MLD, None)),
    (multi_link(0x00, common(3)), (MLD, None)),
    (multi_link(0x10, b"\x01"), (ABSENT, ABSENT)),
    (multi_link(0x11, common(3)), (ABSENT, ABSENT)),
])
def test_the_keys_are_written_only_when_the_address_was_read(more, written):
    (network,) = networks_of([entry(1, more=more, freq_mhz=5955)])
    assert keys_of(network.to_dict()) == written


def test_a_network_without_the_element_is_written_as_before():
    assert not set(MLD_FIELDS) & set(Network(bssid=bssid(1)).to_dict())
    assert "mld_keys" not in Network(bssid=bssid(1), mld_keys=MLD_FIELDS).to_dict()


# --- a file ----------------------------------------------------------------------------


@pytest.mark.parametrize("given", [
    {}, {"mld_address": MLD, "mlo_link_id": 0}, {"mld_address": MLD, "mlo_link_id": None},
    {"mld_address": None, "mlo_link_id": None}, {"mld_address": MLD}, {"mlo_link_id": 14}, {"mld_address": None},
])
def test_the_keys_of_a_file_go_through_a_round_trip(given):
    once = read_record(record(**given)).result
    written = json.loads(json.dumps(once.to_record()))
    assert keys_of(written["networks"][0]) == tuple(given.get(key, ABSENT) for key in MLD_FIELDS)
    assert read_record(written).result == once


def test_an_address_in_upper_case_is_lowered():
    assert read_record(record(mld_address=MLD.upper())).result.networks[0].mld_address == MLD


@pytest.mark.parametrize("value", ["", "x", MLD[:-3], MLD.replace(":", "-"), MLD.replace(":", ""), MLD + "\n", 7,
                                   True, [MLD], {}])
def test_an_address_that_cannot_be_read_is_no_evidence_of_the_element(value):
    """Unknown, the scan opens, and the key goes: with null it would say
    that the network sent the element."""
    network = read_record(record(mld_address=value, mlo_link_id=3)).result.networks[0]
    assert (network.mld_address, network.mlo_link_id) == (None, 3)
    assert keys_of(network.to_dict()) == (ABSENT, 3)


@pytest.mark.parametrize("value", [15, -1, 3.0, "3", True, [3]])
def test_a_link_id_that_cannot_be_read_is_null_beside_the_address(value):
    network = read_record(record(mld_address=MLD, mlo_link_id=value)).result.networks[0]
    assert (network.mld_address, network.mlo_link_id) == (MLD, None)
    assert keys_of(network.to_dict()) == (MLD, None)


@pytest.mark.parametrize("given", [{}, {"mld_address": "x"}, {"mld_address": None}])
def test_a_link_id_that_cannot_be_read_goes_without_an_address(given):
    network = read_record(record(**given, mlo_link_id=15)).result.networks[0]
    assert keys_of(network.to_dict()) == (None if given.get("mld_address", 0) is None else ABSENT, ABSENT)


def test_a_file_cannot_name_the_keys_itself():
    network = read_record(record(mld_keys=["mld_address"])).result.networks[0]
    assert network.mld_keys == ()


# --- where they do not go ----------------------------------------------------------------


def scans(*with_fields: bool) -> list[list[ScanResult]]:
    return [[ScanResult(networks=[Network(bssid=bssid(1), ssid="example", band="6", channel=1, freq_mhz=5955,
                                          signal_dbm=-50.0, last_seen_boottime_s=10.0,
                                          **({"mld_address": MLD, "mlo_link_id": 3, "mld_keys": MLD_FIELDS}
                                             if fields else {}))],
                        interface="wlan0", source="iw:wlan0", scanned_at=at) for at in TIMES]
            for fields in with_fields]


@pytest.mark.parametrize("build", [
    lambda s: build_scan_payload(s[0].networks, source=s[0].source)[0],
    lambda s: build_session_payload(s, tz=timezone.utc)[0],
    lambda s: build_snapshot_payload(s, "s", tz=timezone.utc)[0],
    lambda s: anonymise(s[0].networks, source=s[0].source)[0],
    lambda s: scan_to_csv(s[0].to_dict()),
], ids=["scan", "session", "snapshot", "anonymised file", "csv"])
def test_nothing_but_the_record_gains_them(build):
    with_them, without = scans(True, False)
    assert set(MLD_FIELDS) <= set(with_them[0].to_dict()["networks"][0])
    assert build(with_them) == build(without)
    text = json.dumps(build(with_them))
    assert MLD not in text and not any(name in text for name in ("mld", "mlo_link"))


def test_the_csv_has_no_column_for_them():
    assert not {*MLD_FIELDS, "mld_keys"} & set(CSV_COLUMNS)
