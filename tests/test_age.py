"""age_s: how long before the scan result was read each network was last
heard (glimta.core.scanner.iwtext, IwTextScanner.scan).

The read moment is taken right after the kernel's scan table was read - or
the scan text arrived, where the table cannot be read - and before it is
turned into networks, on CLOCK_BOOTTIME: the clock of the kernel's last-seen
time and of iw's "last seen: <T>s [boottime]". It is the same on every route
of RealScanner. Here it is always given: no test reads this machine's clock.
"""

from __future__ import annotations

import csv
import io
import json

import pytest

from glimta.core import anonymise
from glimta.core.export import CSV_COLUMNS, scan_to_csv
from glimta.core.models import ScanResult
from glimta.core.models.network import Network
from glimta.core.scan_schema import InvalidScanRecord, validate
from glimta.core.scanner import base, iwtext
from glimta.core.scanner import real as real_module
from glimta.core.scanner.base import age_of
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import RealScanner
from scanner_seam import entry, kernel_has, kernel_unreadable

SCAN = (
    "BSS 02:00:00:00:00:01(on wlan0)\n\tlast seen: 1000.250s [boottime]\n\tfreq: 2412\n"
    "\tsignal: -50.00 dBm\n\tSSID: one\n"
    "BSS 02:00:00:00:00:02(on wlan0)\n\tlast seen: 1003.000s [boottime]\n\tfreq: 5180\n"
    "\tsignal: -60.00 dBm\n\tSSID: two\n"
    "BSS 02:00:00:00:00:03(on wlan0)\n\tfreq: 2437\n\tsignal: -70.00 dBm\n\tSSID: three\n"
)


#: The same three networks in the kernel's table.
TABLE = (
    entry(1, b"one", last_seen_boottime_ns=1_000_250_000_000),
    entry(2, b"two", freq_mhz=5180, signal_mbm=-6000, last_seen_boottime_ns=1_003_000_000_000),
    entry(3, b"three", freq_mhz=2437, signal_mbm=-7000),
)


class _Iw:
    def __init__(self, scan=SCAN):
        self.scan = scan

    def __call__(self, argv, timeout=None):
        if argv[1:] == ["dev"]:
            return 0, "phy#0\n\tInterface wlan0\n\t\ttype managed\n", ""
        return 0, self.scan, ""


def real(boottime, scan_via="direct", table=None):
    """A RealScanner whose command prints SCAN and whose kernel holds TABLE,
    or `table` (kernel_unreadable(): the text is what is read)."""
    return RealScanner(runner=_Iw(), scan_via=scan_via, iw_path="iw", exists=lambda _p: True,
                       sysfs_net="/nonexistent/glimta-sysfs", boottime=boottime,
                       **(kernel_has(*TABLE) if table is None else table))


def ages(result):
    return {n.bssid: n.age_s for n in result.networks}


# --- the sum ----------------------------------------------------------------


def test_the_age_is_the_read_moment_minus_last_seen():
    result = real(lambda: 1005.5).scan("wlan0")
    assert ages(result) == {"02:00:00:00:00:01": 5.25, "02:00:00:00:00:02": 2.5,
                            "02:00:00:00:00:03": None}


def test_three_decimals():
    assert age_of(1000.0, 1001.23456) == 1.235
    assert age_of(1000.0, 1000.0) == 0.0


def test_the_read_moment_is_taken_after_the_text_and_before_parsing(monkeypatch):
    order = []
    scanner = real(lambda: order.append("clock") or 1005.0, table=kernel_unreadable())
    original = scanner._scan_text
    monkeypatch.setattr(scanner, "_scan_text", lambda i, printed: order.append("raw") or original(i, printed))
    monkeypatch.setattr(iwtext, "parse_scan", lambda text: order.append("parse") or [])
    scanner.scan("wlan0")
    assert order == ["raw", "clock", "parse"]


def test_the_read_moment_is_taken_after_the_table_was_read_and_before_it_is_turned_into_networks(monkeypatch):
    order = []
    scanner = real(lambda: order.append("clock") or 1005.0,
                   table={"scan_table": lambda _i, _t: order.append("read") or [], "ifindex_of": lambda _n: 7})
    monkeypatch.setattr(real_module, "networks_of", lambda entries: order.append("bind") or [])
    scanner.scan("wlan0")
    assert order == ["read", "clock", "bind"]


@pytest.mark.parametrize("scan_via", ["direct", "pkexec", "sudo"])
def test_the_same_sum_on_every_fixed_route(scan_via):
    assert ages(real(lambda: 1004.0, scan_via).scan("wlan0"))["02:00:00:00:00:02"] == 1.0


@pytest.mark.parametrize("scan_via", ["direct", "pkexec", "sudo"])
def test_the_same_ages_from_the_text(scan_via):
    read_at = 1005.5
    from_text = real(lambda: read_at, scan_via, table=kernel_unreadable()).scan("wlan0")
    assert ages(from_text) == ages(real(lambda: read_at, scan_via).scan("wlan0"))


# --- when there is no age ------------------------------------------------------


def test_no_clock_no_age():
    assert set(ages(real(lambda: None).scan("wlan0")).values()) == {None}


def test_a_negative_difference_is_no_age():
    """A reading from another boot, or another clock: not an age."""
    assert ages(real(lambda: 1002.0).scan("wlan0")) == {
        "02:00:00:00:00:01": 1.75, "02:00:00:00:00:02": None, "02:00:00:00:00:03": None}


def test_an_age_the_parser_leaves_is_kept(monkeypatch):
    """scan() fills age_s only where the parser left none."""
    networks = iwtext.parse_scan(SCAN)
    networks[0].age_s = 42.0
    monkeypatch.setattr(iwtext, "parse_scan", lambda text: networks)
    result = real(lambda: 1005.5, table=kernel_unreadable()).scan("wlan0")
    assert [n.age_s for n in result.networks] == [42.0, 2.5, None]


def test_no_last_seen_no_age():
    assert age_of(None, 1000.0) is None


def test_the_platform_clock_is_none_without_clock_boottime(monkeypatch):
    monkeypatch.delattr(base.time, "CLOCK_BOOTTIME", raising=False)
    assert base.boottime_clock() is None


def test_a_scanner_that_cannot_say_when_it_read_gives_no_age():
    class Plain(iwtext.IwTextScanner):
        def list_interfaces(self):
            return []

        def resolve_interface(self, requested=None):
            return "wlan0"

        def raw_scan(self, interface):
            return SCAN

        def raw_link(self, interface):
            return ""

        def source_label(self, interface):
            return "plain"

    assert set(ages(Plain().scan()).values()) == {None}


# --- the record -------------------------------------------------------------------


def test_to_dict_omits_an_unknown_age_and_writes_a_known_one():
    assert "age_s" not in Network(bssid="02:00:00:00:00:01").to_dict()
    assert Network(bssid="02:00:00:00:00:01", age_s=1.5).to_dict()["age_s"] == 1.5


def test_round_trip():
    result = real(lambda: 1005.5).scan("wlan0")
    again = ScanResult.from_dict(json.loads(json.dumps(result.to_dict())))
    assert ages(again) == ages(result)


def test_the_schema_accepts_age_s():
    validate(real(lambda: 1005.5).scan("wlan0").to_dict())


@pytest.mark.parametrize("bad", [-0.001, "1.5", True, None])
def test_the_schema_refuses_a_bad_age_s(bad):
    record = real(lambda: 1005.5).scan("wlan0").to_dict()
    record["networks"][0]["age_s"] = bad
    with pytest.raises(InvalidScanRecord):
        validate(record)


def test_an_older_record_without_age_s_still_reads():
    record = real(lambda: None).scan("wlan0").to_dict()
    assert all("age_s" not in n for n in record["networks"])
    validate(record)
    assert {n.age_s for n in ScanResult.from_dict(record).networks} == {None}


# --- the CSV --------------------------------------------------------------------------


def csv_ages(record):
    header, *rows = csv.reader(io.StringIO(scan_to_csv(record)))
    assert header == list(CSV_COLUMNS)
    assert all(len(row) == len(header) for row in rows)
    return [row[header.index("age_s")] for row in rows]


def test_the_csv_ends_with_age_s_and_an_unknown_one_is_empty():
    assert CSV_COLUMNS[-1] == "age_s"
    assert csv_ages(real(lambda: 1005.5).scan("wlan0").to_dict()) == ["5.25", "2.5", ""]


@pytest.mark.parametrize("age_s, cell", [
    (0.0, "0"), (3, "3"), (30.0, "30"), (0.001, "0.001"), (1234.567, "1234.567"), (1234567.891, "1234567.891"),
])
def test_the_csv_writes_every_digit_of_the_records_age(age_s, cell):
    record = ScanResult(networks=[Network(bssid="02:00:00:00:00:01", age_s=age_s)]).to_dict()
    assert csv_ages(record) == [cell]
    assert float(cell) == record["networks"][0]["age_s"]


# --- where it does not go -----------------------------------------------------------


def test_the_ai_analysis_payload_does_not_carry_age_s():
    network = Network(bssid="02:00:00:00:00:01", ssid="one", age_s=1.5, last_seen_boottime_s=1000.0)
    sent = anonymise._network(network, anonymise.Mapping())
    assert "age_s" not in sent
    assert 1.5 not in sent.values()


# --- the mock ---------------------------------------------------------------------


def test_the_mock_gives_every_network_an_age_that_stays_put():
    scanner = MockScanner()
    first, second = ages(scanner.scan()), ages(scanner.scan())
    assert first == second
    assert all(age is not None and age >= 0 for age in first.values())
    assert min(first.values()) == 0.0


def test_a_mock_recording_without_boottime_lines_has_no_age(tmp_path):
    from fixture_files import FIXTURES

    plain = FIXTURES / "ax56-scan-2.4-5ghz.txt"
    assert "[boottime]" not in plain.read_text(encoding="utf-8")
    assert set(ages(MockScanner(scan_fixture=plain).scan()).values()) == {None}


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_the_same_sum_through_networkmanager(scan_via):
    from test_nm_route import FakeSystem, scanner

    system = FakeSystem()
    result = scanner(system, scan_via, boottime=lambda: 1004.0, **kernel_has(*TABLE)).scan("wlan0")
    assert ages(result)["02:00:00:00:00:02"] == 1.0
    assert "dump" not in [call[-1] for call in system.calls]


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_the_same_sum_from_the_dump_after_a_networkmanager_scan(scan_via):
    from test_nm_route import FakeSystem, ok, scanner

    system = FakeSystem(dump=ok(SCAN))
    result = scanner(system, scan_via, boottime=lambda: 1004.0, **kernel_unreadable()).scan("wlan0")
    assert ages(result)["02:00:00:00:00:02"] == 1.0
    assert system.calls[-1][-1] == "dump"
