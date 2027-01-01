"""Scanner.stations(): the station records of a resolved interface, as models.

The walk-test sampler asks the scanner for stations() and never sees iw
text. The tests below come in two groups, told apart by their names:

- the contract (plain names): what a scanner and the station dump parser
  promise. A caller may rely on each of these; changing one is changing the
  contract.
- today's behaviour, not a requirement (names start with ``test_today_``):
  pinned so that a change is noticed, and free to be changed on purpose.

One more test, ``test_multi_link_text_does_not_break_parsing``, belongs to
neither: it reads multi-link text and asserts only that parsing holds.

Every address is built from parts at run time; the interface name is made
up. No fixture file is added: the text is written here.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

import glimta.core.scanner.iwtext as iwtext
from glimta.core.models.link import Bitrate, Link
from glimta.core.models.station import Station
from glimta.core.scanner.base import Scanner
from glimta.core.scanner.iwtext import IwTextScanner
from glimta.core.scanner.errors import IwFailed, IwOutputUnreadable, UnknownInterface
from glimta.core.scanner.mock import DEFAULT_STATION_FIXTURE, MockScanner, default_fixture
from glimta.core.scanner.real import SCAN_VIA_DIRECT, RealScanner
from glimta.core.scanner.station_parser import parse_station_dump
from glimta.web.app import build_walktest_sample_factory
from glimta.web.run_errors import run_error

from fixture_files import every_recording

IF = "test0"

#: Every recorded station dump: fixtures/ and the packaged mock default.
STATION_RECORDINGS = [p for p in every_recording() if "station-dump" in p.name]


def addr(n: int) -> str:
    """A made-up, locally administered address, built from parts."""
    return ":".join(("02", "00", "5e", "00", "00", f"{n:02x}"))


#: One ordinary managed record, every field the parser knows.
FIELDS = (
    "authorized:\tyes", "authenticated:\tyes", "associated:\tyes",
    "inactive time:\t12 ms", "rx bytes:\t1000", "rx packets:\t10",
    "tx bytes:\t2000", "tx packets:\t20", "tx retries:\t5", "tx failed:\t1",
    "beacon loss:\t0", "rx drop misc:\t3",
    "signal:  \t-61 [-63, -62] dBm", "signal avg:\t-60 dBm",
    "beacon signal avg:\t-59 dBm",
    "tx bitrate:\t866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2",
    "rx bitrate:\t650.0 MBit/s VHT-MCS 7 80MHz VHT-NSS 2",
    "DTIM period:\t1", "beacon interval:100", "connected time:\t50 seconds",
    "associated at [boottime]:\t100.500s",
)


def header(n: int, mac: str | None = None) -> str:
    return f"Station {mac or addr(n)} (on {IF})"


def record(n: int, *fields: str) -> str:
    return "\n".join([header(n), *("\t" + f for f in fields)]) + "\n"


def without(fields: tuple[str, ...], key: str) -> tuple[str, ...]:
    return tuple(f for f in fields if not f.startswith(key))


def replaced(fields: tuple[str, ...], key: str, line: str) -> tuple[str, ...]:
    return tuple(line if f.startswith(key) else f for f in fields)


def values(station: Station) -> dict:
    """Every field of a record but the moment it was read."""
    out = station.to_dict()
    out.pop("sampled_at")
    return out


def link_text(n: int | None) -> str:
    if n is None:
        return "Not connected.\n"
    return (f"Connected to {addr(n)} (on {IF})\n\tSSID: synth\n\tfreq: 5180\n"
            "\tsignal: -61 dBm\n\trx bitrate: 1.0 MBit/s\n\ttx bitrate: 1.0 MBit/s\n")


class TextScanner(IwTextScanner):
    """A scanner over iw text held in strings: one link, one station dump
    (or an exception it raises). Its link source label differs from its
    scan one, so a test can tell which of the two was used."""

    def __init__(self, dump: str | BaseException = "", link: int | None = 1) -> None:
        self._dump = dump
        self._link = link_text(link)

    def list_interfaces(self):
        return []

    def resolve_interface(self, requested=None):
        return IF

    def resolve_link_interface(self, requested=None):
        return IF

    def raw_scan(self, interface):
        return ""

    def raw_link(self, interface):
        return self._link

    def raw_station_dump(self, interface):
        if isinstance(self._dump, BaseException):
            raise self._dump
        return self._dump

    def source_label(self, interface):
        return f"text-scan:{interface}"

    def link_source_label(self, interface):
        return f"text-link:{interface}"


def sampler(scanner: Scanner):
    """The walk-test sampler as the web layer builds it."""
    resolved, sample = build_walktest_sample_factory(SimpleNamespace(scanner=scanner), IF)
    assert resolved == IF
    return sample


def sampled(scanner: Scanner) -> dict:
    out = sampler(scanner)().to_dict()
    out.pop("at_utc")
    return out


#: The station fields of a WalkSample: unknown together when no record is chosen.
SAMPLE_STATION_FIELDS = (
    "signal_dbm", "signal_avg_dbm", "tx_bitrate_mbps", "rx_bitrate_mbps", "tx_mcs", "rx_mcs",
    "tx_retries", "tx_failed", "beacon_loss", "rx_bytes", "tx_bytes", "associated_at_boottime_s",
)


# --- contract: the default stations() ----------------------------------------


def test_the_default_is_the_parser_over_the_raw_dump_on_the_mock():
    scanner = MockScanner()
    interface = scanner.resolve_link_interface(None)
    assert scanner.station_fixture in STATION_RECORDINGS
    expected = [values(s) for s in parse_station_dump(scanner.raw_station_dump(interface))]
    assert expected
    assert [values(s) for s in scanner.stations(interface)] == expected


@pytest.mark.parametrize("path", STATION_RECORDINGS, ids=lambda p: p.name)
def test_the_default_is_the_parser_over_the_raw_dump_on_each_recording(path):
    scanner = MockScanner(station_fixture=path)
    expected = [values(s) for s in parse_station_dump(scanner.raw_station_dump(IF))]
    assert [values(s) for s in scanner.stations(IF)] == expected


def test_the_recordings_include_the_mock_default():
    assert default_fixture(DEFAULT_STATION_FIXTURE) in STATION_RECORDINGS
    assert len(STATION_RECORDINGS) > 1


def test_an_empty_dump_is_an_empty_list_not_an_error():
    assert TextScanner(dump="").stations(IF) == []
    assert TextScanner(dump="", link=None).stations(IF) == []


@pytest.mark.parametrize("error", [
    IwFailed(f"iw dev {IF} station dump", "command failed: No such device (-19)", 237),
    UnknownInterface(IF, []),
], ids=["IwFailed", "UnknownInterface"])
def test_a_scanner_error_of_the_raw_dump_passes_through_unchanged(error):
    scanner = TextScanner(dump=error)
    with pytest.raises(type(error)) as raised:
        scanner.stations(IF)
    assert raised.value is error
    with pytest.raises(type(error)) as raised:
        sampler(scanner)()
    assert raised.value is error


def test_a_parser_failure_is_unreadable_output_under_the_link_source_label(monkeypatch):
    def broken(text):
        raise ValueError("a parser failure")

    monkeypatch.setattr(iwtext, "parse_station_dump", broken)
    scanner = TextScanner(dump=record(1, *FIELDS))
    for call in (lambda: scanner.stations(IF), sampler(scanner)):
        with pytest.raises(IwOutputUnreadable) as raised:
            call()
        assert raised.value.command == scanner.link_source_label(IF)
        assert raised.value.command != scanner.source_label(IF)
        assert isinstance(raised.value.__cause__, ValueError)


# --- contract: where a failed station read says it came from ------------------

#: The iw path the real scanner is given; nothing is looked up or run.
IW = "/test/iw"

#: The station dump's command as the real scanner runs it.
STATION_COMMAND = f"{IW} dev {IF} station dump"


class _StationIw:
    """iw with one card: the listing, its link and its station dump.
    `dump` is the station dump's (exit code, stdout, stderr)."""

    def __init__(self, dump=(0, "", "")) -> None:
        self.dump = dump
        self.asked: list[list[str]] = []

    def __call__(self, argv, timeout=None):
        self.asked.append(list(argv))
        if argv[1:] == ["dev"]:
            return 0, f"phy#0\n\tInterface {IF}\n\t\tifindex 3\n\t\twdev 0x1\n\t\ttype managed\n", ""
        if argv[1:] == ["dev", IF, "link"]:
            return 0, link_text(1), ""
        if argv[1:] == ["dev", IF, "station", "dump"]:
            return self.dump
        return 1, "", "unexpected command"


def _real(dump=(0, "", "")):
    return RealScanner(iw_path=IW, runner=_StationIw(dump), scan_via=SCAN_VIA_DIRECT,
                       exists=lambda _p: True, sysfs_net="/nonexistent/glimta-sysfs")


def test_the_real_scanner_names_the_station_dump_command_when_its_text_cannot_be_read(monkeypatch, caplog):
    """The error's command - the {command} of the page's diagnostic line,
    a walk-test's last_error_detail - and the log line name the command
    that printed the text, not the link reading's "iw:<card>"."""
    def broken(text):
        raise ValueError("a parser failure")

    monkeypatch.setattr(iwtext, "parse_station_dump", broken)
    caplog.set_level(logging.DEBUG)
    scanner = _real(dump=(0, record(1, *FIELDS), ""))
    assert scanner.station_source_label(IF) == STATION_COMMAND
    for call in (lambda: scanner.stations(IF), sampler(scanner)):
        caplog.clear()
        with pytest.raises(IwOutputUnreadable) as raised:
            call()
        assert raised.value.command == STATION_COMMAND
        assert raised.value.command != scanner.link_source_label(IF)
        (line,) = [r.getMessage() for r in caplog.records if r.name.startswith("glimta")]
        assert line.startswith("the output of iw could not be read: ValueError at glimta.core.scanner.iwtext:")
        detail = run_error(raised.value).detail
        assert detail == f"`{STATION_COMMAND}` failed: ValueError: a parser failure"


def test_the_real_scanner_names_the_same_command_when_the_station_dump_itself_fails():
    """One label for both ways the read can fail: the command iw ran and
    exited non-zero for, and the command whose text could not be read."""
    scanner = _real(dump=(237, "", "command failed: No such device (-19)"))
    with pytest.raises(IwFailed) as raised:
        scanner.stations(IF)
    assert raised.value.command == STATION_COMMAND == scanner.station_source_label(IF)


def test_the_mock_names_its_station_recording_when_its_text_cannot_be_read(monkeypatch):
    def broken(text):
        raise ValueError("a parser failure")

    monkeypatch.setattr(iwtext, "parse_station_dump", broken)
    scanner = MockScanner()
    interface = scanner.resolve_link_interface(None)
    with pytest.raises(IwOutputUnreadable) as raised:
        scanner.stations(interface)
    assert raised.value.command == f"mock:{DEFAULT_STATION_FIXTURE}"
    assert raised.value.command == scanner.station_source_label(interface)
    assert raised.value.command != scanner.link_source_label(interface)


def test_a_neutral_scanner_names_its_link_source_for_its_stations():
    """The default of Scanner.station_source_label: the link label, so a
    scanner with none of its own inherits a working one."""

    class Neutral(Scanner):
        def list_interfaces(self):
            return []

        def resolve_interface(self, requested=None):
            return IF

        def source_label(self, interface):
            return f"neutral-scan:{interface}"

        def scan(self, requested=None):
            raise AssertionError("not asked")

        def read_link(self, interface):
            raise AssertionError("not asked")

        def stations(self, interface):
            raise AssertionError("not asked")

    class NeutralWithLink(Neutral):
        def link_source_label(self, interface):
            return f"neutral-link:{interface}"

    assert Neutral().station_source_label(IF) == f"neutral-scan:{IF}"
    assert NeutralWithLink().station_source_label(IF) == f"neutral-link:{IF}"


def test_a_scanner_without_a_raw_dump_raises_not_implemented():
    class NoDump(TextScanner):
        raw_station_dump = IwTextScanner.raw_station_dump

    scanner = NoDump()
    with pytest.raises(NotImplementedError):
        scanner.stations(IF)
    sample = sampler(scanner)
    with pytest.raises(NotImplementedError):
        sample()


def test_a_scanner_that_answers_only_stations_drives_the_sampler():
    """No raw_station_dump and no text at all: the sampler takes the
    connection from read_link() and the records from stations()."""
    asked = []

    class Structural(Scanner):
        def list_interfaces(self):
            return []

        def resolve_interface(self, requested=None):
            return IF

        def resolve_link_interface(self, requested=None):
            return IF

        def scan(self, requested=None):
            raise AssertionError("not asked")

        def source_label(self, interface):
            return "structural"

        def read_link(self, interface):
            return Link(connected=True, bssid=addr(1), ssid="synth", freq_mhz=5180)

        def stations(self, interface):
            asked.append(interface)
            return [
                Station(mac=addr(9), signal_dbm=-40.0, tx_retries=99),
                Station(mac=addr(1), signal_dbm=-55.0, signal_avg_dbm=-56.0,
                        tx_bitrate=Bitrate(mbps=300.0, mcs=15), rx_bitrate=Bitrate(mbps=54.0),
                        tx_retries=7, tx_failed=2, beacon_loss=1, rx_bytes=10, tx_bytes=20,
                        associated_at_boottime_s=12.5),
            ]

    assert sampled(Structural()) == {
        "connected": True, "bssid": addr(1), "ssid": "synth", "freq_mhz": 5180,
        "signal_dbm": -55.0, "signal_avg_dbm": -56.0,
        "tx_bitrate_mbps": 300.0, "rx_bitrate_mbps": 54.0, "tx_mcs": 15, "rx_mcs": None,
        "tx_retries": 7, "tx_failed": 2, "beacon_loss": 1, "rx_bytes": 10, "tx_bytes": 20,
        "associated_at_boottime_s": 12.5,
    }
    assert asked == [IF]


# --- contract: the text the parser reads --------------------------------------


def test_three_records_are_three_records_in_their_order():
    dump = (record(11, *FIELDS)
            + record(12, *replaced(FIELDS, "signal:", "signal:  \t-70 dBm"))
            + record(13, *FIELDS))
    stations = TextScanner(dump=dump).stations(IF)
    assert [s.mac for s in stations] == [addr(11), addr(12), addr(13)]
    assert [s.signal_dbm for s in stations] == [-61.0, -70.0, -61.0]
    assert sampled(TextScanner(dump=dump, link=12))["signal_dbm"] == -70.0


def test_a_peer_listed_before_the_access_point_is_not_taken():
    peer = replaced(FIELDS, "signal:", "signal:  \t-40 dBm")
    peer = replaced(peer, "tx retries", "tx retries:\t99")
    dump = record(9, *peer) + record(1, *FIELDS)
    sample = sampled(TextScanner(dump=dump, link=1))
    assert (sample["bssid"], sample["signal_dbm"], sample["tx_retries"]) == (addr(1), -61.0, 5)


@pytest.mark.parametrize("dropped, record_fields, sample_fields", [
    ("signal avg", {"signal_avg_dbm"}, {"signal_avg_dbm"}),
    ("rx bitrate", {"rx_bitrate"}, {"rx_bitrate_mbps", "rx_mcs"}),
    ("signal:", {"signal_dbm"}, {"signal_dbm"}),
], ids=["no signal avg", "no rx bitrate", "no signal"])
def test_a_missing_line_leaves_that_field_unknown_and_the_others_read(dropped, record_fields, sample_fields):
    full = values(parse_station_dump(record(1, *FIELDS))[0])
    part = values(parse_station_dump(record(1, *without(FIELDS, dropped)))[0])
    assert {k for k in full if full[k] != part[k]} == record_fields
    for k in record_fields:
        unknown = part[k]
        assert unknown is None or (isinstance(unknown, dict) and set(unknown.values()) == {None})
    full_sample = sampled(TextScanner(dump=record(1, *FIELDS)))
    part_sample = sampled(TextScanner(dump=record(1, *without(FIELDS, dropped))))
    assert {k for k in full_sample if full_sample[k] != part_sample[k]} == sample_fields
    assert all(part_sample[k] is None for k in sample_fields)


@pytest.mark.parametrize("signal", ["-61 [-61] dBm", "-61 dBm"], ids=["one chain", "no chains"])
def test_the_signal_is_the_first_number_with_one_chain_or_none(signal):
    s = parse_station_dump(record(1, *replaced(FIELDS, "signal:", "signal:  \t" + signal)))[0]
    assert s.signal_dbm == -61.0


def test_signal_avg_in_the_chain_form_and_as_a_plain_number_read_alike():
    chains = parse_station_dump(record(1, *replaced(FIELDS, "signal avg", "signal avg:\t-50 [-52, -51] dBm")))[0]
    plain = parse_station_dump(record(1, *replaced(FIELDS, "signal avg", "signal avg:\t-50 dBm")))[0]
    assert chains.signal_avg_dbm == plain.signal_avg_dbm == -50.0
    assert values(chains) == values(plain)


@pytest.mark.parametrize("rate, expected", [
    ("300.0 MBit/s MCS 15 40MHz short GI", (300.0, 15, None, 40, True)),
    ("5764.7 MBit/s 320MHz EHT-MCS 13 EHT-NSS 2 EHT-GI 0", (5764.7, 13, 2, 320, None)),
], ids=["HT with a width", "EHT 320MHz"])
def test_a_bitrate_line_with_its_width(rate, expected):
    tx = parse_station_dump(record(1, *replaced(FIELDS, "tx bitrate", "tx bitrate:\t" + rate)))[0].tx_bitrate
    assert (tx.mbps, tx.mcs, tx.nss, tx.width_mhz, tx.short_gi) == expected


def test_a_header_line_alone_is_one_record_with_every_field_unknown():
    text = header(1) + "\n"
    (only,) = parse_station_dump(text)
    known = {k: v for k, v in values(only).items() if k not in ("mac", "interface")}
    assert (only.mac, only.interface) == (addr(1), IF)
    for v in known.values():
        assert v is None or (isinstance(v, dict) and set(v.values()) == {None})
    sample = sampled(TextScanner(dump=text, link=1))
    assert (sample["connected"], sample["bssid"]) == (True, addr(1))
    assert all(sample[k] is None for k in SAMPLE_STATION_FIELDS)


def test_mesh_and_ibss_lines_the_parser_does_not_know_change_nothing():
    extra = ("mesh llid:\t0", "mesh plid:\t0", "mesh plink:\tESTAB",
             "mesh airtime link metric:\t100", "mesh local PS mode:\tACTIVE",
             "mesh peer PS mode:\tACTIVE", "mesh non-peer PS mode:\tACTIVE",
             "toffset:\t123 us", "airtime weight:\t256")
    plain = parse_station_dump(record(1, *FIELDS))
    mesh = parse_station_dump(record(1, *FIELDS, *extra))
    assert [values(s) for s in mesh] == [values(s) for s in plain]


def test_a_field_only_some_drivers_print_changes_nothing_else():
    """"short slot time" is printed by some drivers and not others."""
    at = FIELDS.index("beacon interval:100") + 1
    with_it = FIELDS[:at] + ("short slot time:yes",) + FIELDS[at:]
    assert values(parse_station_dump(record(1, *with_it))[0]) == values(parse_station_dump(record(1, *FIELDS))[0])


# --- today's behaviour, not a requirement --------------------------------------


@pytest.mark.parametrize("dirty", [
    lambda text: text.replace("\n", "\r\n"),
    lambda text: text.replace("\n", "\r"),
    lambda text: text + "\tsignal av",
], ids=["CRLF", "bare CR", "trailing partial line"])
def test_today_line_endings_and_a_partial_last_line_read_like_the_clean_text(dirty):
    clean = record(1, *FIELDS)
    assert [values(s) for s in TextScanner(dump=dirty(clean)).stations(IF)] == \
        [values(s) for s in TextScanner(dump=clean).stations(IF)]


def test_today_an_80p80_width_is_unknown():
    rate = "1733.3 MBit/s VHT-MCS 9 80P80MHz VHT-NSS 2"
    tx = parse_station_dump(record(1, *replaced(FIELDS, "tx bitrate", "tx bitrate:\t" + rate)))[0].tx_bitrate
    assert (tx.mbps, tx.mcs, tx.nss, tx.width_mhz) == (1733.3, 9, 2, None)


def test_today_an_upper_case_header_address_is_lower_cased_and_matched():
    text = "\n".join([header(1, addr(1).upper()), *("\t" + f for f in FIELDS)]) + "\n"
    assert addr(1).upper() in text
    (only,) = parse_station_dump(text)
    assert only.mac == addr(1)
    assert sampled(TextScanner(dump=text, link=1))["signal_dbm"] == -61.0


# --- multi-link text ------------------------------------------------------------


def test_multi_link_text_does_not_break_parsing():
    """The real multi-link layout is not known here: no capture of it exists.
    This asserts only that a device-level address line and per-link
    sub-blocks give ONE record - not which signal or rate wins."""
    text = "\n".join([
        header(20), "\tauthorized:\tyes", "\tMLD address:\t" + addr(20),
        "\ttx retries:\t5", "\tassociated at [boottime]:\t100.500s",
        "\tlink 0:", "\t\tlink addr:\t" + addr(21), "\t\tsignal:\t-50 dBm",
        "\t\ttx bitrate:\t2401.9 MBit/s 160MHz EHT-MCS 11 EHT-NSS 2 EHT-GI 0",
        "\tlink 1:", "\t\tlink addr:\t" + addr(22), "\t\tsignal:\t-70 dBm",
        "\t\ttx bitrate:\t100.0 MBit/s 20MHz EHT-MCS 3 EHT-NSS 1 EHT-GI 0",
    ]) + "\n"
    stations = TextScanner(dump=text).stations(IF)
    assert [s.mac for s in stations] == [addr(20)]
