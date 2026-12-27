"""Numbers no card and no element can carry are unknown, wherever they come
from: the text of a scan, a stored scan, or a model some other code built.

The bounds are glimta.core.bounds'. The addresses are made up and locally
administered, built from parts; the names are made up too."""

from __future__ import annotations

import json
import math
import subprocess
import sys
from pathlib import Path

import pytest

from glimta.core import bounds, spectrum
from glimta.core.models import Network, ScanResult
from glimta.core.scan_schema import InvalidScanRecord, read_record, validate
from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.phy_parser import parse_iw_phy
from glimta.core.scanner.station_parser import parse_station_dump
from glimta.web import chart
from glimta.web.app import scan_payload

ROOT = Path(__file__).resolve().parent.parent


def address(last: int) -> str:
    return ":".join(["02", "00", "5e", "00", "53", f"{last:02x}"])


BEFORE, OWN, AFTER, ADDED = (address(n) for n in (1, 2, 3, 4))


# --- the function ------------------------------------------------------------

RANGES = [
    (bounds.signal_dbm, -130, 30),
    (bounds.frequency_mhz, 100, 100_000),
    (bounds.octet, 0, 255),
    (bounds.two_octets, 0, 65_535),
    (bounds.mlo_link_id, 0, 14),
    (bounds.seconds, 0, 9_999_999_999),
    (bounds.rate_mbps, 0, 100_000),
    (bounds.counter, 0, 2**64 - 1),
]
FUNCTIONS = [bound for bound, _low, _high in RANGES] + [bounds.channel_width_mhz]


@pytest.mark.parametrize("bound, low, high", RANGES, ids=[r[0].__name__ for r in RANGES])
def test_both_ends_are_inside_and_the_next_number_is_not(bound, low, high):
    for inside in (low, low + 1, high - 1, high):
        assert bound(inside) == inside and type(bound(inside)) is int
    assert bound(low - 1) is None and bound(high + 1) is None
    assert bound(low + 0.5) == low + 0.5 and bound(low - 0.5) is None


def test_a_channel_width_is_one_the_model_knows():
    assert [w for w in range(-1, 400) if bounds.channel_width_mhz(w) is not None] == [20, 40, 80, 160, 320]


@pytest.mark.parametrize("bound", FUNCTIONS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("value", [None, True, False, math.nan, math.inf, -math.inf, "20", "", [20], 10**400],
                         ids=["none", "true", "false", "nan", "inf", "-inf", "digits", "empty", "list", "huge"])
def test_what_is_not_a_number_in_range_is_unknown(bound, value):
    assert bound(value) is None


# --- the scan text -----------------------------------------------------------


def block(bssid: str, freq: object, signal: object, name: str, *elements: str) -> str:
    return (f"BSS {bssid}(on wlan0)\n\tlast seen: 4990.000s [boottime]\n\tfreq: {freq}\n"
            f"\tcapability: ESS Privacy (0x0011)\n\tsignal: {signal} dBm\n\tSSID: {name}\n" + "".join(elements))


def load(stations: object, utilisation: object) -> str:
    return f"\tBSS Load:\n\t\t * station count: {stations}\n\t\t * channel utilisation: {utilisation}/255\n"


def vht(segment1: object, segment2: object = 0) -> str:
    return ("\tVHT operation:\n\t\t * channel width: 1 (80 MHz)\n"
            f"\t\t * center freq segment 1: {segment1}\n\t\t * center freq segment 2: {segment2}\n")


def ht(primary: object, offset: str = "no secondary") -> str:
    return f"\tHT operation:\n\t\t * primary channel: {primary}\n\t\t * secondary channel offset: {offset}\n"


def rsn(akms: str, group: str = "CCMP") -> str:
    return (f"\tRSN:\t * Version: 1\n\t\t * Group cipher: {group}\n\t\t * Pairwise ciphers: CCMP\n"
            f"\t\t * Authentication suites: {akms}\n")


HONEST = (block(BEFORE, "5180.0", "-50.00", "Orchard", load(3, 30), ht(36), rsn("PSK")),
          block(AFTER, "5220.0", "-60.00", "Harbour", load(5, 50), ht(44), rsn("SAE")))


def one_between(text: str) -> Network:
    """The network of `text`, read between two honest ones that stay as they are."""
    alone = [n.to_dict() for n in parse_scan("".join(HONEST))]
    before, network, after = parse_scan(HONEST[0] + text + HONEST[1])
    assert [before.to_dict(), after.to_dict()] == alone
    return network


@pytest.mark.parametrize("segment", [256, 1_000_000, 9_999_999_999])
def test_a_segment_no_octet_holds_gives_no_geometry(segment):
    network = one_between(block(OWN, "5180.0", "-70.00", "Lantern", vht(segment)))
    assert (network.width_mhz, network.center_freq_mhz, network.center_source) == (None, None, None)
    # The same as with the line left out.
    absent = one_between(block(OWN, "5180.0", "-70.00", "Lantern",
                               "\tVHT operation:\n\t\t * channel width: 1 (80 MHz)\n"))
    assert network == absent


@pytest.mark.parametrize("signal", [31, 10_000_000, 9_999_999_999, "-131.00", "9e99", "-5e1", "9e-99"])
def test_a_signal_no_receiver_reports_is_unknown(signal):
    assert one_between(block(ADDED, 5180, signal, "Lantern")).signal_dbm is None


@pytest.mark.parametrize("freq", ["9e99", "5180e0", 99, 100_001, 9_999_999_999])
def test_a_frequency_out_of_range_is_unknown(freq):
    network = one_between(block(ADDED, freq, "-70.00", "Lantern"))
    assert (network.freq_mhz, network.band, network.channel) == (None, None, None)


@pytest.mark.parametrize("value", [65_536, 9_999_999_999, "9e99"])
def test_the_load_counts_are_bounded(value):
    network = one_between(block(OWN, "5180.0", "-70.00", "Lantern", load(value, value)))
    assert (network.station_count, network.channel_utilisation) == (None, None)
    network = one_between(block(OWN, "5180.0", "-70.00", "Lantern", load(65_535, 256)))
    assert (network.station_count, network.channel_utilisation) == (65_535, None)


@pytest.mark.parametrize("element", [ht(256), ht(9_999_999_999), ht("9e99"),
                                     "\tDS Parameter set: channel 256\n", "\tDS Parameter set: channel 9e99\n"])
def test_a_channel_out_of_range_leaves_the_frequency_to_say_it(element):
    network = one_between(block(OWN, "5180.0", "-70.00", "Lantern", element))
    assert (network.channel, network.channel_source) == (36, "freq")


def test_a_boottime_that_is_not_seconds_is_unknown():
    text = block(OWN, "5180.0", "-70.00", "Lantern")
    for seen in ("-1.000s", "9e99s", "99999999999.000s"):
        assert one_between(text.replace("4990.000s", seen)).last_seen_boottime_s is None
    assert one_between(text).last_seen_boottime_s == 4990.0


@pytest.mark.parametrize("digits", [3, 190, 4301, 20_000])
def test_a_suite_number_no_selector_holds_is_unknown(digits):
    selector = "00-0f-ac:" + "9" * digits
    network = one_between(block(OWN, "5180.0", "-70.00", "Lantern", rsn(selector, group=selector)))
    assert (network.akm_suites, network.group_cipher) == ([], None)
    assert (network.encrypted, network.security) == (True, None)
    # A suite beside it that can be read still is.
    network = one_between(block(OWN, "5180.0", "-70.00", "Lantern", rsn(f"PSK {selector}")))
    assert (network.akm_suites, network.security) == (["PSK"], "WPA2")


def test_a_selector_at_the_top_of_its_octet_is_kept():
    network = one_between(block(OWN, "5180.0", "-70.00", "Lantern", rsn("00-0f-ac:255")))
    assert network.akm_suites == ["00-0F-AC:255"]


@pytest.mark.parametrize("digits", [11, 4301])
def test_an_overlong_length_in_an_ssid_line_is_no_exception(digits):
    assert one_between(block(OWN, "5180.0", "-70.00", f"<invalid: {'9' * digits} bytes: 41>")).hidden is False


@pytest.mark.parametrize("info", ["0x+1+1+1+1+1", "0x-1-1-1-1-1", "0x 1 1 1 1 1"])
def test_only_hex_digits_are_octets(info):
    network = one_between(block(OWN, "5955.0", "-70.00", "Lantern",
                                f"\tHE Operation:\n\t\t6 GHz Operation Information: {info}\n"))
    assert (network.width_mhz, network.center_freq_mhz) == (None, None)


def test_the_other_iw_readings_pass_the_same_bounds():
    link = parse_link(f"Connected to {OWN} (on wlan0)\n\tfreq: 9e99\n\tsignal: 10000000 dBm\n"
                      "\trx bitrate: 999999999.0 MBit/s MCS 256 30MHz NSS 256\n\tdtim period:\t256\n\tbeacon int:\t65536\n")
    assert (link.freq_mhz, link.signal_dbm, link.dtim_period, link.beacon_int_tu) == (None,) * 4
    assert (link.rx.mbps, link.rx.mcs, link.rx.nss, link.rx.width_mhz) == (None,) * 4
    station = parse_station_dump(f"Station {OWN} (on wlan0)\n\tsignal:  \t10000000 dBm\n\tbeacon interval:65536\n"
                                 "\ttx retries:\t-5\n\tassociated at [boottime]:\t-1.000s\n")[0]
    assert (station.signal_dbm, station.beacon_int_tu, station.tx_retries, station.associated_at_boottime_s) == (None,) * 4
    card = parse_iw_dev("phy#0\n\tInterface wlan0\n\t\tchannel 256 (99 MHz), width: 30 MHz\n")[0]
    assert (card.channel, card.freq_mhz, card.width_mhz) == (None, None, None)
    assert parse_iw_phy("Wiphy phy0\n\t\t\t* 2412 MHz [256] (20.0 dBm)\n")[0].channels == {}


# --- a stored scan -----------------------------------------------------------

STORED = {
    "freq_mhz": 9_999_999_999, "channel": 256, "width_mhz": 10**9, "center_freq_mhz": 9_999_999_999,
    "center_freq2_mhz": 9_999_999_999, "signal_dbm": 9_999_999_999, "last_seen_boottime_s": 1e300,
    "age_s": 1e300, "generation": 256, "station_count": 65_536, "channel_utilisation": 256,
}


def stored(**changed: object) -> dict:
    """A record as json.loads gives it, its first network changed."""
    good = Network(bssid=OWN, ssid="Lantern", freq_mhz=5180, band="5", channel=36, width_mhz=80, center_freq_mhz=5210,
                   center_freq2_mhz=5530, signal_dbm=-50.0, last_seen_boottime_s=4990.0, age_s=1.5, generation=6,
                   generation_basis={"ie": "he", "ignored": None}, station_count=3, channel_utilisation=30)
    record = ScanResult(networks=[good, Network(bssid=AFTER, ssid="Harbour", freq_mhz=5220, band="5", signal_dbm=-60.0,
                                                generation_basis={"ie": "no-generation-ie", "ignored": None})],
                        interface="wlan0", source="iw:wlan0", scanned_at="2026-01-01T10:00:00+00:00").to_dict()
    record["networks"][0].update(changed)
    return json.loads(json.dumps(record))


@pytest.mark.parametrize("field", sorted(STORED))
def test_an_out_of_range_number_in_a_stored_scan_is_unknown_and_the_scan_opens(field):
    honest = read_record(stored()).result.networks
    result = read_record(stored(**{field: STORED[field]})).result
    changed = result.networks[0]
    assert getattr(honest[0], field) is not None and getattr(changed, field) is None
    setattr(changed, field, getattr(honest[0], field))
    assert result.networks == honest
    scan_payload(result)


@pytest.mark.parametrize("field, value", [("signal_dbm", math.nan), ("signal_dbm", math.inf), ("age_s", math.inf),
                                          ("center_freq2_mhz", "5530")])
def test_what_is_not_a_finite_number_in_a_stored_scan_is_unknown_too(field, value):
    assert getattr(read_record(stored(**{field: value})).result.networks[0], field) is None


@pytest.mark.parametrize("field, value", [("signal_dbm", "strong"), ("channel", True), ("freq_mhz", 5180.5), ("age_s", -1)])
def test_a_value_the_gate_refused_before_is_still_refused(field, value):
    """By validate(), the strict check. Reading a file no longer refuses it:
    the value is unknown and the scan opens, like every number out of range."""
    with pytest.raises(InvalidScanRecord):
        validate(stored(**{field: value}))
    assert getattr(read_record(stored(**{field: value})).result.networks[0], field) is None


def test_a_stored_scan_in_range_is_read_unchanged():
    record = stored()
    assert read_record(record).result.to_dict() == record


# --- the drawing code, given the model directly ------------------------------

SECONDS_ALLOWED = 2.0
#: What the drawing functions are given: nothing here passed a parser or the
#: stored-scan reader.
DRAWN = {
    "signal": "Network(bssid='a', freq_mhz=5180, band='5', width_mhz=80, center_freq_mhz=5210, signal_dbm=9999999999)",
    "negative-signal": "Network(bssid='a', freq_mhz=5180, band='5', signal_dbm=-1e18)",
    "centre": "Network(bssid='a', freq_mhz=5180, band='5', width_mhz=80, center_freq_mhz=50000004999, signal_dbm=-50)",
    "width": "Network(bssid='a', freq_mhz=5180, band='5', width_mhz=10**10, center_freq_mhz=5210, signal_dbm=-50)",
    "frequency": "Network(bssid='a', freq_mhz=10**15, band='6', signal_dbm=-50)",
}
_CHILD = """
import json, sys, time
try:
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
except ImportError:
    pass
from glimta.core import spectrum
from glimta.core.models import Network
from glimta.web import chart
network = eval(sys.argv[1])
started = time.perf_counter()
spans = spectrum.spans([network])
axes = {p: spectrum.axis_for(spans, p) for p in spectrum.PANELS}
dbm_axis = spectrum.dbm_axis_for([network])
panels = chart.panels(spans, [network.to_dict()], axes, dbm_axis)
ticks = max(len(chart.channel_ticks(p, axes[p])) for p in spectrum.PANELS)
print(json.dumps({"seconds": time.perf_counter() - started, "axes": axes, "ticks": ticks,
                  "dbm": len(dbm_axis["ticks"]), "grid": max(len(p["dbm_grid"]) for p in panels)}))
"""


@pytest.mark.parametrize("network", list(DRAWN.values()), ids=list(DRAWN))
def test_the_drawing_code_is_bounded_whatever_the_model_holds(network):
    """In a child with a processor and a memory limit, so that a drawing
    function that lost its ceiling fails here instead of taking the machine."""
    done = subprocess.run([sys.executable, "-c", _CHILD, network], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-400:] or f"ended with {done.returncode}"
    drawn = json.loads(done.stdout)
    assert drawn["seconds"] < SECONDS_ALLOWED
    assert drawn["ticks"] <= 100 and drawn["dbm"] <= 17 and drawn["grid"] <= 17
    assert drawn["axes"] == {p: spectrum.axis_for([], p) for p in spectrum.PANELS}  # nothing was stretched


def test_channel_ticks_walks_only_what_a_panel_can_cover():
    axis = {"low_mhz": -10**12, "high_mhz": 10**12, "extended": True}
    code = ("import time; from glimta.web import chart; started = time.perf_counter(); "
            f"ticks = len(chart.channel_ticks('5', {axis!r})); print(ticks, time.perf_counter() - started)")
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=15)
    ticks, seconds = done.stdout.split()
    assert float(seconds) < SECONDS_ALLOWED
    assert int(ticks) == len(chart.channel_ticks("5", dict(zip(("low_mhz", "high_mhz"), spectrum.axis_limits("5")))))


def test_every_geometry_an_octet_can_name_still_fits_on_its_axis():
    """The ceiling is above the widest channel at the largest segment index:
    a network the parser can produce is never left off its panel."""
    for band, base in (("5", 5000), ("6", 5950)):
        for segment in (1, 255):
            network = Network(bssid=OWN, freq_mhz=5180 if band == "5" else 5955, band=band, width_mhz=320,
                              center_freq_mhz=base + 5 * segment, signal_dbm=30)
            axis = spectrum.axis_for(spectrum.spans([network]), band)
            assert axis["low_mhz"] <= network.center_freq_mhz - 160 and network.center_freq_mhz + 160 <= axis["high_mhz"]
    assert spectrum.dbm_axis([bounds.SIGNAL_DBM[0], bounds.SIGNAL_DBM[1]])["ticks"] == list(range(-130, 31, 10))
