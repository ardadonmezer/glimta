"""Parser regression tests.

Every value here was verified by hand against the real `iw` output committed in
fixtures/. The point is to catch silent data loss when the parser is touched
later - especially field counts, generation inference and width disambiguation.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest
from fixture_files import every_recording

from glimta.core.scanner.iface import parse_iw_dev, scannable, select_interface
from glimta.core.scanner.errors import AmbiguousInterface
from glimta.core.scanner.iw_parser import parse_scan, split_blocks

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
AX56_SCAN = FIXTURES / "ax56-scan-2.4-5ghz.txt"
INTEL = FIXTURES / "intel-scan-2.4ghz.txt"
IW_DEV = FIXTURES / "intel-ax56-iw-dev.txt"
# From the first run on real hardware: a single-band adapter, and an `iw dev`
# capture in which one interface is associated and the other is not.
SINGLE_BAND = FIXTURES / "intel-scan-single-band.txt"
# The first recording containing an SSID padded with null bytes.
NULL_SSID = FIXTURES / "ax56-scan-null-ssid.txt"
# The WiFi 7 AP with every radio at once: 2.4, two separate 5 GHz radios and
# 6 GHz, next to ordinary home networks. The only recording that carries a 6 GHz
# Operation Information field.
ALL_RADIOS = FIXTURES / "wifi7-ap-scan-all-radios.txt"
SCAN_6GHZ = FIXTURES / "wifi7-ap-scan-6ghz-single-bss.txt"


def _networks(path: Path):
    return parse_scan(path.read_text(encoding="utf-8"))


def _by_bssid(path: Path):
    return {n.bssid: n for n in _networks(path)}


@pytest.fixture(scope="module")
def ax56_scan():
    return _by_bssid(AX56_SCAN)


@pytest.fixture(scope="module")
def intel():
    return _by_bssid(INTEL)


# --- block counts: the only sign of silent data loss ------------------------


def test_ax56_scan_network_count():
    networks = _networks(AX56_SCAN)
    assert len(networks) == 20
    assert len({n.bssid for n in networks}) == 20


def test_ax56_scan_hidden_count():
    assert sum(1 for n in _networks(AX56_SCAN) if n.hidden) == 7


def test_intel_network_count():
    assert len(_networks(INTEL)) == 5


def test_hidden_networks_have_null_ssid(ax56_scan):
    for network in ax56_scan.values():
        if network.hidden:
            assert network.ssid is None
        else:
            assert network.ssid is not None


# --- 802.11 generation inference -------------------------------------------


def test_ax56_scan_generation_distribution():
    distribution = Counter(n.generation for n in _networks(AX56_SCAN))
    assert dict(distribution) == {4: 6, 5: 5, 6: 6, None: 3}


def test_intel_generation_distribution():
    # be:dd:c2 carries no IEs in either fixture: the generation cannot be
    # derived, so it is not guessed.
    distribution = Counter(n.generation for n in _networks(INTEL))
    assert dict(distribution) == {4: 4, None: 1}


def test_vht_on_24ghz_does_not_count_as_wifi5(ax56_scan):
    """VHT on 2.4 GHz is vendor-specific; the generation must come from HT."""
    network = ax56_scan["04:d9:f5:83:7a:50"]
    assert network.band == "2.4"
    assert network.generation == 4
    # The basis is structure, not a sentence: HT decided it, VHT was seen and
    # deliberately not believed.
    assert network.generation_basis == {"ie": "ht", "ignored": "vht-on-2.4"}


def test_he_capabilities_alone_means_wifi6(ax56_scan):
    """iw 5.19 does not print HE operation; capabilities must be enough."""
    network = ax56_scan["a2:d9:f5:a5:cb:8d"]
    assert network.freq_mhz == 5500
    assert network.generation == 6


def test_generation_is_none_without_ies(ax56_scan):
    for bssid in ("be:dd:c2:6f:78:6a", "62:45:b7:81:f6:60", "62:45:b6:24:99:43"):
        assert ax56_scan[bssid].generation is None


# --- channel width ---------------------------------------------------------


def test_vht_width_zero_with_offset_above_is_40mhz(ax56_scan):
    """VHT op "0" alone does not decide 20 vs 40; the HT sec-offset does."""
    assert ax56_scan["7c:f1:7e:fd:70:da"].width_mhz == 40


def test_vht_width_zero_with_no_secondary_is_20mhz(ax56_scan):
    assert ax56_scan["04:d9:f5:83:7a:50"].width_mhz == 20


def test_width_is_none_without_ht_operation(ax56_scan):
    """No default 20 MHz is written."""
    network = ax56_scan["62:45:b7:81:f6:60"]
    assert network.width_mhz is None
    assert network.center_freq_mhz is None
    assert network.center_source is None


# --- VHT CCFS: width and centre frequency ----------------------------------


def test_ccfs_segment2_zero_means_80mhz(ax56_scan):
    """channel width=1 with segment2=0 -> 80 MHz, centre from segment1."""
    for bssid, center in (
        ("04:42:1a:ba:aa:24", 5290),  # 5260, segment1=58
        ("7c:f1:7e:fd:70:db", 5210),  # 5180, segment1=42
    ):
        network = ax56_scan[bssid]
        assert (network.width_mhz, network.center_freq_mhz) == (80, center)
        assert network.center_source == "vht"


def test_ccfs_segment_delta_of_eight_means_160mhz(ax56_scan):
    """channel width=1 alone is not 80 MHz: s1=106, s2=114 -> 160."""
    network = ax56_scan["a2:d9:f5:a5:cb:8d"]
    assert network.width_mhz == 160
    assert network.center_freq_mhz == 5570  # from segment2, not segment1
    assert network.center_source == "vht"
    # Occupies 5490-5650; centred on the primary (5500) it would be 5420-5580.
    assert network.center_freq_mhz - network.width_mhz // 2 == 5490
    assert network.center_freq_mhz + network.width_mhz // 2 == 5650


def test_all_six_networks_at_5500_are_160mhz(ax56_scan):
    wide = [n for n in ax56_scan.values() if n.freq_mhz == 5500]
    assert len(wide) == 6
    assert all(n.width_mhz == 160 and n.center_freq_mhz == 5570 for n in wide)


def test_40mhz_centre_shifts_towards_secondary_channel(ax56_scan):
    """secondary channel offset "above" -> centre is primary + 10 MHz."""
    network = ax56_scan["7c:f1:7e:fd:70:da"]
    assert (network.freq_mhz, network.width_mhz) == (2432, 40)
    assert (network.center_freq_mhz, network.center_source) == (2442, "ht")


def test_20mhz_centre_equals_primary(ax56_scan):
    network = ax56_scan["04:d9:f5:83:7a:50"]
    assert (network.width_mhz, network.center_freq_mhz) == (20, 2437)
    assert network.center_source == "primary"


def test_vht_segment_formula_not_applied_on_24ghz(ax56_scan):
    """segment1=6 exists on 2.4 GHz but no 5000+5*6=5030 centre is PRODUCED."""
    for bssid in ("04:d9:f5:83:7a:50", "04:d9:f5:a5:cb:81", "04:42:1a:ba:aa:21"):
        network = ax56_scan[bssid]
        assert network.center_source != "vht"
        assert network.center_freq_mhz == 2437


def test_vht_geometry_is_refused_on_24ghz_even_when_it_would_compute():
    """SYNTHETIC, and covering a hole every fixture leaves open.

    Real 2.4 GHz BSSes all print "channel width: 0", which the VHT path drops
    before any band question arises - so on recorded data the guards are never
    reached and the test above passes whether or not they exist. This block sets
    width code 1 with segment1=6, the shape a vendor extension would need for
    the bug to appear: without the guards the 5 GHz formula yields
    5000 + 5*6 = 5030 MHz as the centre of a 2.4 GHz network.

    Two independent guards refuse it - the band check in _vht_geometry and the
    missing 2.4 GHz entry in _SEGMENT_BASE - so removing either one alone leaves
    behaviour unchanged. What is pinned here is the behaviour, not either guard:
    removing BOTH is what this test catches, and nothing else does.
    """
    text = (
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        "\tfreq: 2437\n"
        "\tsignal: -50.00 dBm\n"
        "\tSSID: vendor-vht\n"
        "\tDS Parameter set: channel 6\n"
        "\tHT operation:\n"
        "\t\t * primary channel: 6\n"
        "\t\t * secondary channel offset: no secondary\n"
        "\t\t * STA channel width: 20 MHz\n"
        "\tVHT operation:\n"
        "\t\t * channel width: 1 (80 MHz)\n"
        "\t\t * center freq segment 1: 6\n"
        "\t\t * center freq segment 2: 0\n"
    )
    network = parse_scan(text)[0]
    assert network.band == "2.4"
    assert network.center_freq_mhz == 2437  # not 5030
    assert network.center_source == "primary"
    assert (network.width_mhz, network.generation) == (20, 4)


def test_vht_unused_when_segment1_is_zero(ax56_scan):
    """7c:f1:7e:fd:70:da: segment1=0 -> no VHT geometry, falls back to HT."""
    assert ax56_scan["7c:f1:7e:fd:70:da"].center_source == "ht"


# --- HE Operation: 6 GHz geometry ------------------------------------------
#
# On 6 GHz there is no HT and no VHT operation IE, so until this path existed
# every 6 GHz network came back with width_mhz=None. The values below were read
# by hand out of the octets in the fixture and cross-checked against the lines
# iw decoded from them.


@pytest.fixture(scope="module")
def all_radios():
    return _by_bssid(ALL_RADIOS)


LUMEN_6GHZ = "a2:40:a0:e1:14:e6"


def test_6ghz_width_and_centre_come_from_he_operation(all_radios):
    """The gap this whole path exists to close.

    0x4107474f01 -> primary 65, control 0x07 (width code 3, duplicate beacon),
    segment 0 = 71, segment 1 = 79. Code 3 is "160 or 80+80" and does not
    choose; |79-71| = 8 does, the same way it does under VHT.
    """
    network = all_radios[LUMEN_6GHZ]
    assert (network.band, network.freq_mhz, network.channel) == ("6", 6275, 65)
    assert network.width_mhz == 160
    assert network.center_freq_mhz == 6345  # 5950 + 5*79, from segment 1
    assert network.center_freq2_mhz is None


def test_6ghz_inferred_width_says_so_in_the_centre_source(all_radios):
    """The width was not stated, it was worked out - and the data says which."""
    assert all_radios[LUMEN_6GHZ].center_source == "he-6ghz-inferred"


def test_6ghz_160mhz_block_contains_its_primary_channel(all_radios):
    """Sanity on the arithmetic: 6265-6425 has to contain the primary, 6275."""
    network = all_radios[LUMEN_6GHZ]
    low = network.center_freq_mhz - network.width_mhz // 2
    high = network.center_freq_mhz + network.width_mhz // 2
    assert (low, high) == (6265, 6425)
    assert low < network.freq_mhz < high


def test_eht_320mhz_capability_is_not_read_as_the_current_width(all_radios):
    """"320MHz in 6GHz Supported" is what the radio CAN do, not what it IS doing.

    The two are one line apart in the fixture and mixing them up would look
    like a fix rather than a bug: the capability says 320, the operation field
    says 160, and the operation field is the one describing this beacon.
    """
    blocks = [b for b in split_blocks(ALL_RADIOS.read_text(encoding="utf-8"))
              if LUMEN_6GHZ in b.splitlines()[0]]
    assert len(blocks) == 1
    assert "320MHz in 6GHz Supported" in blocks[0]
    assert all_radios[LUMEN_6GHZ].width_mhz == 160


def test_the_other_radios_in_the_same_recording_are_untouched(all_radios):
    """The new path must not capture networks the old ones already answered.

    Same AP, four radios: 2.4 GHz (HT), 5 GHz at 5200 (HT 40) and 5765 (20),
    6 GHz (the new path). If _he_6ghz_geometry ran too early or too widely,
    these are what would change.
    """
    assert (all_radios["a6:40:a0:e1:14:e2"].width_mhz,
            all_radios["a6:40:a0:e1:14:e2"].center_source) == (20, "primary")
    assert (all_radios["a6:40:a0:e1:14:e3"].width_mhz,
            all_radios["a6:40:a0:e1:14:e3"].center_source) == (40, "ht")
    assert (all_radios["a6:40:a0:e1:14:e4"].width_mhz,
            all_radios["a6:40:a0:e1:14:e4"].center_source) == (20, "primary")
    assert all(n.center_source not in ("he-6ghz", "he-6ghz-inferred")
               for n in all_radios.values() if n.band != "6")


def _he_6ghz_block(field, extra="", freq=6275, header="HE Operation"):
    """A minimal 6 GHz BSS carrying one HE Operation field.

    Synthetic, and it has to be: the recordings contain exactly one 6 GHz
    Operation Information field, width code 3. Every other code, and every way
    the field can be malformed, exists only here.
    """
    return (
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        f"\tfreq: {freq}\n"
        "\tsignal: -60.00 dBm\n"
        "\tSSID: six\n"
        f"\t{header}:\n"
        "\t\tHE Operation Parameters: (0x023ff4)\n"
        "\t\t\t6 GHz Operation Information Present\n"
        f"\t\t6 GHz Operation Information: {field}\n"
        + extra
    )


@pytest.mark.parametrize(
    "field, width, center",
    [
        # primary 65, control = width code, segment 0 = 71, segment 1 = 0.
        ("0x4100470000", 20, 6305),
        ("0x4101470000", 40, 6305),
        ("0x4102470000", 80, 6305),
    ],
)
def test_6ghz_width_codes_below_three_are_stated_not_inferred(field, width, center):
    """Codes 0-2 name a width outright, so the source says he-6ghz, not -inferred.

    These three come from the octets alone. What iw prints for them has never
    been seen - only code 3 appears in any recording - which is exactly why the
    hex is read instead of the decoded English.
    """
    network = parse_scan(_he_6ghz_block(field))[0]
    assert (network.width_mhz, network.center_freq_mhz) == (width, center)
    assert network.center_source == "he-6ghz"


def test_6ghz_code_three_with_far_apart_segments_is_80_plus_80():
    """|s1-s0| = 24: two separate 80 MHz ranges, not one 160."""
    # primary 65, control 3, segment 0 = 71, segment 1 = 95.
    network = parse_scan(_he_6ghz_block("0x410347 5f00".replace(" ", "")))[0]
    assert (network.width_mhz, network.center_freq_mhz) == (80, 6305)
    assert network.center_freq2_mhz == 6425  # 5950 + 5*95
    assert network.center_source == "he-6ghz-inferred"


@pytest.mark.parametrize(
    "field, why",
    [
        ("0x4103470000", "code 3 needs segment 1; zero is not a centre"),
        ("0x4103474b00", "|75-71| = 4 is neither 160 nor 80+80"),
        ("0x41034757 00".replace(" ", ""), "|87-71| = 16 is defined for neither"),
    ],
)
def test_6ghz_undefined_segment_combinations_produce_nothing(field, why):
    """Nothing is guessed: an undefined pair leaves the network without width."""
    network = parse_scan(_he_6ghz_block(field))[0]
    assert (network.width_mhz, network.center_freq_mhz) == (None, None), why
    assert network.center_source is None


def test_6ghz_octets_disagreeing_with_iws_own_lines_produce_nothing():
    """Two readings of the same field, and no way to tell which one is wrong.

    The octets say segment 0 = 71; the decoded line says 77. One of them is
    misread, so no geometry is produced rather than a coin toss. A machine that
    prints this is broken in a way we cannot see from here.
    """
    extra = ("\t\t\tPrimary Channel: 65\n"
             "\t\t\tCenter Frequency Segment 0: 77\n"
             "\t\t\tCenter Frequency Segment 1: 79\n")
    network = parse_scan(_he_6ghz_block("0x4103474f01", extra))[0]
    assert network.width_mhz is None
    assert network.center_source is None


def test_6ghz_agreeing_lines_do_not_get_in_the_way():
    """The same block with the lines iw actually prints: unchanged answer."""
    extra = ("\t\t\tPrimary Channel: 65\n"
             "\t\t\tChannel Width: 80+80 or 160 MHz\n"
             "\t\t\tDuplicate Beacon: True\n"
             "\t\t\tRegulatory Info: 0\n"
             "\t\t\tCenter Frequency Segment 0: 71\n"
             "\t\t\tCenter Frequency Segment 1: 79\n"
             "\t\t\tMinimum Rate: 1\n")
    network = parse_scan(_he_6ghz_block("0x4107474f01", extra))[0]
    assert (network.width_mhz, network.center_freq_mhz) == (160, 6345)
    assert network.center_source == "he-6ghz-inferred"


@pytest.mark.parametrize(
    "field",
    [
        "0x4103",            # truncated: two octets, not five
        "0x4107474f0100",    # six octets
        "0x",                # the prefix and nothing else
        "0x4107474f0g",      # not hexadecimal
        "4107474f01",        # no 0x prefix
        "(0x4107474f01)",    # bracketed, the way HE Operation Parameters prints
    ],
)
def test_a_malformed_field_yields_unknown_rather_than_an_exception(field):
    """Found by mutation testing, not by imagination.

    Shortening the length check left every test green, because every recorded
    and synthetic field is exactly five octets. A shorter one would have gone on
    to be unpacked into five names and raised ValueError - so one malformed
    beacon from one neighbour would have taken the whole scan down. The width of
    this field is the parser's, not the neighbour's.
    """
    network = parse_scan(_he_6ghz_block(field))[0]
    assert network.band == "6"          # the block still parses
    assert network.width_mhz is None    # it just has no geometry
    assert network.center_source is None


def test_the_presence_flag_is_not_the_field():
    """"6 GHz Operation Information Present" is a bit, not five octets.

    Both lines land in the same flattened list of children and one is a prefix
    of the other. Matching without requiring the colon would read the flag as
    the field and produce geometry out of nothing.
    """
    text = (
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        "\tfreq: 6275\n"
        "\tsignal: -60.00 dBm\n"
        "\tSSID: six\n"
        "\tHE Operation:\n"
        "\t\tHE Operation Parameters: (0x023ff4)\n"
        "\t\t\t6 GHz Operation Information Present\n"
    )
    network = parse_scan(text)[0]
    assert network.width_mhz is None
    assert network.center_source is None


def test_he_operation_is_found_whatever_its_capitalisation():
    """iw 6.17 prints "HE Operation"; 5.19 printed no HE operation IE at all.

    Case has already killed one feature silently in this project (an exact
    match for "EHT operation" never fired on 6.17's "EHT Operation:"). The
    geometry lookup does not repeat it.
    """
    for header in ("HE Operation", "HE operation", "he operation"):
        network = parse_scan(_he_6ghz_block("0x4107474f01", header=header))[0]
        assert network.width_mhz == 160, header
        assert network.center_source == "he-6ghz-inferred"


def test_the_6ghz_formula_is_not_applied_off_the_6ghz_band():
    """SYNTHETIC. The segment base 5950 belongs to 6 GHz and to nothing else.

    A 5 GHz BSS carrying this field would otherwise be given a centre a whole
    band away from where it transmits - the same failure the VHT band guard
    exists to prevent, arriving through a different door.
    """
    network = parse_scan(_he_6ghz_block("0x4107474f01", freq=5200))[0]
    assert network.band == "5"
    assert network.center_freq_mhz != 6345
    assert network.center_source != "he-6ghz-inferred"


# --- EHT Operation Info: the octets ----------------------------------------
#
# No caller yet - the geometry branch comes next. These pin the parsing itself,
# and in particular the two rules that no fixture will exercise on its own: the
# three-bit width mask, and the five-octet form that carries a Disabled
# Subchannel Bitmap.

# The WiFi 7 router's field, from the only recording that has one. Control 0x04,
# Center Frequency Segment 0 = 0x4f (79), Segment 1 = 0x3f (63).
WIFI7_ROUTER_320 = FIXTURES / "wifi7-router-scan-6ghz-320mhz.txt"


def _eht_children(path: Path):
    """The sub-lines of the EHT Operation element in a recording's first BSS."""
    from glimta.core.scanner.iw_parser import _entries, _first_ci

    block = split_blocks(path.read_text(encoding="utf-8"))[0]
    found = _first_ci(_entries(block), "EHT Operation")
    assert found is not None, "the recording has no EHT Operation element"
    return found[1]


def test_the_real_320mhz_field_parses_to_its_octets():
    """The one field of this kind that exists in the fixtures."""
    from glimta.core.scanner.iw_parser import _eht_octets

    assert _eht_octets(_eht_children(WIFI7_ROUTER_320)) == [0x04, 0x4F, 0x3F]


def test_the_width_table_turns_the_real_control_octet_into_320():
    """The only row of the table with a recording behind it.

    Codes 0-3 come from include/linux/ieee80211-eht.h and nothing else. This
    one is also what iw 6.17 decoded from the same octet, one line further
    down in the fixture, so the table and the decoder agree on it.
    """
    from glimta.core.scanner.iw_parser import (
        _EHT_CHAN_WIDTH_MASK,
        _EHT_WIDTH,
        _eht_octets,
    )

    control = _eht_octets(_eht_children(WIFI7_ROUTER_320))[0]
    assert _EHT_WIDTH[control & _EHT_CHAN_WIDTH_MASK] == 320
    assert "\t\t\tChannel Width: 320 MHz\n" in WIFI7_ROUTER_320.read_text(encoding="utf-8")


def test_the_width_mask_is_three_bits_wide():
    """HE's two-bit mask would read code 4 as code 0 and answer 20 MHz.

    Silent, plausible and wrong by a factor of sixteen - the failure this
    element was added to end. Kept as its own test because a mask is one
    character and nothing else here would notice it changing.
    """
    from glimta.core.scanner.iw_parser import _EHT_CHAN_WIDTH_MASK, _EHT_WIDTH

    assert 0x04 & _EHT_CHAN_WIDTH_MASK == 4
    assert 0x04 & 0b11 == 0
    assert _EHT_WIDTH[0] == 20  # what the narrower mask would have produced


def test_reserved_width_codes_are_absent_rather_than_guessed():
    """5-7 are reserved. A future meaning is not ours to invent."""
    from glimta.core.scanner.iw_parser import _EHT_WIDTH

    assert set(_EHT_WIDTH) == {0, 1, 2, 3, 4}


def test_the_bitmap_form_is_accepted_and_its_extra_octets_ignored():
    """SYNTHETIC. Five octets is the same field with the Disabled Subchannel
    Bitmap appended - present when bit 1 of EHT Operation Parameters is set.

    No recording here has one, and refusing the length would drop a valid
    320 MHz network in silence. The bitmap says which 20 MHz subchannels are
    switched off, not how wide the channel is, so the first three octets still
    carry the whole geometry.
    """
    from glimta.core.scanner.iw_parser import _eht_octets

    assert _eht_octets(["EHT Operation Info: 0x044f3fabcd"]) == [0x04, 0x4F, 0x3F]


@pytest.mark.parametrize("field, why", [
    ("0x044f", "two octets - shorter than the field"),
    ("0x044f3fab", "four octets - neither form"),
    ("0x044f3fabcdef", "six octets - past the bitmap"),
    ("0x044f3", "an odd number of digits"),
    ("044f3f", "no 0x prefix"),
    ("0xzz4f3f", "not hexadecimal"),
    ("", "empty"),
])
def test_a_field_that_is_not_one_of_the_two_lengths_yields_nothing(field, why):
    from glimta.core.scanner.iw_parser import _eht_octets

    assert _eht_octets([f"EHT Operation Info: {field}"]) is None, why


def test_an_absent_field_yields_nothing():
    """The WiFi 7 AP's case: an EHT Operation element with no Info sub-field.

    There is no "Present" line to consult - the label is there or it is not.
    """
    from glimta.core.scanner.iw_parser import _eht_octets

    assert _eht_octets(["EHT Operation Parameters: (0x04)"]) is None
    assert _eht_octets([]) is None


def test_the_abbreviated_label_is_the_one_that_is_read():
    """iw prints "EHT Operation Info", not "EHT Operation Information".

    A parser expecting the long spelling would miss the block entirely, which
    is how this element went unread until the WiFi 7 router recording arrived.
    """
    from glimta.core.scanner.iw_parser import _eht_octets

    assert _eht_octets(["EHT Operation Information: 0x044f3f"]) is None
    assert _eht_octets(["EHT Operation Info: 0x044f3f"]) == [0x04, 0x4F, 0x3F]


# --- EHT Operation Info: the geometry ---------------------------------------
#
# Still no caller - _parse_geometry picks this branch up in a later step - so
# the function is exercised directly. The two rules that matter most here are
# ones no fixture can reach on its own: the 6 GHz limit (the recordings' 5 GHz
# EHT elements carry no Info sub-field yet) and the segment-0/segment-1 choice
# (only one recorded field exists, and it is 320 MHz).

ALL_RADIOS_5GHZ_EHT = FIXTURES / "wifi7-ap-scan-all-radios.txt"


def _eht_block(field, freq=6295.0, header="EHT Operation", extra="", before=""):
    """A minimal BSS carrying one EHT Operation Info field.

    The EHT counterpart of _he_6ghz_block, and synthetic for the same reason:
    the recordings hold exactly one EHT Operation Info field, width code 4.
    Every other code, every malformed shape and every band but 6 GHz exists
    only here.

    `extra` holds the lines iw decodes out of the field, indented under it the
    way the WiFi 7 router recording indents them. `before` holds whole elements to
    put ahead of the EHT one, for the cases about which element answers.
    """
    return (
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        f"\tfreq: {freq}\n"
        "\tsignal: -60.00 dBm\n"
        "\tSSID: seven\n"
        + before
        + f"\t{header}:\n"
        "\t\tEHT Operation Parameters: (0x01)\n"
        f"\t\tEHT Operation Info: {field}\n"
        + extra
    )


def _eht_entries(*args, **kwargs):
    """_eht_block's entries, for the tests that call the helpers directly."""
    from glimta.core.scanner.iw_parser import _entries

    return _entries(_eht_block(*args, **kwargs))


def test_the_real_320mhz_field_becomes_a_centre_on_segment_one():
    """The WiFi 7 router, end to end through the geometry: 5950 + 5*63 = 6265."""
    from glimta.core.scanner.iw_parser import _entries, _eht_geometry

    entries = _entries(split_blocks(WIFI7_ROUTER_320.read_text(encoding="utf-8"))[0])
    assert _eht_geometry(entries, "6") == (320, 6265, None, "eht-6ghz")


@pytest.mark.parametrize("field, width", [
    ("0x034f3f", 160),
    ("0x044f3f", 320),
])
def test_the_wide_codes_take_their_centre_from_segment_one(field, width):
    """160 and 320 follow the standard's pattern: the wide centre is segment 1.

    Segment 0 (79) is the narrower sub-block holding the primary; segment 1
    (63) is the centre of the whole channel. Reading segment 0 here would give
    6345 - a plausible frequency, 80 MHz off, and nothing would say so.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry

    assert _eht_geometry(_eht_entries(field), "6") == (width, 6265, None, "eht-6ghz")


@pytest.mark.parametrize("field, width", [
    ("0x004f3f", 20),
    ("0x014f3f", 40),
    ("0x024f3f", 80),
])
def test_the_narrow_codes_take_their_centre_from_segment_zero(field, width):
    """SYNTHETIC. 20/40/80 are named by segment 0: 5950 + 5*79 = 6345.

    No recording holds a code below 4, so these three exist only here. The
    segment 1 the block also carries is deliberately non-zero, so a branch that
    read the wrong segment would answer 6265 rather than nothing.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry

    assert _eht_geometry(_eht_entries(field), "6") == (width, 6345, None, "eht-6ghz")


def test_the_second_centre_is_always_none():
    """802.11be has no 80+80, so the disjoint-range case cannot arise."""
    from glimta.core.scanner.iw_parser import _eht_geometry

    for field in ("0x004f3f", "0x024f3f", "0x034f3f", "0x044f3f"):
        assert _eht_geometry(_eht_entries(field), "6")[2] is None


@pytest.mark.parametrize("band", ["5", "2_4", None])
def test_nothing_outside_6ghz_is_read_from_this_element(band):
    """The band limit. 320 MHz is 6 GHz only; on 5 GHz EHT stops at 160 and VHT
    already states it. A 5 GHz answer here would be labelled "eht-6ghz" - a
    source field lying about the band it came from.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry

    assert _eht_geometry(_eht_entries("0x044f3f", freq=5765.0), band) is None


def test_without_the_band_limit_5ghz_would_answer_silently():
    """Why the limit is a check and not a comment.

    _segment_center knows 5 GHz (base 5000), so the arithmetic downstream of a
    missing limit succeeds and returns a frequency that looks like any other.
    """
    from glimta.core.scanner.iw_parser import _segment_center

    assert _segment_center("5", 0x3F) == 5315  # what the unguarded path returns
    assert _segment_center("6", 0x3F) == 6265


def test_the_recordings_already_carry_5ghz_eht_elements():
    """The limit guards a case that exists today, not a hypothetical one.

    Four EHT Operation elements on 5 GHz - 5200 twice, 5765 twice. None prints
    an Info sub-field yet, so nothing reaches the geometry now; a later
    firmware that adds one would walk straight into the band limit.
    """
    from glimta.core.models import band_for_freq
    from glimta.core.scanner.iw_parser import (
        _eht_geometry,
        _entries,
        _first,
        _first_ci,
        _plain_child,
    )

    seen = []
    for block in split_blocks(ALL_RADIOS_5GHZ_EHT.read_text(encoding="utf-8")):
        entries = _entries(block)
        found = _first_ci(entries, "EHT Operation")
        freq = _first(entries, "freq")
        if found is None or freq is None:
            continue
        band = band_for_freq(float(freq[0]))
        if band == "6":
            continue
        seen.append(float(freq[0]))
        assert _plain_child(found[1], "EHT Operation Info") is None
        assert _eht_geometry(entries, band) is None
    assert sorted(seen) == [5200.0, 5200.0, 5765.0, 5765.0]


@pytest.mark.parametrize("field, why", [
    ("0x034f00", "160 needs segment 1"),
    ("0x044f00", "320 needs segment 1"),
])
def test_a_wide_code_without_segment_one_resolves_to_nothing(field, why):
    """Segment 1 is the only segment that would do, and zero is not a centre.

    Segment 0 is present and would arithmetically produce 6345, which is what
    makes guessing tempting and wrong: it is the sub-block, not the channel.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry

    assert _eht_geometry(_eht_entries(field), "6") is None, why


@pytest.mark.parametrize("field", ["0x054f3f", "0x064f3f", "0x074f3f"])
def test_reserved_width_codes_resolve_to_nothing(field):
    """Codes 5-7 are reserved: an unknown width names no centre either."""
    from glimta.core.scanner.iw_parser import _eht_geometry

    assert _eht_geometry(_eht_entries(field), "6") is None


def test_an_absent_element_or_sub_field_resolves_to_nothing():
    """The WiFi 7 AP's shape. This is what lets the caller fall through to HE/VHT.

    Neither case is an error, so neither may raise or produce a partial answer.
    """
    from glimta.core.scanner.iw_parser import _entries, _eht_geometry

    no_element = _entries(
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n\tfreq: 6295.0\n\tSSID: seven\n"
    )
    assert _eht_geometry(no_element, "6") is None

    no_sub_field = _entries(
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        "\tfreq: 6295.0\n"
        "\tEHT Operation:\n"
        "\t\tEHT Operation Parameters: (0x04)\n"
    )
    assert _eht_geometry(no_sub_field, "6") is None


def test_the_geometry_branch_is_the_one_that_answers_for_this_ap():
    """The bug this element was added to fix, from the outside.

    The WiFi 7 router is a 320 MHz AP. Before EHT was consulted it parsed as 160 MHz
    centred on 6345, because HE's 6 GHz field cannot say 320 and describes the
    160 MHz half holding the primary instead - a wrong answer that looked
    exactly like a right one. This test is the inverse of the guard that stood
    here while the branch was unwired.
    """
    network = parse_scan(WIFI7_ROUTER_320.read_text(encoding="utf-8"))[0]
    assert network.center_source == "eht-6ghz"
    assert (network.width_mhz, network.center_freq_mhz) == (320, 6265)

    # What HE alone still says about the same beacon, one element lower down.
    from glimta.core.scanner.iw_parser import _entries, _he_6ghz_geometry

    entries = _entries(split_blocks(WIFI7_ROUTER_320.read_text(encoding="utf-8"))[0])
    assert _he_6ghz_geometry(entries, "6") == (160, 6345, None, "he-6ghz-inferred")


# --- EHT Operation Info: the cross-check ------------------------------------
#
# iw prints the field twice, as octets and as decoded lines. The octets are the
# source; the lines are read only to catch a disagreement, and a disagreement
# yields nothing rather than a choice between two readings.

#: The three lines iw 6.17 decodes under the WiFi 7 router's field, verbatim.
WIFI7_ROUTER_LINES = ("\t\t\tChannel Width: 320 MHz\n"
               "\t\t\tCenter Frequency Segment 0: 79\n"
               "\t\t\tCenter Frequency Segment 1: 63\n")


def test_the_real_recording_agrees_with_itself():
    """Positive control: all three lines match the octets they came from.

    Read from the fixture rather than from WIFI7_ROUTER_LINES, so the constant above
    cannot drift away from the recording without this failing.
    """
    from glimta.core.scanner.iw_parser import _eht_agrees, _eht_octets

    children = _eht_children(WIFI7_ROUTER_320)
    assert _eht_agrees(children, _eht_octets(children)) is True

    raw = WIFI7_ROUTER_320.read_text(encoding="utf-8")
    for line in WIFI7_ROUTER_LINES.splitlines(keepends=True):
        assert line in raw


@pytest.mark.parametrize("lines, why", [
    ("\t\t\tCenter Frequency Segment 0: 77\n", "segment 0: octets say 79"),
    ("\t\t\tCenter Frequency Segment 1: 71\n", "segment 1: octets say 63"),
    ("\t\t\tChannel Width: 160 MHz\n", "width: control 0x04 is 320"),
])
def test_a_line_contradicting_the_octets_produces_no_geometry(lines, why):
    """One of the two readings is wrong and nothing here can say which.

    Each case is a block that would otherwise answer (320, 6265) - so a
    cross-check that stopped running would return a full, plausible geometry.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry

    assert _eht_geometry(_eht_entries("0x044f3f", extra=lines), "6") is None, why


def test_the_lines_iw_actually_prints_do_not_get_in_the_way():
    """The same block with all three real lines: unchanged answer."""
    from glimta.core.scanner.iw_parser import _eht_geometry

    entries = _eht_entries("0x044f3f", extra=WIFI7_ROUTER_LINES)
    assert _eht_geometry(entries, "6") == (320, 6265, None, "eht-6ghz")


def test_absent_lines_prove_nothing_and_are_skipped():
    """A field with no decoded lines under it at all is still read.

    Nothing forces iw to print them, and their absence is not evidence of
    anything - the octets stand on their own.
    """
    from glimta.core.scanner.iw_parser import _eht_agrees, _eht_geometry

    assert _eht_agrees([], [0x04, 0x4F, 0x3F]) is True
    assert _eht_geometry(_eht_entries("0x044f3f"), "6") == (320, 6265, None, "eht-6ghz")


@pytest.mark.parametrize("lines, why", [
    ("\t\t\tChannel Width: 320 MHz\n", "the one spelling that has been seen"),
    ("\t\t\tChannel Width: 320MHz\n", "no space - the token is still 320"),
])
def test_the_width_line_is_compared_by_its_leading_number(lines, why):
    """No spelling is written down: the first token is read as an integer.

    HE leaves this line out of its cross-check entirely, because "80+80 or 160
    MHz" names no single number. EHT's prose names exactly one, so it can be
    checked without hard-coding how iw phrases it.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry

    entries = _eht_entries("0x044f3f", extra=lines)
    assert _eht_geometry(entries, "6") == (320, 6265, None, "eht-6ghz"), why


@pytest.mark.parametrize("lines", [
    "\t\t\tChannel Width: 80+80 or 160 MHz\n",
    "\t\t\tChannel Width: unknown\n",
    "\t\t\tChannel Width: \n",
])
def test_a_width_line_that_is_not_a_number_is_skipped(lines):
    """SYNTHETIC. Prose we cannot read is not evidence either way.

    Only "320 MHz" has ever been recorded, so how iw phrases the other four
    widths is unknown. Refusing an unreadable phrasing would drop a valid
    network over the wording of a line that is not even the source.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry

    entries = _eht_entries("0x044f3f", extra=lines)
    assert _eht_geometry(entries, "6") == (320, 6265, None, "eht-6ghz")


def test_a_width_line_checks_the_table_rows_no_recording_backs():
    """SYNTHETIC. Rows 0-3 of _EHT_WIDTH come from a kernel header alone.

    This is the only automatic defence they have. A wrong row makes iw's line
    and the table disagree on the first real AP of that width, and the network
    comes back unknown - visibly missing rather than quietly wrong.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry

    agreeing = _eht_entries("0x024f3f", extra="\t\t\tChannel Width: 80 MHz\n")
    assert _eht_geometry(agreeing, "6") == (80, 6345, None, "eht-6ghz")

    # What a wrong table row would look like from the outside.
    disagreeing = _eht_entries("0x024f3f", extra="\t\t\tChannel Width: 40 MHz\n")
    assert _eht_geometry(disagreeing, "6") is None


def test_a_segment_line_that_is_not_a_number_is_a_disagreement():
    """Unlike the width line, a segment line has one shape and it is digits.

    There is no phrasing to be unsure about here, so an unreadable value means
    the reading is broken, not that the line is uninformative.
    """
    from glimta.core.scanner.iw_parser import _eht_agrees, _eht_geometry

    lines = "\t\t\tCenter Frequency Segment 0: seventy-nine\n"
    assert _eht_agrees([lines.strip()], [0x04, 0x4F, 0x3F]) is False
    assert _eht_geometry(_eht_entries("0x044f3f", extra=lines), "6") is None


def test_a_reserved_code_leaves_the_width_line_with_nothing_to_check():
    """The table has no row for 5-7, so there is no expected width to compare.

    The cross-check says nothing rather than False, and the geometry refuses
    the code on its own - one rule, in one place.
    """
    from glimta.core.scanner.iw_parser import _eht_agrees, _eht_geometry

    lines = "\t\t\tChannel Width: 20 MHz\n"
    assert _eht_agrees([lines.strip()], [0x05, 0x4F, 0x3F]) is True
    assert _eht_geometry(_eht_entries("0x054f3f", extra=lines), "6") is None


# --- EHT Operation Info: the recordings -------------------------------------
#
# The branch is wired into _parse_geometry now, so these go through parse_scan
# and pin the whole answer rather than one function's return value. Two claims
# are being made and both need a recording behind them: the WiFi 7 router is read as
# 320 MHz, and nothing else in any recording moved.


@pytest.fixture
def wifi7_router():
    return {n.bssid: n for n in parse_scan(WIFI7_ROUTER_320.read_text(encoding="utf-8"))}


WIFI7_ROUTER_BSSID = "36:c5:99:e1:4a:a6"


def test_the_320mhz_ap_is_read_as_320mhz(wifi7_router):
    """The whole record, not just the width.

    Before: 160 MHz, centre 6345, source "he-6ghz-inferred".
    After:  320 MHz, centre 6265, source "eht-6ghz".
    """
    network = wifi7_router[WIFI7_ROUTER_BSSID]
    assert network.width_mhz == 320
    assert network.center_freq_mhz == 6265
    assert network.center_freq2_mhz is None
    assert network.center_source == "eht-6ghz"


def test_the_320mhz_ap_is_still_wifi_7(wifi7_router):
    """Generation comes from which IEs are present and is untouched by this.

    Pinned because the two answers are easy to confuse: EHT being present is
    what makes this WiFi 7, and EHT Operation Info being present is what makes
    it 320 MHz. The recording happens to have both.
    """
    network = wifi7_router[WIFI7_ROUTER_BSSID]
    assert network.generation == 7
    assert network.generation_basis == {"ie": "eht", "ignored": None}


def test_320mhz_block_contains_its_primary_channel(wifi7_router):
    """Sanity on the arithmetic: 6105-6425 has to contain the primary, 6295.

    The same check the 160 MHz case gets. It is what would have caught the old
    answer had the numbers not also been self-consistent: 6265-6425 around
    6295 is true as well, which is why this bug survived.
    """
    network = wifi7_router[WIFI7_ROUTER_BSSID]
    low = network.center_freq_mhz - network.width_mhz // 2
    high = network.center_freq_mhz + network.width_mhz // 2
    assert (low, high) == (6105, 6425)
    assert low < network.freq_mhz < high


def test_the_320mhz_capability_line_is_present_here_too(wifi7_router):
    """The counterpart to test_eht_320mhz_capability_is_not_read_as_the_current_width.

    Both recordings carry "320MHz in 6GHz Supported". On the WiFi 7 AP's radio the
    operating width is 160 and on this one it is 320 - so the pair proves the
    width comes from the operation field rather than from the capability line.
    Either test alone would pass with the two conflated.
    """
    raw = WIFI7_ROUTER_320.read_text(encoding="utf-8")
    assert "320MHz in 6GHz Supported" in raw
    assert wifi7_router[WIFI7_ROUTER_BSSID].width_mhz == 320


@pytest.mark.parametrize("path", [ALL_RADIOS, SCAN_6GHZ])
def test_the_wifi7_ap_6ghz_radio_still_answers_from_he(path):
    """THE REGRESSION TEST FOR THIS CHANGE.

    Both WiFi 7 AP recordings carry an EHT Operation element on their 6 GHz radio
    and neither carries an EHT Operation Info sub-field inside it. The branch
    has to fall through in silence and leave the answer to HE, unchanged: 160
    MHz, centre 6345, "he-6ghz-inferred". A branch that returned anything at
    all here - even the right width - would be inventing it.
    """
    from glimta.core.scanner.iw_parser import (
        _eht_geometry,
        _entries,
        _first_ci,
        _plain_child,
    )

    block = [b for b in split_blocks(path.read_text(encoding="utf-8"))
             if LUMEN_6GHZ in b.splitlines()[0]]
    assert len(block) == 1
    entries = _entries(block[0])

    # The element is there; the sub-field is not. Both halves matter: if the
    # element vanished from a re-recording this test would pass for the wrong
    # reason.
    found = _first_ci(entries, "EHT Operation")
    assert found is not None
    assert _plain_child(found[1], "EHT Operation Info") is None
    assert _eht_geometry(entries, "6") is None

    network = {n.bssid: n for n in parse_scan(path.read_text(encoding="utf-8"))}[LUMEN_6GHZ]
    assert (network.width_mhz, network.center_freq_mhz) == (160, 6345)
    assert network.center_source == "he-6ghz-inferred"


def test_no_5ghz_network_anywhere_gets_a_6ghz_source():
    """The band limit, from the outside, across every recording.

    Four 5 GHz radios in the corpus advertise EHT Operation - the WiFi 7 AP's
    5200 and 5765 pairs. None may come back with an "eht-" source: on 5 GHz the
    older elements already describe the channel, and a 6 GHz-named source on a
    5 GHz network would be wrong about the band whatever the numbers said.

    Whole-corpus rather than per-file because the claim is about the band, not
    about one recording, and because the single-BSS 6 GHz capture has no 5 GHz radio
    at all - a per-file version of this passes there by having nothing to check.
    """
    from glimta.core.scanner.iw_parser import _entries, _first_ci

    with_eht = 0
    for path in every_recording():
        raw = path.read_text(encoding="utf-8")
        by_bssid = {n.bssid: n for n in parse_scan(raw)}
        for block in split_blocks(raw):
            bssid = block.splitlines()[0].split()[1].split("(")[0]
            network = by_bssid.get(bssid)
            if network is None or network.band != "5":
                continue
            assert not (network.center_source or "").startswith("eht")
            assert network.center_source in ("vht", "ht", "primary", None)
            if _first_ci(_entries(block), "EHT Operation") is not None:
                with_eht += 1
    # 4 until 2026-09-17; ax56-scan-paired.txt
    # (AX56 dongle, two-card round) adds two more on 5500 MHz - neither
    # carries an Info sub-field either, so the per-network checks above
    # still hold for them.
    assert with_eht == 6, "the 5 GHz EHT elements the limit exists for"


def test_eht_is_asked_before_vht_as_well_as_before_he():
    """SYNTHETIC, and deliberately not something a standards-compliant AP emits.

    VHT does not exist on 6 GHz, so no recording can settle this order and
    removing the EHT branch from the front and re-inserting it after VHT
    changes no test. The order still encodes a decision, so it is named here.

    The rule is the one in _parse_geometry's docstring: newest element first,
    because the older ones describe the largest sub-block they are able to
    name. VHT's ceiling is 160 - it would answer 80 for this beacon, which is
    the same class of confident wrong answer HE gives for the WiFi 7 router. Note
    this inverts the VHT-before-HE reasoning one line down, where VHT wins by
    stating a width HE only hints at.
    """
    block = (
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        "\tfreq: 6295.0\n"
        "\tSSID: both\n"
        "\tVHT operation:\n"
        "\t\t * channel width: 1 (80 MHz)\n"
        "\t\t * center freq segment 1: 71\n"
        "\t\t * center freq segment 2: 0\n"
        "\tEHT Operation:\n"
        "\t\tEHT Operation Info: 0x044f3f\n"
    )
    network = parse_scan(block)[0]
    assert (network.width_mhz, network.center_freq_mhz) == (320, 6265)
    assert network.center_source == "eht-6ghz"

    # What VHT alone says about the same block, so the test cannot pass by the
    # VHT element being unreadable rather than by EHT being asked first.
    from glimta.core.scanner.iw_parser import _entries, _vht_geometry

    assert _vht_geometry(_entries(block), "6") == (80, 6305, None)


def test_a_5ghz_ap_that_does_print_the_info_field_still_answers_from_vht():
    """SYNTHETIC, and the case the band limit was written for.

    No recording carries an EHT Operation Info field on 5 GHz - the four 5 GHz
    EHT elements in the corpus print the element without it. A later firmware
    may add one, and _segment_center supports 5 GHz, so without the limit the
    arithmetic would succeed and hand back a centre labelled "eht-6ghz" on a
    5 GHz network. The limit is unit-tested against _eht_geometry directly;
    this is the same claim through parse_scan, where VHT has to win.

    5765 with segment 1 = 155 is 80 MHz centred on 5775. The EHT field is the
    WiFi 7 router's, which would say 320 MHz centred on 6265 - a frequency not even
    in this band, so a regression here is unmistakable.
    """
    vht = ("\tVHT operation:\n"
           "\t\t * channel width: 1 (80 MHz)\n"
           "\t\t * center freq segment 1: 155\n"
           "\t\t * center freq segment 2: 0\n")
    network = parse_scan(_eht_block("0x044f3f", freq=5765.0, before=vht))[0]
    assert network.band == "5"
    assert (network.width_mhz, network.center_freq_mhz) == (80, 5775)
    assert network.center_source == "vht"

    # Without the VHT element there is nothing left to answer, and the EHT
    # field still may not: unknown rather than a 6 GHz centre on a 5 GHz radio.
    bare = parse_scan(_eht_block("0x044f3f", freq=5765.0))[0]
    assert (bare.width_mhz, bare.center_freq_mhz, bare.center_source) == (None, None, None)


def test_no_recording_gains_or_loses_a_width():
    """Every fixture, every network: only the WiFi 7 router's answer changed.

    A whole-corpus count rather than a list of BSSIDs - a branch that captured
    networks it should not would show up here as a shifted total even where no
    named test covers that radio.

    The counts moved once, when the four WiFi 7 router width recordings were added,
    and the shape of the move is itself the claim. Three networks arrived
    reading "he-6ghz" where the corpus had none - the 20, 40 and 80 MHz
    captures, the first real APs to state a width code below 3 - and one more
    arrived reading "he-6ghz-inferred", the 160 MHz capture. What did NOT move
    is "eht-6ghz": it stayed at one. Four more EHT Operation elements entered
    the corpus and none of them produced EHT geometry, because none of them
    carries an Info sub-field. A branch that read the element rather than the
    sub-field would show up here as 5.
    """
    from collections import Counter

    sources = Counter()
    for path in every_recording():
        for network in parse_scan(path.read_text(encoding="utf-8")):
            sources[network.center_source] += 1
    # 2026-09-17: ax210-scan-paired.txt (AX210, two-card
    # round) adds two 6 GHz networks reading "he-6ghz-inferred"; eht-6ghz and
    # he-6ghz did not move.
    assert sources["eht-6ghz"] == 1
    assert sources["he-6ghz-inferred"] == 6
    assert sources["he-6ghz"] == 3


# --- the five widths: one radio, five recordings ----------------------------
#
# The WiFi 7 router's 6 GHz radio was captured five times with nothing changed
# between the runs but the channel width, set by hand in the router's own
# interface. One AP, one BSSID, one SSID, width as the only variable - a
# controlled experiment rather than five separate sightings.
#
# What that is worth is best measured against what stood here before. The whole
# corpus held exactly ONE 6 GHz Operation Information field and its width code
# was 3. Codes 0, 1 and 2 were exercised only by _he_6ghz_block, and those
# synthetic blocks were wrong in a way arithmetic could not catch: every one
# used primary 65 with segment 0 at 71, which puts the 20 MHz centre 30 MHz
# away from the channel the AP transmits on. No radio can emit that. The
# assertions passed because the formula was applied consistently to a beacon
# that cannot exist - verified arithmetic, unverified meaning. The synthetic
# tests are kept: they still cover the malformed and undefined shapes no real
# AP will hand us. They are simply no longer the only thing standing behind
# codes 0, 1 and 2.
#
# The set settles rows 0-3 of _EHT_WIDTH too, by failing to reach them - see
# test_the_eht_info_subfield_appears_only_where_he_cannot_speak for why that is
# a measurement and not a gap.

WIFI7_ROUTER_20 = FIXTURES / "wifi7-router-scan-6ghz-20mhz.txt"
WIFI7_ROUTER_40 = FIXTURES / "wifi7-router-scan-6ghz-40mhz.txt"
WIFI7_ROUTER_80 = FIXTURES / "wifi7-router-scan-6ghz-80mhz.txt"
WIFI7_ROUTER_160 = FIXTURES / "wifi7-router-scan-6ghz-160mhz.txt"
# WIFI7_ROUTER_320 is defined with the octet tests further up.

#: Every width recording, narrowest first. The 320 MHz one belongs in this
#: list as much as the others: it is the same radio on the same evening, and a
#: claim made about "the recordings" that quietly skipped it would be a claim
#: about four.
WIFI7_ROUTER_FIXTURES = (WIFI7_ROUTER_20, WIFI7_ROUTER_40, WIFI7_ROUTER_80, WIFI7_ROUTER_160, WIFI7_ROUTER_320)


def _wifi7_router_only(path: Path):
    """The single BSS in one width recording.

    Each capture was narrowed to the BSSID at the time it was taken - the mesh
    nodes on the same frequency carry no EHT and would only add noise. The
    count is asserted rather than assumed so that a re-recording containing
    more than one BSS fails here, loudly, instead of silently changing which
    network every test below is talking about.
    """
    networks = parse_scan(path.read_text(encoding="utf-8"))
    assert len(networks) == 1, f"{path.name} should hold exactly one BSS"
    assert networks[0].bssid == WIFI7_ROUTER_BSSID
    return networks[0]


@pytest.mark.parametrize(
    "path, width, center, source, whence",
    [
        (WIFI7_ROUTER_20, 20, 6375, "he-6ghz",
         "HE code 0, seg0 85 - at 20 MHz the segment IS the primary channel"),
        (WIFI7_ROUTER_40, 40, 6365, "he-6ghz",
         "HE code 1, seg0 83 - one 10 MHz step below the primary"),
        (WIFI7_ROUTER_80, 80, 6385, "he-6ghz",
         "HE code 2, seg0 87 - one 10 MHz step above it"),
        (WIFI7_ROUTER_160, 160, 6345, "he-6ghz-inferred",
         "HE code 3, resolved by |87 - 79| = 8, centre from seg1 79"),
        (WIFI7_ROUTER_320, 320, 6265, "eht-6ghz",
         "EHT code 4, centre from ccfs1 63 - HE cannot say 320 at all"),
    ],
    ids=["20", "40", "80", "160", "320"],
)
def test_each_configured_width_is_read_back_from_the_beacon(
    path, width, center, source, whence
):
    """Five widths set on the router, five widths read out of the beacon.

    The source column is half the assertion. Three different code paths produce
    these five answers - HE stating a width outright, HE's code 3 resolved by
    the distance between its segments, and EHT Operation Info - and a parser
    that returned the right number from the wrong element would be right by
    accident, which is exactly how the 320 MHz bug survived for as long as it
    did. center_freq2_mhz is None throughout: 80+80 is not what any of these
    are, and the 160 MHz case is the one that would claim otherwise if the
    segment distance were misread.
    """
    network = _wifi7_router_only(path)
    assert network.width_mhz == width, whence
    assert network.center_freq_mhz == center, whence
    assert network.center_freq2_mhz is None
    assert network.center_source == source, whence


@pytest.mark.parametrize(
    "path, low, high, primary",
    [
        (WIFI7_ROUTER_20, 6365, 6385, 6375),
        (WIFI7_ROUTER_40, 6345, 6385, 6375),
        (WIFI7_ROUTER_80, 6345, 6425, 6375),
        (WIFI7_ROUTER_160, 6265, 6425, 6375),
        (WIFI7_ROUTER_320, 6105, 6425, 6295),
    ],
    ids=["20", "40", "80", "160", "320"],
)
def test_every_width_block_contains_its_primary_channel(path, low, high, primary):
    """The same sanity check test_320mhz_block_contains_its_primary_channel
    makes, now across all five: a channel has to cover the frequency the AP
    transmits on.

    Worth stating what this check can and cannot do, because this project has
    already been fooled by it once. It is a necessary condition, not a
    sufficient one - the old wrong answer for the 320 MHz recording (160 MHz,
    6265-6425) contained the primary too. What it does catch is the class of
    error where a centre is read from the wrong segment: at 40 MHz, taking the
    centre from the primary instead of seg0 would give 6355-6395, which still
    contains 6375, but taking it from seg1 (zero) would land the block outside
    the band entirely.

    Note that the primary itself moved for the 320 MHz capture - the router
    picked channel 69 rather than 85 when it went that wide - so this is not
    five variations on one number.
    """
    network = _wifi7_router_only(path)
    assert network.freq_mhz == primary
    span = (network.center_freq_mhz - network.width_mhz // 2,
            network.center_freq_mhz + network.width_mhz // 2)
    assert span == (low, high)
    assert low <= network.freq_mhz <= high


def test_the_eht_info_subfield_appears_only_where_he_cannot_speak():
    """THE STRUCTURAL FINDING, and the reason rows 0-3 of _EHT_WIDTH are not a gap.

    All five recordings carry an EHT Operation element. Only one carries an EHT
    Operation Info sub-field inside it, and it is the 320 MHz one. The AP emits
    that sub-field exactly when HE cannot describe the channel and at no other
    time:

      20/40/80  HE states the width outright (codes 0, 1, 2) - nothing to add
      160       HE says "80+80 or 160" (code 3), the segment pair settles it
      320       HE cannot express 320 in any encoding - and here, only here,
                bit 0 of EHT Operation Parameters is set: 0x45 against 0x44

    So the field is not decoration that happens to be absent four times out of
    five. Its presence is governed, by the AP, by whether the older element can
    already carry the answer.

    The consequence for the width table is the point of writing this down.
    _EHT_WIDTH's rows 0-3 - EHT codes for 20, 40, 80 and 160 - cannot be
    confirmed against this hardware, and the reason is not that we failed to
    capture the right beacon. It is that those beacons do not exist: at those
    widths the AP declines to emit the field the codes live in. Rows 0-3 remain
    unverified, and the honest description of that is a measurement, not a hole
    in the test suite. What defends them is _eht_agrees comparing iw's decoded
    width line against the table, so a wrong row surfaces as a visibly unknown
    network rather than a quietly wrong width.
    """
    from glimta.core.scanner.iw_parser import _entries, _first_ci, _plain_child

    seen = {}
    for path in WIFI7_ROUTER_FIXTURES:
        entries = _entries(split_blocks(path.read_text(encoding="utf-8"))[0])

        found = _first_ci(entries, "EHT Operation")
        assert found is not None, f"{path.name} has no EHT Operation element"
        seen[path.name] = (
            _plain_child(found[1], "EHT Operation Parameters"),
            _plain_child(found[1], "EHT Operation Info"),
        )

    assert seen == {
        "wifi7-router-scan-6ghz-20mhz.txt": ("(0x44)", None),
        "wifi7-router-scan-6ghz-40mhz.txt": ("(0x44)", None),
        "wifi7-router-scan-6ghz-80mhz.txt": ("(0x44)", None),
        "wifi7-router-scan-6ghz-160mhz.txt": ("(0x44)", None),
        "wifi7-router-scan-6ghz-320mhz.txt": ("(0x45)", "0x044f3f"),
    }

    # 0x44 and 0x45 differ in bit 0, and IEEE80211_EHT_OPER_INFO_PRESENT is
    # 0x01. The one recording with the bit set is the one with the sub-field:
    # iw prints no line for the bit, so this is the only place the two can be
    # seen to agree.
    for name, (params, info) in seen.items():
        present = int(params.strip("()"), 16) & 0x01
        assert bool(present) == (info is not None), name


def test_the_four_narrow_recordings_answer_from_he_with_eht_present():
    """The counterpart from the parser's side: EHT is asked first and declines.

    _parse_geometry tries EHT before everything else. At 20, 40, 80 and 160 the
    element is there to be found and _eht_geometry still has to return None -
    the Info sub-field is what it reads, not the element. A branch that keyed
    off the element instead would answer for all four, and it would answer
    wrongly in a specific and ugly way: the first octet of "Basic EHT-MCS And
    Nss Set" or whatever else it landed on would be read as a width code.

    This is the same claim test_the_wifi7_ap_6ghz_radio_still_answers_from_he
    makes, from a second and unrelated vendor. The WiFi 7 AP's radios omit the
    sub-field because their firmware never emits it; the WiFi 7 router omits it
    because at these widths there is nothing for it to say. Two different
    reasons, one required behaviour.
    """
    from glimta.core.scanner.iw_parser import _eht_geometry, _entries

    for path in (WIFI7_ROUTER_20, WIFI7_ROUTER_40, WIFI7_ROUTER_80, WIFI7_ROUTER_160):
        entries = _entries(split_blocks(path.read_text(encoding="utf-8"))[0])
        assert _eht_geometry(entries, "6") is None, path.name

    entries = _entries(split_blocks(WIFI7_ROUTER_320.read_text(encoding="utf-8"))[0])
    assert _eht_geometry(entries, "6") == (320, 6265, None, "eht-6ghz")


def test_160mhz_is_the_second_independent_confirmation_of_the_inference():
    """The 160 MHz recording, and why it is the most valuable of the four.

    "he-6ghz-inferred" marks the one answer in this parser that the beacon does
    not state. HE width code 3 means "80+80 or 160 MHz" and stops there; the
    choice between them is made here, from |seg1 - seg0| == 8. That is a rule
    read out of the standard and applied to hardware, which is the shape of
    every mistake this file exists to catch.

    Until now it rested on one AP: the WiFi 7 AP, captured twice on the same
    radio. Two captures of one radio can only tell you the radio is consistent.
    This is a different vendor, a different chipset and a different band plan
    position - primary 85 with segments 87 and 79, against the WiFi 7 AP's
    primary 65 with segments 71 and 79 - and the inference lands on 160 MHz
    both times. The second independent confirmation, and the first where the
    router was deliberately SET to 160 MHz by hand, so the expected answer was
    known before the capture rather than inferred from it.

    The 80+80 arm stays synthetic and will almost certainly remain so: 802.11be
    dropped 80+80 and no 6 GHz AP is expected to emit it.
    """
    network = _wifi7_router_only(WIFI7_ROUTER_160)
    assert (network.width_mhz, network.center_freq_mhz) == (160, 6345)
    assert network.center_source == "he-6ghz-inferred"

    raw = WIFI7_ROUTER_160.read_text(encoding="utf-8")
    assert "\t\t6 GHz Operation Information: 0x5503574f01\n" in raw
    assert "\t\t\tChannel Width: 80+80 or 160 MHz\n" in raw
    assert "\t\t\tCenter Frequency Segment 0: 87\n" in raw
    assert "\t\t\tCenter Frequency Segment 1: 79\n" in raw

    # The two APs disagree about everything except the answer.
    wifi7_ap = _by_bssid(SCAN_6GHZ)[LUMEN_6GHZ]
    assert wifi7_ap.center_source == network.center_source
    assert (wifi7_ap.width_mhz, wifi7_ap.center_freq_mhz) == (160, 6345)
    assert wifi7_ap.freq_mhz != network.freq_mhz


@pytest.mark.parametrize(
    "path, primary, segment, printed",
    [
        (WIFI7_ROUTER_20, 85, 85, "20 MHz"),
        (WIFI7_ROUTER_40, 85, 83, "40 MHz"),
        (WIFI7_ROUTER_80, 85, 87, "80 MHz"),
    ],
    ids=["20", "40", "80"],
)
def test_what_iw_prints_for_the_three_width_codes_it_had_never_shown_us(
    path, primary, segment, printed
):
    """Two open questions about these fields, answered by measurement.

    First: is Center Frequency Segment 0 really the primary channel at 20 MHz?
    Yes - both are 85 - and the synthetic tests had it at 71 against a primary
    of 65, six channels adrift. At 40 and 80 it shifts by one 20 MHz step, down
    then up, because the primary sits in the upper half of the 40 MHz block and
    the lower half of the 80 MHz one.

    Second: what does iw actually write on the "Channel Width" line for codes 0,
    1 and 2? "20 MHz", "40 MHz", "80 MHz" - plain, and unlike code 3's "80+80 or
    160 MHz" each names a single number. Recording the spelling does not make it
    safe to parse, and nothing here starts parsing it: the octets stay the
    source. What it does is retire the sentence in _he_6ghz_geometry's comment
    that said these three spellings had never been seen.
    """
    from glimta.core.scanner.iw_parser import _entries, _first_ci, _plain_child

    entries = _entries(split_blocks(path.read_text(encoding="utf-8"))[0])
    found = _first_ci(entries, "HE Operation")
    assert found is not None
    assert _plain_child(found[1], "Primary Channel") == str(primary)
    assert _plain_child(found[1], "Center Frequency Segment 0") == str(segment)
    assert _plain_child(found[1], "Center Frequency Segment 1") == "0"
    assert _plain_child(found[1], "Channel Width") == printed


@pytest.mark.parametrize(
    "path", [WIFI7_ROUTER_20, WIFI7_ROUTER_40, WIFI7_ROUTER_80], ids=["20", "40", "80"]
)
def test_the_crosscheck_finally_runs_on_the_codes_below_three(path):
    """_he_6ghz_agrees had never once been exercised on codes 0, 1 or 2.

    _he_6ghz_block emits the hex line alone, so on those three branches every
    decoded line was absent and _he_6ghz_agrees skipped all of them and
    returned True without comparing anything. The function was covered; the
    comparison was not. These recordings print all four cross-checked lines,
    so the agreement is now real on every code the field can carry.

    Both directions are asserted. Agreement on the recording as it stands, and
    disagreement when one decoded line is edited to contradict the octets it
    came from - otherwise this passes just as well against a cross-check that
    always says yes.
    """
    from glimta.core.scanner.iw_parser import (
        _he_6ghz_agrees,
        _he_6ghz_octets,
        _entries,
        _first_ci,
    )

    raw = path.read_text(encoding="utf-8")
    children = _first_ci(_entries(split_blocks(raw)[0]), "HE Operation")[1]
    octets = _he_6ghz_octets(children)
    assert octets is not None
    assert _he_6ghz_agrees(children, octets) is True

    tampered = raw.replace("\t\t\tPrimary Channel: 85\n",
                           "\t\t\tPrimary Channel: 77\n")
    assert tampered != raw
    network = parse_scan(tampered)[0]
    assert network.width_mhz is None
    assert network.center_source is None


def test_the_320mhz_capability_line_tracks_the_configured_width_here():
    """An unexpected measurement, recorded because it constrains a tempting shortcut.

    "320MHz in 6GHz Supported" is an EHT CAPABILITIES bit - what the radio can
    do - and the existing WiFi 7 AP test uses it to show the operating width is
    not read from there. These five recordings say something sharper: on the
    WiFi 7 router the bit is only advertised while the radio is actually configured
    at 320 MHz. Narrow the channel and the capability disappears.

    So the line cannot be used as a width source in either direction. On the
    WiFi 7 AP it is set while the radio runs 160, and on this AP it is clear
    while the radio runs 160. A parser reading capabilities would be wrong
    about one of the two whichever way it chose. Only the operation elements
    say what the channel IS.
    """
    for path in (WIFI7_ROUTER_20, WIFI7_ROUTER_40, WIFI7_ROUTER_80, WIFI7_ROUTER_160):
        assert "320MHz in 6GHz Supported" not in path.read_text(encoding="utf-8")
    assert "320MHz in 6GHz Supported" in WIFI7_ROUTER_320.read_text(encoding="utf-8")

    # The WiFi 7 AP's radio, for contrast: capability set, operating width 160.
    raw = SCAN_6GHZ.read_text(encoding="utf-8")
    assert "320MHz in 6GHz Supported" in raw
    assert _by_bssid(SCAN_6GHZ)[LUMEN_6GHZ].width_mhz == 160


def test_only_the_width_changed_between_the_five_recordings():
    """One AP, five captures: the fields that must not move, do not.

    This is what makes the set a controlled experiment. If the router had also
    changed its BSS colour, its security or its band while the width was being
    stepped, each recording would be a different network and the comparison
    above would be five anecdotes. Signal strength and TSF are excluded - they
    move between any two beacons - and the primary channel is excluded because
    it genuinely did move at 320 MHz, which is itself part of the record.
    """
    fixed = {}
    for path in WIFI7_ROUTER_FIXTURES:
        network = _wifi7_router_only(path)
        fixed[path.name] = (network.ssid, network.hidden, network.band,
                            network.security, network.encrypted,
                            network.generation, network.generation_basis["ie"])
    assert len(set(fixed.values())) == 1, fixed
    assert next(iter(fixed.values())) == ("zpd", False, "6", "WPA3", True, 7, "eht")


# --- security --------------------------------------------------------------


def test_wpa_and_rsn_together_is_mixed_mode(ax56_scan):
    network = ax56_scan["8c:85:80:81:25:cc"]
    assert network.encrypted is True
    assert network.security == "WPA/WPA2"


def test_no_privacy_and_no_ie_is_open(ax56_scan):
    network = ax56_scan["be:dd:c2:6f:78:6a"]
    assert network.encrypted is False
    assert network.security == "Open"


def test_privacy_without_ie_leaves_type_unknown(ax56_scan):
    network = ax56_scan["62:45:b7:81:f6:60"]
    assert network.encrypted is True
    assert network.security is None


# --- channel source --------------------------------------------------------


def test_channel_from_ht_primary(ax56_scan):
    """5 GHz blocks carry no DS Parameter set, so HT operation primary is used."""
    network = ax56_scan["04:42:1a:ba:aa:24"]
    assert (network.channel, network.channel_source) == (52, "ht")


def test_channel_from_frequency_as_last_resort(ax56_scan):
    """5200 and 5825: neither DS nor HT, so it comes from the frequency."""
    assert (ax56_scan["62:45:b7:81:f6:60"].channel, ax56_scan["62:45:b7:81:f6:60"].channel_source) == (40, "freq")
    assert (ax56_scan["62:45:b6:24:99:43"].channel, ax56_scan["62:45:b6:24:99:43"].channel_source) == (165, "freq")


def test_ds_parameter_set_takes_priority(ax56_scan):
    network = ax56_scan["be:dd:c2:6f:78:6a"]
    assert (network.channel, network.channel_source) == (1, "ds")


def test_signal_is_not_rounded(ax56_scan):
    assert ax56_scan["8c:85:80:81:25:cc"].signal_dbm == -51.0


def test_special_characters_in_ssid_survive(ax56_scan):
    assert ax56_scan["f4:17:b8:75:fb:78"].ssid == "#Eephi-58E9D0"


# --- the "-- associated" suffix --------------------------------------------


def test_associated_suffix(intel):
    assert intel["04:d9:f5:a5:cb:81"].associated is True
    for bssid, network in intel.items():
        if bssid != "04:d9:f5:a5:cb:81":
            assert network.associated is False


def test_nothing_is_associated_in_the_ax56_scan(ax56_scan):
    assert not any(n.associated for n in ax56_scan.values())


# --- block splitting robustness --------------------------------------------


def test_last_block_closes_without_trailing_newline():
    text = AX56_SCAN.read_text(encoding="utf-8").rstrip("\n")
    assert len(parse_scan(text)) == 20


def test_empty_and_noisy_input():
    assert parse_scan("") == []
    assert parse_scan("command failed: No such device (-19)\n") == []


# --- interface detection ---------------------------------------------------


def test_parse_iw_dev():
    interfaces = {i.name: i for i in parse_iw_dev(IW_DEV.read_text(encoding="utf-8"))}
    assert set(interfaces) == {"wlx025a563e91c4", "wlp7s0"}

    connected = interfaces["wlp7s0"]
    assert (connected.phy, connected.type, connected.ssid) == ("phy#0", "managed", "bvj")
    assert (connected.channel, connected.freq_mhz, connected.width_mhz) == (6, 2437, 20)
    assert connected.connected is True

    # An unconnected interface carries no ssid/channel: missing fields stay None.
    unconnected = interfaces["wlx025a563e91c4"]
    assert (unconnected.phy, unconnected.type, unconnected.ifindex) == ("phy#1", "managed", 5)
    assert (unconnected.ssid, unconnected.channel, unconnected.freq_mhz) == (None, None, None)
    assert unconnected.connected is False


def test_multicast_txq_table_produces_no_fields():
    """The number table under "multicast TXQ:" is not field-shaped; it must not leak."""
    interfaces = parse_iw_dev(IW_DEV.read_text(encoding="utf-8"))
    assert len(interfaces) == 2
    assert all(i.addr is not None and i.type == "managed" for i in interfaces)


def test_two_managed_interfaces_are_not_auto_selected():
    """Silently taking the first would mean scanning on the wrong interface."""
    interfaces = parse_iw_dev(IW_DEV.read_text(encoding="utf-8"))
    with pytest.raises(AmbiguousInterface) as exc:
        select_interface(interfaces)
    assert exc.value.candidates == ["wlx025a563e91c4", "wlp7s0"]
    assert exc.value.exit_code == 2


def test_interface_can_be_selected_by_hand():
    interfaces = parse_iw_dev(IW_DEV.read_text(encoding="utf-8"))
    assert select_interface(interfaces, "wlp7s0").name == "wlp7s0"


# --- hidden SSIDs: the null-byte variant -----------------------------------
#
# Three shapes make a network hidden: an empty value, a value that is nothing
# but null bytes, and no SSID line at all. Only the first had a real recording
# until now - and removing the null-byte rule broke no test, so this variant was
# handled correctly and covered by nothing.


@pytest.fixture(scope="module")
def null_ssid():
    return _by_bssid(NULL_SSID)


def test_null_padded_ssid_is_hidden_not_a_network_called_x00(null_ssid):
    """iw prints the padding literally: "SSID: \\x00\\x00..." - thirteen escape
    sequences, not thirteen bytes. Taken at face value it would become a network
    whose name is that string, listed as visible."""
    raw = NULL_SSID.read_text(encoding="utf-8")
    assert "SSID: \\x00\\x00" in raw  # the shape really is in this recording

    network = null_ssid["f4:17:b8:75:fb:78"]
    assert network.hidden is True
    assert network.ssid is None


def test_no_null_escape_reaches_the_data(null_ssid):
    """Whatever else happens, the escape text must not end up in an SSID."""
    assert all("x00" not in (n.ssid or "") for n in null_ssid.values())


def test_null_ssid_fixture_counts(null_ssid):
    """Seven hidden: six with an empty value, one padded with null bytes."""
    assert len(null_ssid) == 15
    assert sum(1 for n in null_ssid.values() if n.hidden) == 7


def test_both_recorded_hidden_shapes_produce_the_same_contract(null_ssid):
    """Empty value and null padding are one answer, not two."""
    empty_valued = null_ssid["8c:85:80:81:25:cc"]
    null_padded = null_ssid["f4:17:b8:75:fb:78"]
    for network in (empty_valued, null_padded):
        assert (network.ssid, network.hidden) == (None, True)


# --- single-band adapter ---------------------------------------------------
#
# Recorded on the hardware run. Two things nothing else covers: a real capture
# in which no 5 GHz network exists at all, and a 2.4 GHz BSS that really does
# carry VHT IEs.


@pytest.fixture(scope="module")
def single_band():
    return _by_bssid(SINGLE_BAND)


def test_single_band_scan_counts():
    networks = _networks(SINGLE_BAND)
    assert len(networks) == 2
    assert [n.band for n in networks] == ["2.4", "2.4"]
    assert sum(1 for n in networks if n.associated) == 1


def test_vht_on_2_4ghz_is_ignored_in_real_data(single_band):
    """The vendor-extension rule, confirmed against hardware rather than a rule
    read out of a spec.

    This BSS prints a full "VHT capabilities" block and a "VHT operation" with
    segment 1 = 6. Believing either would make it WiFi 5 on a 20 MHz 2.4 GHz
    channel, and would put its centre at 5030 MHz.
    """
    raw = SINGLE_BAND.read_text(encoding="utf-8")
    assert "VHT capabilities:" in raw and "center freq segment 1: 6" in raw

    network = single_band["04:d9:f5:83:7a:50"]
    assert (network.band, network.generation) == ("2.4", 4)
    assert network.generation_basis == {"ie": "ht", "ignored": "vht-on-2.4"}
    assert (network.width_mhz, network.center_freq_mhz) == (20, 2437)
    assert network.center_source == "primary"


def test_single_band_ie_less_network_invents_nothing(single_band):
    """The other BSS carries no HT and no VHT: three fields stay None.

    The basis is not one of them. Width and centre are unknowable here, but WHY
    the generation is unknown is knowable, and this recording is the oldest
    evidence for it - the same shape the two-card round hit twice. It
    advertises legacy Supported rates, so the basis now says legacy-rates
    (it said no-generation-ie before).
    """
    network = single_band["be:dd:c2:6f:78:6a"]
    assert (network.generation, network.width_mhz, network.center_freq_mhz) == (None, None, None)
    assert network.generation_basis == {"ie": "legacy-rates", "ignored": None}
    assert (network.channel, network.channel_source) == (1, "ds")
    # No Privacy bit in its capability line, and no RSN block.
    assert (network.encrypted, network.security) == (False, "Open")


def test_single_band_associated_network_security(single_band):
    network = single_band["04:d9:f5:83:7a:50"]
    assert (network.encrypted, network.security) == (True, "WPA2")
    assert network.associated is True


# --- the generation basis, as data ------------------------------------------
#
# It used to be an English sentence in the model, which meant it could not be
# translated and could not be read by anything but a human. It is now two
# codes: which element decided the answer, and which one was disregarded.


@pytest.mark.parametrize("band, flags, expected", [
    (None, {"eht": True}, (7, {"ie": "eht", "ignored": None})),
    ("5", {"he": True, "ht": True}, (6, {"ie": "he", "ignored": None})),
    ("5", {"vht": True, "ht": True}, (5, {"ie": "vht", "ignored": None})),
    ("2.4", {"ht": True}, (4, {"ie": "ht", "ignored": None})),
    # VHT on 2.4 GHz is a vendor extension: seen, not believed.
    ("2.4", {"vht": True, "ht": True}, (4, {"ie": "ht", "ignored": "vht-on-2.4"})),
    ("2.4", {"vht": True}, (None, {"ie": None, "ignored": "vht-on-2.4"})),
    # Without a band, VHT cannot be confirmed either way.
    (None, {"vht": True, "ht": True}, (4, {"ie": "ht", "ignored": "vht-band-unknown"})),
    (None, {"vht": True}, (None, {"ie": None, "ignored": "vht-band-unknown"})),
    # Nothing at all: the basis names what was looked for rather than going blank.
    ("5", {}, (None, {"ie": "no-generation-ie", "ignored": None})),
])
def test_generation_basis_is_structured(band, flags, expected):
    from glimta.core.scanner.generation import infer_generation

    assert infer_generation(band, flags) == expected


# --- the gap the two-card round found -------------------------------------
#
# `{"ie": None, "ignored": None}` was a basis that explained nothing: it said
# neither what decided the generation nor what was looked for. Two networks on
# the real machine landed there - one with no IEs at all, one carrying only
# legacy Supported rates - and both looked identical to a bug in the parser.


def test_a_legacy_rates_only_network_says_so():
    """Synthetic, because the point is the ABSENCE of elements: a fixture can
    only ever show one particular way of having none of them.

    Legacy rates are present, so this is a BSS the parser read successfully -
    it simply advertises nothing newer than 802.11g. Earlier this shared
    no-generation-ie with the IE-less BSS below; the rates element is what
    tells an 802.11a/b/g BSS from one that advertised nothing.
    """
    text = (
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        "\tfreq: 2412\n"
        "\tsignal: -70.00 dBm\n"
        "\tSSID: legacy-only\n"
        "\tDS Parameter set: channel 1\n"
        "\tSupported rates: 1.0* 2.0* 5.5* 11.0* 6.0 9.0 12.0 18.0\n"
    )
    network = parse_scan(text)[0]
    assert network.generation is None
    assert network.generation_basis == {"ie": "legacy-rates", "ignored": None}


def test_a_network_with_no_ies_at_all_gives_the_same_reason():
    """The other shape: nothing but a BSS header and a freq.

    This one keeps no-generation-ie. It was argued here that the two shapes
    are the same evidence; they were separated later, since
    advertised legacy rates are evidence of an 802.11a/b/g BSS and the rule
    engine's legacy class needs exactly that.
    """
    network = parse_scan("BSS 62:45:b7:81:f6:60(on wlan0)\n\tfreq: 2437\n")[0]
    assert network.generation is None
    assert network.generation_basis == {"ie": "no-generation-ie", "ignored": None}


def test_an_ignored_element_still_explains_itself_alone():
    """Not every empty `ie` was a gap. Where an element WAS seen and disbelieved,
    `ignored` already carried the reason, and that branch is left as it was -
    saying "no generation IE" there would contradict the VHT it just read.
    """
    from glimta.core.scanner.generation import infer_generation

    assert infer_generation("2.4", {"vht": True}) == (
        None, {"ie": None, "ignored": "vht-on-2.4"}
    )


# --- why there is no third band trap ----------------------------------------


@pytest.mark.parametrize("band", ["2.4", "5", "6", None])
def test_he_and_eht_are_believed_on_every_band(band):
    """The asymmetry with VHT, pinned as behaviour rather than left as a note.

    VHT is disbelieved on 2.4 GHz because 802.11ac is a 5 GHz standard and
    vendors advertise it there anyway. 802.11ax and 802.11be are not 5/6 GHz
    standards - HE and EHT on 2.4 GHz are ordinary - so a matching trap would
    misclassify working networks to satisfy a symmetry no standard asks for.
    """
    from glimta.core.scanner.generation import infer_generation

    assert infer_generation(band, {"he": True, "ht": True}) == (
        6, {"ie": "he", "ignored": None}
    )
    assert infer_generation(band, {"eht": True, "he": True, "ht": True}) == (
        7, {"ie": "eht", "ignored": None}
    )


def test_the_wifi7_ap_is_wifi6_on_24ghz_and_wifi7_on_5ghz(all_radios):
    """The same AP, the same round, three radios - and the reasoning above is
    what makes the 2.4 GHz one come out right.

    Lumen at 2412 MHz advertises HE and is WiFi 6 there; the 5 GHz and
    6 GHz radios advertise EHT and are WiFi 7. A band trap on HE would have
    turned the first into WiFi 4.
    """
    assert all_radios["a6:40:a0:e1:14:e2"].band == "2.4"
    assert all_radios["a6:40:a0:e1:14:e2"].generation == 6
    assert all_radios["a6:40:a0:e1:14:e2"].generation_basis["ignored"] is None
    assert all_radios["a6:40:a0:e1:14:e3"].generation == 7   # 5 GHz
    assert all_radios["a2:40:a0:e1:14:e6"].generation == 7   # 6 GHz


def test_no_english_prose_reaches_the_model(ax56_scan):
    """The point of the change: whatever the basis says, it is codes."""
    for network in ax56_scan.values():
        basis = network.generation_basis
        assert set(basis) == {"ie", "ignored"}
        assert basis["ie"] in {"eht", "he", "vht", "ht", "legacy-rates", "no-generation-ie", None}
        assert basis["ignored"] in {"vht-on-2.4", "vht-band-unknown", None}


# --- iw 6.17: the interface list --------------------------------------------

IW_DEV_617 = FIXTURES / "liteon-ax56-iw-dev.txt"


def test_a_nameless_interface_block_is_not_listed():
    """iw 6.17 prints "Unnamed/non-netdev interface" for a P2P device: a block
    with fields and no name. There is nothing to scan on and nothing to call
    it, so it is not a candidate."""
    raw = IW_DEV_617.read_text(encoding="utf-8")
    assert "Unnamed/non-netdev interface" in raw
    assert "type P2P-device" in raw

    interfaces = parse_iw_dev(raw)
    assert [i.name for i in interfaces] == ["wlx025a563e91c4", "wlp2s0"]
    assert all(i.type == "managed" for i in interfaces)


def test_a_nameless_block_does_not_leak_into_the_interface_before_it():
    """The recording happens to print the P2P device first, which hid this.

    Reversed - and iw gives no guarantee about the order - its addr and type
    landed on the interface above it: the real card became a P2P-device with
    the wrong MAC, and `scannable()` then dropped it, so the machine appeared
    to have no usable interface at all.
    """
    reordered = (
        "phy#0\n"
        "\tInterface wlp2s0\n\t\tifindex 3\n\t\taddr 10:63:c8:eb:30:85\n\t\ttype managed\n"
        "\tUnnamed/non-netdev interface\n\t\twdev 0x2\n"
        "\t\taddr aa:bb:cc:dd:ee:ff\n\t\ttype P2P-device\n"
    )
    interfaces = parse_iw_dev(reordered)
    assert [i.name for i in interfaces] == ["wlp2s0"]
    only = interfaces[0]
    assert (only.type, only.addr) == ("managed", "10:63:c8:eb:30:85")
    assert scannable(interfaces) == [only]


def test_the_617_capture_still_resolves_one_interface_per_phy():
    interfaces = parse_iw_dev(IW_DEV_617.read_text(encoding="utf-8"))
    by_name = {i.name: i for i in interfaces}
    assert by_name["wlx025a563e91c4"].phy == "phy#1"
    assert by_name["wlx025a563e91c4"].connected is True  # ssid bvj
    assert by_name["wlx025a563e91c4"].channel == 112
    assert by_name["wlp2s0"].phy == "phy#0"
    assert by_name["wlp2s0"].connected is False


# --- iw 6.17: the scan ------------------------------------------------------
#
# The first scan from a version other than 5.19. Six things about the format
# changed; none of them needed a parser change, and that is exactly why each
# one is written down here. A format that moved and still parsed is
# indistinguishable from a format that moved and broke, until something asks.

SCAN_617 = FIXTURES / "ax56-scan-wpa3.txt"


@pytest.fixture(scope="module")
def scan617():
    return _by_bssid(SCAN_617)


def test_617_scan_counts():
    networks = _networks(SCAN_617)
    assert len(networks) == 15
    assert sum(1 for n in networks if n.hidden) == 5


def test_decimal_frequencies_stay_integers(scan617):
    """"freq: 2412.0" in 6.17, "freq: 2412" in 5.19. A float in the model would
    change the JSON shape for every consumer of every scan."""
    raw = SCAN_617.read_text(encoding="utf-8")
    assert "\tfreq: 2412.0\n" in raw

    for network in scan617.values():
        assert isinstance(network.freq_mhz, int)
        if network.center_freq_mhz is not None:
            assert isinstance(network.center_freq_mhz, int)


def test_the_boottime_last_seen_is_read_and_the_ms_ago_one_is_not(scan617):
    """6.17 mixes "last seen: 43204.433s [boottime]" and "last seen: 4439 ms
    ago" in one file. Only the [boottime] form is read (into
    last_seen_boottime_s); the "ms ago" form is not, and neither line disturbs
    the block around it."""
    raw = SCAN_617.read_text(encoding="utf-8")
    assert "[boottime]" in raw and "ms ago" in raw

    first = scan617["be:dd:c2:6f:78:6a"]  # its block carries both forms
    assert (first.freq_mhz, first.signal_dbm) == (2412, -50.0)
    assert (first.channel, first.channel_source) == (1, "ds")
    # The value is the [boottime] seconds ("43204.433s [boottime]"), not
    # anything derived from the "4439 ms ago" line below it.
    assert "\tlast seen: 43204.433s [boottime]\n" in raw
    assert "\tlast seen: 4439 ms ago\n" in raw
    assert first.last_seen_boottime_s == 43204.433


def test_he_operation_is_present_for_the_first_time(scan617):
    """5.19 never printed HE Operation, so HE inference rested on capabilities
    alone. Both elements are there now and the answer is the same."""
    raw = SCAN_617.read_text(encoding="utf-8")
    assert "HE Operation:" in raw
    assert "BSS Color:" in raw

    he_networks = [n for n in scan617.values() if n.generation == 6]
    assert len(he_networks) == 4
    assert all(n.generation_basis == {"ie": "he", "ignored": None} for n in he_networks)


def test_width_still_comes_from_vht_on_5ghz(scan617):
    """The HE networks are 80 MHz, and it is the VHT operation that says so:
    HE Operation carries no width on 5 GHz - only BSS colour, MCS set and
    parameters. On 6 GHz it does carry one."""
    for network in scan617.values():
        if network.generation == 6:
            assert (network.width_mhz, network.center_source) == (80, "vht")


def test_generation_distribution_617(scan617):
    from collections import Counter

    assert dict(Counter(n.generation for n in scan617.values())) == {
        4: 6, 5: 4, 6: 4, None: 1
    }


# --- WPA3, recorded at last -------------------------------------------------


def test_sae_is_read_as_wpa3(scan617):
    """The rule was written from the standard and had never met an SAE network:
    deleting it broke no test, because no fixture contained one."""
    raw = SCAN_617.read_text(encoding="utf-8")
    assert "* Authentication suites: SAE\n" in raw

    wpa3 = {n.ssid for n in scan617.values() if n.security == "WPA3"}
    assert wpa3 == {"bvj_bzqq2.4", "bvj_bzqq5"}
    assert all(n.encrypted for n in scan617.values() if n.security == "WPA3")


def test_wpa3_networks_are_marked_mfp_required(scan617):
    """Management frame protection is required for WPA3 and is in the same RSN
    block. Not modelled today - noted here so the fact is not lost."""
    assert "MFP-required MFP-capable" in SCAN_617.read_text(encoding="utf-8")


def test_wpa2_and_wpa3_are_told_apart_in_one_scan(scan617):
    """Both live on the same radios here, which is what makes this a real test
    of the suite reading rather than of a single label."""
    labels = {n.security for n in scan617.values()}
    assert {"WPA3", "WPA2", "WPA/WPA2", "Open"} <= labels


@pytest.mark.parametrize("suites, expected", [
    ("SAE", "WPA3"),
    ("PSK SAE", "WPA2/WPA3"),   # transition mode
    ("PSK", "WPA2"),
    ("OWE", "OWE"),
    ("IEEE 802.1X", "WPA2-Enterprise"),
    ("SAE-EXT-KEY", "WPA3"),    # 802.11-2024 spelling
    ("something-new", None),    # unrecognised: no guess
])
def test_authentication_suites_to_label(suites, expected):
    """Only SAE is recorded; the rest of the table is synthetic and says so."""
    from glimta.core.scanner.iw_parser import _rsn_label

    # Children arrive already stripped of their leading whitespace.
    assert _rsn_label([f"* Authentication suites: {suites}"]) == expected


#
# The first 6 GHz + WiFi 7 recording: a WiFi 7 access point (SSID
# "Lumen") seen from an AX210 on iw 6.17. Until this file arrived, every
# 6 GHz and EHT code path in the parser was written blind from the standard.

LUMEN = "a2:40:a0:e1:14:e6"


@pytest.fixture(scope="module")
def scan6ghz():
    return _by_bssid(SCAN_6GHZ)


def test_6ghz_frequency_arithmetic_confirmed(scan6ghz):
    """5950 + channel * 5, written from the standard and never met until now.
    6275 MHz -> channel 65, and the AP's own HE Operation says "Primary
    Channel: 65" - the two agree."""
    network = scan6ghz[LUMEN]
    assert (network.freq_mhz, network.band) == (6275, "6")
    assert (network.channel, network.channel_source) == (65, "freq")

    raw = SCAN_6GHZ.read_text(encoding="utf-8")
    assert "\t\t\tPrimary Channel: 65\n" in raw


def test_operation_elements_are_capitalised(scan6ghz):
    """iw 6.17 prints "EHT Operation:" and "HE Operation:" with a capital O,
    while the capabilities elements keep a lowercase c. The parser matches IE
    keys exactly, so the two spellings are not interchangeable."""
    raw = SCAN_6GHZ.read_text(encoding="utf-8")
    assert "\tEHT Operation:\n" in raw and "\tEHT capabilities:\n" in raw
    assert "\tHE Operation:\n" in raw and "\tHE capabilities:\n" in raw
    assert "\tEHT operation:\n" not in raw and "\tHE operation:\n" not in raw


def _synthetic_block(*ie_lines: str) -> str:
    """A minimal 6 GHz BSS carrying only the elements named."""
    lines = ["BSS aa:bb:cc:dd:ee:ff(on wlan0)", "\tfreq: 6275.0"]
    lines += [f"\t{ie}" for ie in ie_lines]
    return "\n".join(lines) + "\n"


def test_eht_operation_alone_is_enough_for_wifi7():
    """An AP that prints EHT Operation but no EHT capabilities is still WiFi 7.
    Synthetic: the WiFi 7 AP prints both, so the fixture cannot tell the two
    apart. The point is that the OPERATION element is really being read, and
    not just riding along on the capabilities one."""
    networks = parse_scan(_synthetic_block("EHT Operation:", "\tBSS Color: 20"))
    assert len(networks) == 1
    assert networks[0].generation == 7
    assert networks[0].generation_basis == {"ie": "eht", "ignored": None}


def test_he_operation_alone_is_enough_for_wifi6():
    """Same for HE. 5.19 never printed HE Operation at all, so the lookup for
    it has never once matched real output."""
    networks = parse_scan(_synthetic_block("HE Operation:", "\tBSS Color: 20"))
    assert len(networks) == 1
    assert networks[0].generation == 6
    assert networks[0].generation_basis == {"ie": "he", "ignored": None}


def test_lumen_is_wifi7_and_wpa3(scan6ghz):
    network = scan6ghz[LUMEN]
    assert network.generation == 7
    assert network.generation_basis == {"ie": "eht", "ignored": None}
    assert (network.encrypted, network.security) == (True, "WPA3")
    assert (network.ssid, network.hidden) == ("Lumen", False)
    assert network.signal_dbm == -78.0


def test_6ghz_width_comes_from_the_only_element_that_carries_it(scan6ghz):
    """This used to pin the gap open; it now pins it shut.

    There is no HT and no VHT operation element in the whole recording - width
    and centre exist nowhere but inside HE Operation. iw itself does not say
    which of 160 and 80+80 this is; the segment pair does.
    """
    network = scan6ghz[LUMEN]
    assert (network.width_mhz, network.center_freq_mhz) == (160, 6345)
    assert network.center_freq2_mhz is None
    assert network.center_source == "he-6ghz-inferred"

    raw = SCAN_6GHZ.read_text(encoding="utf-8")
    assert "\tHT operation:" not in raw and "\tVHT operation:" not in raw
    assert "\t\t\tChannel Width: 80+80 or 160 MHz\n" in raw
    assert "\t\t\tCenter Frequency Segment 0: 71\n" in raw
    assert "\t\t\tCenter Frequency Segment 1: 79\n" in raw


def test_two_sessions_of_the_same_ap_give_the_same_geometry(scan6ghz, all_radios):
    """Yesterday's capture and today's, one radio: identical geometry.

    The only field that differs between the two recordings is BSS Color (20 and
    7), which is a run-time value and says nothing about the channel. Geometry
    read from a single capture could be a fluke of one beacon; read the same
    from two, it is the radio's configuration.
    """
    for field in ("width_mhz", "center_freq_mhz", "center_freq2_mhz",
                  "center_source", "channel", "freq_mhz"):
        assert getattr(scan6ghz[LUMEN], field) == getattr(all_radios[LUMEN_6GHZ], field)


def test_boottime_last_seen_is_read_from_a_6ghz_block(scan6ghz):
    """The double "last seen" line again, this time in a 6 GHz block: the
    [boottime] form is read, the "ms ago" form is not, and neither disturbs the
    fields around it."""
    raw = SCAN_6GHZ.read_text(encoding="utf-8")
    assert "\tlast seen: 70722.451s [boottime]\n" in raw
    assert "\tlast seen: 63 ms ago\n" in raw
    assert scan6ghz[LUMEN].freq_mhz == 6275
    assert scan6ghz[LUMEN].last_seen_boottime_s == 70722.451


# --- last_seen_boottime_s: the field the detection rate compares -------------

AX210_2G_5G = FIXTURES / "ax210-scan-2.4-5ghz.txt"


def test_last_seen_boottime_from_the_wifi7_router_6ghz_capture():
    """The single BSS in the WiFi 7 router 160 MHz capture: "last seen: 696.493s
    [boottime]" -> 696.493 as a float."""
    raw = WIFI7_ROUTER_160.read_text(encoding="utf-8")
    assert "\tlast seen: 696.493s [boottime]\n" in raw

    network = _wifi7_router_only(WIFI7_ROUTER_160)
    assert network.last_seen_boottime_s == 696.493
    assert isinstance(network.last_seen_boottime_s, float)


def test_last_seen_boottime_across_every_bss_of_the_ax210_capture():
    """Every BSS in the AX210 2.4/5 GHz capture carries a [boottime] line;
    each network gets the seconds off its own block, not off a neighbour's."""
    by_bssid = _by_bssid(AX210_2G_5G)
    expected = {
        "04:42:1a:ba:aa:21": 84435.626,  # the associated BSS, first block
        "92:42:1a:ba:aa:2d": 84433.741,
        "04:d9:f5:83:7a:54": 84419.451,
        "62:45:b7:81:f6:60": 84435.916,  # last block
    }
    for bssid, seconds in expected.items():
        assert by_bssid[bssid].last_seen_boottime_s == seconds
    # No BSS in this capture is left without the reading.
    assert all(n.last_seen_boottime_s is not None for n in by_bssid.values())


def test_last_seen_boottime_is_none_when_the_line_is_absent_or_only_ms_ago():
    """An older iw prints no "[boottime]" line; some blocks print only "ms ago".
    Both cases yield None, never a value guessed from the age line."""
    from glimta.core.scanner.iw_parser import parse_block

    no_line = "BSS 00:11:22:33:44:55(on wlan0)\n\tfreq: 5180.0\n\tsignal: -40.00 dBm\n"
    only_ms_ago = (
        "BSS 00:11:22:33:44:55(on wlan0)\n"
        "\tlast seen: 512 ms ago\n"
        "\tfreq: 5180.0\n\tsignal: -40.00 dBm\n"
    )
    assert parse_block(no_line).last_seen_boottime_s is None
    assert parse_block(only_ms_ago).last_seen_boottime_s is None


# --- BSS Load: station count and channel utilisation ----------------------
#
# Parsed but not yet on Network - the wiring and the schema bump come next.
# Every value below was read straight off the committed ax56-scan-2.4-5ghz fixture.


def _bss_load(path: Path, bssid: str):
    from glimta.core.scanner.iw_parser import _entries, _parse_bss_load

    for block in split_blocks(path.read_text(encoding="utf-8")):
        if block.splitlines()[0].startswith(f"BSS {bssid}"):
            return _parse_bss_load(_entries(block))
    raise AssertionError(f"{bssid} not found in {path.name}")


def test_bss_load_reads_a_real_non_zero_pair():
    # ax56-scan-2.4-5ghz.txt:296-298
    #   BSS Load:
    #            * station count: 3
    #            * channel utilisation: 35/255
    assert _bss_load(AX56_SCAN, "8c:85:80:81:25:cc") == (3, 35)


def test_station_count_zero_is_a_value_not_a_missing_element():
    # ax56-scan-2.4-5ghz.txt:1023-1025, BSS 04:d9:f5:a5:cb:88:
    #   BSS Load:
    #            * station count: 0
    #            * channel utilisation: 24/255
    station_count, utilisation = _bss_load(AX56_SCAN, "04:d9:f5:a5:cb:88")
    assert station_count == 0
    assert station_count is not None
    assert utilisation == 24


def test_an_absent_bss_load_element_is_none_not_zero():
    # be:dd:c2:6f:78:6a in the same fixture carries no "BSS Load" line at all.
    assert _bss_load(AX56_SCAN, "be:dd:c2:6f:78:6a") == (None, None)


def test_channel_utilisation_is_the_raw_numerator_not_a_fraction_or_percent():
    # a2:d9:f5:a5:cb:8d: "channel utilisation: 24/255"
    _station_count, utilisation = _bss_load(AX56_SCAN, "a2:d9:f5:a5:cb:8d")
    assert utilisation == 24
    assert isinstance(utilisation, int)
    assert utilisation != "24/255"
    # not divided down to a percentage or a 0..1 float
    assert utilisation != pytest.approx(24 / 255)


def test_admission_capacity_is_ignored_entirely():
    # The element is present with all three sub-lines; the third is dropped.
    from glimta.core.scanner.iw_parser import _entries, _parse_bss_load

    block = next(
        b for b in split_blocks(AX56_SCAN.read_text(encoding="utf-8"))
        if b.splitlines()[0].startswith("BSS 8c:85:80:81:25:cc")
    )
    assert "available admission capacity" in block  # it IS in the raw text
    assert _parse_bss_load(_entries(block)) == (3, 35)  # and it changed nothing


# --- BSS Load and vendor, through the whole parse path -------------------
#
# _parse_bss_load and vendors_for_scan are tested in isolation elsewhere;
# this checks they actually reach Network via parse_scan,
# with the SCHEMA_VERSION 2 -> 3 bump.


def test_parse_scan_populates_bss_load_fields(ax56_scan):
    # Same BSSIDs as the iw_parser-level tests.
    busy = ax56_scan["8c:85:80:81:25:cc"]
    assert (busy.station_count, busy.channel_utilisation) == (3, 35)

    zero = ax56_scan["04:d9:f5:a5:cb:88"]
    assert zero.station_count == 0  # a value, not "missing"
    assert zero.station_count is not None
    assert zero.channel_utilisation == 24

    absent = ax56_scan["be:dd:c2:6f:78:6a"]  # no BSS Load element in its block
    assert absent.station_count is None
    assert absent.channel_utilisation is None


def test_parse_scan_resolves_vendor_by_oui(ax56_scan):
    globally_administered = ax56_scan["04:d9:f5:83:7a:50"]
    assert globally_administered.vendor_basis == "oui"
    assert "ASUS" in globally_administered.vendor.upper()


def test_parse_scan_infers_vendor_for_a_local_bssid_from_a_sibling(ax56_scan):
    # 7a:d9:f5:83:7a:5c is locally administered; 04:d9:f5:83:7a:50 is its
    # globally-administered sibling in the same fixture.
    local = ax56_scan["7a:d9:f5:83:7a:5c"]
    assert local.vendor_basis == "inferred-from-bssid"
    assert local.vendor == ax56_scan["04:d9:f5:83:7a:50"].vendor
    assert "ASUS" in local.vendor.upper()


def test_a_local_bssid_with_no_sibling_has_unknown_vendor(ax56_scan):
    # be:dd:c2:6f:78:6a: locally administered, no sibling anywhere in the file.
    orphan = ax56_scan["be:dd:c2:6f:78:6a"]
    assert orphan.vendor is None
    assert orphan.vendor_basis == "unknown"


def test_to_dict_carries_the_four_new_keys(ax56_scan):
    from glimta.core.models import SCHEMA_VERSION

    assert SCHEMA_VERSION == 3

    # 8c:85:80:81:25:cc publishes BSS Load and has its own OUI (a different
    # vendor from the ASUSTek networks around it).
    d = ax56_scan["8c:85:80:81:25:cc"].to_dict()
    assert d["station_count"] == 3
    assert d["channel_utilisation"] == 35
    assert d["vendor_basis"] == "oui"
    assert d["vendor"] is not None

    # An ASUSTek BSS, resolved by OUI, with no BSS Load element.
    asus = ax56_scan["04:d9:f5:83:7a:50"].to_dict()
    assert "ASUS" in asus["vendor"].upper()
    assert asus["vendor_basis"] == "oui"
    assert asus["station_count"] is None
    assert asus["channel_utilisation"] is None

    inferred = ax56_scan["7a:d9:f5:83:7a:5c"].to_dict()
    assert inferred["vendor_basis"] == "inferred-from-bssid"
    assert inferred["station_count"] == 2  # this BSS does publish BSS Load
    assert inferred["channel_utilisation"] == 19


def test_a_second_associated_mark_discredits_both():
    """A neighbour's WPS device name holding a line break and a fake
    "BSS <bssid>(on wlp2s0) -- associated" header (iw prints the field
    unescaped) used to make a second network read as the one this machine
    is connected to. With two marks the text cannot say which one is real:
    both marked records are unknown, and every other one stays False."""
    text = (FIXTURES / "ax210-scan-paired.txt").read_text(encoding="utf-8")
    assert text.startswith("BSS 36:c5:99:e1:4a:a6(on wlp2s0) -- associated\n")
    assert sum(n.associated for n in parse_scan(text)) == 1
    injected = text.replace(
        "\t\t * Device name: ",
        "\t\t * Device name: x\nBSS 02:ee:ee:ee:ee:01(on wlp2s0) -- associated\n\tfreq: 5180\n"
        "\tsignal: -20.00 dBm\n\tSSID: Ghost\n\tWPS:\t * Version: 1.0\n\t\t * Device name: ",
        1,
    )
    assert injected != text
    networks = parse_scan(injected)
    marks = {n.bssid: n.associated for n in networks}
    assert len(marks) > 2
    # The fake block is still a block.
    assert [b for b, mark in marks.items() if mark is None] == [networks[0].bssid, "02:ee:ee:ee:ee:01"]
    assert [b for b, mark in marks.items() if mark is not False] == [networks[0].bssid, "02:ee:ee:ee:ee:01"]
