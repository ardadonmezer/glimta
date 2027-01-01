"""Parsing the output of `iw <interface> scan`.

This module handles text only: no subprocess, no files. RealScanner and
MockScanner call the same function - the only difference is where the raw text
came from.

Notes on the output format (verified against the fixtures, iw 5.19):
- Blocks start with "BSS <bssid>(on <interface>)"; the last one ends at EOF.
- IEs inside a block are indented by one tab, their sub-lines by two.
- Some IE headers carry no value ("Information elements from Probe Response
  frame:"), others carry one right after the tab ("RSN:\t * Version: 1"). Both
  go through the same code path.
- "\\n" is the only line end: it is the one iw prints. str.splitlines() ends
  a line at ten other characters too, and a field iw prints unescaped can
  hold any of them.
"""

from __future__ import annotations

import re

from glimta.core import bounds
from glimta.core.models import Network, band_for_freq, channel_for_freq
from glimta.core.models.frequency import BAND_2_4, BAND_5, BAND_6
from glimta.core.models.vocabulary import (
    CENTER_SOURCE_EHT_6GHZ,
    CENTER_SOURCE_HE_6GHZ,
    CENTER_SOURCE_HE_6GHZ_INFERRED,
    CENTER_SOURCE_HT,
    CENTER_SOURCE_PRIMARY,
    CENTER_SOURCE_VHT,
    CENTER_SOURCES,
    CHANNEL_SOURCE_DS,
    CHANNEL_SOURCE_FREQ,
    CHANNEL_SOURCE_HT,
    CHANNEL_SOURCES,
    MFP_CAPABLE,
    MFP_NONE,
    MFP_REQUIRED,
    MFP_VALUES,
    NO_RSN,
    RSN_LABELS,
    SECURITY_LABELS,
    SECURITY_OPEN,
    SECURITY_OWE,
    SECURITY_WPA,
    SECURITY_WPA2,
    SECURITY_WPA2_ENTERPRISE,
    SECURITY_WPA2_WPA3,
    SECURITY_WPA3,
)
from glimta.core.scanner import numbers, suites
from glimta.core.scanner.generation import infer_generation
from glimta.core.scanner.ssid import parse_ssid
from glimta.core.vendor import (
    BASIS_OUI,
    BASIS_UNKNOWN,
    VendorInfo,
    oui_vendor,
    vendors_for_scan,
)

# Edge case 1: the "-- associated" suffix is glued to the BSSID line.
# Edge case 2: interface names vary (wlp7s0 / wlx025a563e91c4).
_BSS_HEADER = re.compile(
    r"^BSS\s+(?P<bssid>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
    r"(?:\(on\s+(?P<iface>[^)]*)\))?"
    r"(?P<tail>.*)$"
)

_CHANNEL_NUMBER = re.compile(r"channel\s+([0-9]{1,10})(?![\w.])")
_HEX = re.compile(r"[0-9a-fA-F]+")


def _ascii_int(value: str | None) -> int | None:
    """A plain non-negative integer of at most ten ASCII digits, else None.

    Not str.isdigit(): that is true of "\u00b2" and "\u0663" too, and int()
    then raises on the first and silently reads the second as 3. The digit
    limit is glimta.core.scanner.numbers'. What the number may be is the
    caller's to say, through glimta.core.bounds.
    """
    if value is None or not value.isascii() or not value.isdigit() or len(value) > 10:
        return None
    return int(value)


def split_blocks(text: str) -> list[str]:
    """Split raw output into BSS blocks (edge case 4: the last ends at EOF)."""
    blocks: list[str] = []
    current: list[str] | None = None
    for line in text.split("\n"):
        if _BSS_HEADER.match(line):
            if current is not None:
                blocks.append("\n".join(current))
            current = [line]
        elif current is not None:
            current.append(line)
    if current is not None:
        blocks.append("\n".join(current))
    return blocks


def _entries(block: str) -> list[tuple[str, str, list[str]]]:
    """Turn a block into (key, value, sub_lines) triples.

    The value is NOT stripped: an SSID may contain spaces or colons (edge case
    8). Lines that are not in "key: value" shape are ignored (edge cases 16, 19).
    """
    out: list[tuple[str, str, list[str]]] = []
    for line in block.split("\n")[1:]:
        if not line.startswith("\t"):
            continue
        if line.startswith("\t\t"):
            # Indentation is inconsistent: sub-lines may also start with " * "
            # after the tabs (edge case 16), so leading whitespace and tabs are
            # stripped entirely before matching.
            if out:
                out[-1][2].append(line.strip())
            continue
        key, sep, value = line[1:].partition(":")
        if not sep:
            continue
        if value.startswith(" "):
            value = value[1:]  # only the separating space, not a strip
        out.append((key, value, []))
    return out


def _first(entries, key: str) -> tuple[str, list[str]] | None:
    for k, value, children in entries:
        if k == key:
            return value, children
    return None


def _first_ci(entries, key: str) -> tuple[str, list[str]] | None:
    """_first, matched without regard to case.

    Same reason as _has_ie: iw is not consistent about capitalising the names of
    its operation elements, and an exact match for one spelling has already
    disabled a feature silently once. Only the key is folded; values are data.
    """
    folded = key.casefold()
    for k, value, children in entries:
        if k.casefold() == folded:
            return value, children
    return None


def _has(entries, key: str) -> bool:
    return _first(entries, key) is not None


def _has_ie(entries, key: str) -> bool:
    """Presence of an IE header, matched WITHOUT regard to case.

    iw is not consistent about it: 6.17 prints "HE Operation:" and "EHT
    Operation:" with a capital O, while the matching capabilities elements
    keep a lowercase c. An exact match for "EHT operation" therefore never
    fired on real output, and WiFi 7 was only ever recognised because the
    capabilities spelling happened to agree. Case is not data here, so it is
    not compared. Values still are: only the key is folded.
    """
    folded = key.casefold()
    return any(k.casefold() == folded for k, _value, _children in entries)


def _child(children: list[str], label: str) -> str | None:
    prefix = f"* {label}:"
    for line in children:
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return None


def _plain_child(children: list[str], label: str) -> str | None:
    """A sub-line in "Label: value" shape, with no " * " bullet in front of it.

    HT and VHT operation bullet their sub-lines; HE Operation does not, so
    _child never matches anything inside it. The colon is required rather than
    incidental: _entries flattens every level of a block into one list of
    children, so the flag line "6 GHz Operation Information Present" sits
    alongside the field "6 GHz Operation Information: 0x...", and one label is a
    prefix of the other. Without the colon the flag would be read as the field.
    """
    prefix = f"{label}:"
    for line in children:
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return None


def _parse_ssid(entries) -> tuple[str | None, bool]:
    """Hidden network: empty SSID, or one made only of null bytes (edge case 5).

    Data contract: ssid=None plus hidden=True. The string "hidden" is never
    written into the raw data. The name itself is decoded from iw's escaped
    text (glimta.core.scanner.ssid), the same way the link parser decodes it,
    so the connected network is found in the scan by name.
    """
    found = _first(entries, "SSID")
    if found is None:
        # iw prints no line for a BSS without the element, and this parser
        # knows no element list to tell that from a line that was lost: it
        # says hidden, as it always has. Where the octets are at hand
        # (ssid.ssid_of) such a network is not hidden, its name is unknown.
        return None, True
    return parse_ssid(found[0])


def _parse_signal(entries) -> float | None:
    """"-55.00 dBm" -> -55.0. The unit is dropped, nothing is rounded (case 12)."""
    found = _first(entries, "signal")
    if found is None:
        return None
    return bounds.signal_dbm(numbers.number(found[0]))


def _parse_last_seen_boottime(entries) -> float | None:
    """The "last seen: 12465.015s [boottime]" line as a float of seconds.

    A BSS block carries two "last seen" lines: this one, an absolute CLOCK_BOOTTIME
    reading, and "last seen: 4 ms ago", an age relative to when iw printed the
    output. Only the first is read: the platform's last update of the entry,
    which lets consecutive scans tell an AP whose entry was updated since the
    scan before from one served unchanged out of the kernel's BSS table. The "ms ago" line is NOT read: a
    sweep visits channels in turn and takes seconds, so an AP on an early channel
    is already seconds stale by the time the output exists, and a time threshold
    would systematically miss the start of the sweep - 6 GHz worst of all.

    The two lines are told apart by the "[boottime]" marker, not by their order.
    None when no "last seen ... [boottime]" line is present (an older iw, or a
    different output shape).
    """
    for key, value, _children in entries:
        if key == "last seen" and "[boottime]" in value:
            return bounds.seconds(numbers.seconds(value))
    return None


def _parse_freq(entries) -> int | None:
    """freq arrives as a bare int (edge case 13); parsed defensively anyway."""
    found = _first(entries, "freq")
    if found is None:
        return None
    freq = bounds.frequency_mhz(numbers.number(found[0]))
    return None if freq is None else int(freq)


def _parse_channel(entries, freq_mhz: int | None) -> tuple[int | None, str | None]:
    """Priority: DS Parameter set -> HT operation primary -> frequency.

    5 GHz blocks carry no DS (edge case 9); the 5200 and 5825 MHz BSSes carry
    neither, so there the frequency is used (edge case 10).
    """
    found = _first(entries, "DS Parameter set")
    if found is not None:
        m = _CHANNEL_NUMBER.search(found[0])
        channel = bounds.octet(int(m.group(1))) if m else None
        if channel is not None:
            return channel, CHANNEL_SOURCE_DS

    found = _first(entries, "HT operation")
    if found is not None:
        primary = bounds.octet(_ascii_int(_child(found[1], "primary channel")))
        if primary is not None:
            return primary, CHANNEL_SOURCE_HT

    channel = channel_for_freq(freq_mhz)
    return (channel, CHANNEL_SOURCE_FREQ) if channel is not None else (None, None)


# Segment number -> centre frequency: band base plus 5 MHz per segment.
# No such formula exists for 2.4 GHz, where segment values are not used at all.
_SEGMENT_BASE = {BAND_5: 5000, BAND_6: 5950}


def _segment_center(band: str | None, segment: int) -> int | None:
    base = _SEGMENT_BASE.get(band or "")
    return None if base is None else bounds.frequency_mhz(base + 5 * segment)


def _vht_geometry(entries, band: str | None):
    """Derive (width, centre, second centre) from the VHT operation IE.

    802.11ac CCFS encoding: "channel width: 1" on its own does NOT mean 80 MHz.
    It has to be read together with segment 2:

        segment2 == 0                -> 80 MHz,  centre = segment1
        segment2 != 0, |s2-s1| == 8  -> 160 MHz, centre = segment2
        segment2 != 0, |s2-s1| > 16  -> 80+80,   two separate ranges

    VHT is only used on 5/6 GHz and only when segment1 != 0. VHT advertised on
    2.4 GHz is a vendor extension; the 5 GHz formula is never applied to it.
    """
    if band is None or band == BAND_2_4:
        return None
    found = _first(entries, "VHT operation")
    if found is None:
        return None

    raw_width = _child(found[1], "channel width")
    code = raw_width.split()[0] if raw_width else None
    s1 = bounds.octet(_ascii_int(_child(found[1], "center freq segment 1")))
    if s1 is None:
        return None
    s2 = bounds.octet(_ascii_int(_child(found[1], "center freq segment 2"))) or 0
    if s1 == 0:
        return None  # no segment - no geometry can come from VHT

    center1 = _segment_center(band, s1)
    center2 = _segment_center(band, s2) if s2 else None
    if center1 is None:
        return None

    if code == "1":
        if s2 == 0:
            return 80, center1, None
        delta = abs(s2 - s1)
        if delta == 8:
            return 160, center2, None
        if delta > 16:
            return 80, center1, center2  # 80+80: two separate 80 MHz ranges
        return None  # undefined combination - nothing is guessed
    if code == "2":  # deprecated encoding: 160 MHz
        return 160, center1, None
    if code == "3":  # deprecated encoding: 80+80
        return (80, center1, center2) if center2 else None
    # code == "0": 20 or 40 - the HT operation IE decides
    return None


# --- HE Operation: the 6 GHz Operation Information field --------------------
#
# A 6 GHz AP broadcasts neither HT nor VHT operation, so this sub-field is the
# only place its width and centre exist. Layout (802.11ax), one octet each:
#
#     0  Primary Channel
#     1  Control: bits 0-1 channel width, bit 2 duplicate beacon,
#        bits 3-5 regulatory info
#     2  Channel Centre Frequency Segment 0
#     3  Channel Centre Frequency Segment 1
#     4  Minimum Rate
#
# iw prints the field twice: once as the raw octets and once decoded into
# labelled lines. **The octets are what is read here**, for two reasons. Text
# matching has failed silently twice in this project already, and the width line
# is English prose - "80+80 or 160 MHz". More decisively: the only value ever
# recorded is width code 3. What iw prints for 20, 40 and 80 MHz has never been
# seen, so a pattern for those three would be invention. The octets are neither
# prose nor invention.
#
# The decoded lines are still read - as a cross-check, never as the source.
# Where a channel number and a centre frequency came from - CHANNEL_SOURCE_*
# and CENTER_SOURCE_*, with their closed sets CHANNEL_SOURCES and
# CENTER_SOURCES - live with the models, in glimta.core.models.vocabulary;
# imported above, and reachable here.

_HE_6GHZ_FIELD = "6 GHz Operation Information"
_HE_6GHZ_OCTETS = 5

#: Which decoded line should say what, by octet index. The width line is
#: deliberately absent: it is prose, and the one spelling we have seen is the
#: one for code 3, so comparing it would re-import the fragility the hex avoids.
_HE_6GHZ_CROSSCHECK = (
    ("Primary Channel", 0),
    ("Center Frequency Segment 0", 2),
    ("Center Frequency Segment 1", 3),
)

#: Control bits 0-1. Codes 0-2 name a width outright; code 3 says "160 or
#: 80+80" and leaves the choice to the segment pair.
_HE_6GHZ_STATED_WIDTH = {0: 20, 1: 40, 2: 80}
_HE_6GHZ_AMBIGUOUS = 3


def _he_6ghz_octets(children: list[str]) -> list[int] | None:
    """The five octets of the field, or None if it is absent or malformed."""
    raw = _plain_child(children, _HE_6GHZ_FIELD)
    if raw is None or not raw.lower().startswith("0x"):
        return None
    digits = raw[2:]
    if len(digits) != _HE_6GHZ_OCTETS * 2 or not _HEX.fullmatch(digits):
        return None
    return [int(digits[i : i + 2], 16) for i in range(0, len(digits), 2)]


def _he_6ghz_agrees(children: list[str], octets: list[int]) -> bool:
    """Do iw's decoded lines say what the octets they came from say?

    A line that is absent proves nothing and is skipped. A line that disagrees
    means one of the two readings is wrong with no way to tell which, so the
    caller produces no geometry rather than choosing. That is the same rule as
    everywhere else here: an unresolvable input yields unknown, not a guess.
    """
    for label, index in _HE_6GHZ_CROSSCHECK:
        printed = _plain_child(children, label)
        if printed is None:
            continue
        if _ascii_int(printed) != octets[index]:
            return False
    return True


def _he_6ghz_geometry(entries, band: str | None):
    """Derive (width, centre, second centre, source) from HE Operation.

    Only on 6 GHz. The band check is arithmetic rather than policy: the segment
    formula adds 5950, which is the 6 GHz base and no other band's.

    Code 3 is resolved the way VHT resolves its own ambiguity, by the distance
    between the two segments - |s1-s0| == 8 is one 160 MHz channel centred on
    segment 1, a larger gap is two separate 80 MHz ranges. That resolution is an
    INFERENCE, not something the field states, and the source code says so.
    """
    if band != BAND_6:
        return None
    found = _first_ci(entries, "HE Operation")
    if found is None:
        return None
    octets = _he_6ghz_octets(found[1])
    if octets is None or not _he_6ghz_agrees(found[1], octets):
        return None

    _primary, control, seg0, seg1, _min_rate = octets
    center0 = _segment_center(band, seg0)
    if center0 is None:
        return None

    code = control & 0b11
    stated = _HE_6GHZ_STATED_WIDTH.get(code)
    if stated is not None:
        return stated, center0, None, CENTER_SOURCE_HE_6GHZ

    center1 = _segment_center(band, seg1) if seg1 else None
    if center1 is None:
        return None  # code 3 without a second segment defines nothing
    delta = abs(seg1 - seg0)
    if delta == 8:
        return 160, center1, None, CENTER_SOURCE_HE_6GHZ_INFERRED
    if delta > 16:
        return 80, center0, center1, CENTER_SOURCE_HE_6GHZ_INFERRED
    return None  # undefined combination - nothing is guessed


# --- EHT Operation: the EHT Operation Information field ---------------------
#
# 320 MHz is carried nowhere else. A 6 GHz AP running 320 MHz still broadcasts
# an HE Operation 6 GHz field for backward compatibility, but that field's width
# code stops at "160 or 80+80" - it cannot say 320, so it describes the 160 MHz
# sub-block holding the primary instead. Reading only HE therefore turns a
# 320 MHz network into a 160 MHz one, quietly and with an answer that looks
# right.
#
# Layout (802.11be), one octet each:
#
#     0  Control: bits 0-2 channel width, bits 3-7 reserved
#     1  Channel Centre Frequency Segment 0
#     2  Channel Centre Frequency Segment 1
#     3  Disabled Subchannel Bitmap, TWO octets, and only when bit 1 of EHT
#        Operation Parameters is set
#
# Source for the layout, the mask and the width table: the Linux kernel's
# include/linux/ieee80211-eht.h - IEEE80211_EHT_OPER_CHAN_WIDTH (0x7),
# IEEE80211_EHT_OPER_CHAN_WIDTH_{20,40,80,160,320}MHZ (0 to 4),
# IEEE80211_EHT_OPER_INFO_PRESENT (0x01) and
# IEEE80211_EHT_OPER_DISABLED_SUBCHANNEL_BITMAP_PRESENT (0x02). nl80211.h is NOT
# that source and was rejected as one: its enum nl80211_chan_width is the
# kernel's internal numbering (20_NOHT=0, 20=1, 40=2, 80=3, 80P80=4, 160=5, ...,
# 320=13), not the encoding that travels over the air. Reading the table out of
# it would have produced precisely the plausible wrong answer this field exists
# to correct.
#
# Only width code 4 is corroborated by a recording: the WiFi 7 router fixture carries
# control 0x04 and iw 6.17 decoded it as "320 MHz". Codes 0-3 come from the
# header alone - no capture in this project has ever held one. That is the same
# standing the HE table above has, and the same reason the decoded width line is
# worth cross-checking rather than trusting.
#
# The octets are read and the decoded lines are not, for the reason given for
# the HE field above. Two differences from HE matter, because a parser written
# to HE's shape would miss this block completely:
#
#   - The label is abbreviated: iw prints "EHT Operation Info:", never "EHT
#     Operation Information:".
#   - There is no "Present" line. HE announces its sub-field with one; EHT does
#     not. Bit 0 of EHT Operation Parameters governs whether the field is there,
#     and iw prints neither that bit nor a line standing in for it. The field is
#     present, or the label is absent - there is no third state to read.
#
# The bitmap is accepted and ignored rather than refused. Five octets is a
# legitimate field - an AP with subchannels switched off prints it - and no
# recording here contains one, so the five-octet form is uncorroborated in both
# directions. Refusing an unfamiliar length would drop a valid 320 MHz network
# without saying anything, which is the failure this whole path exists to end.
# Accepting it costs nothing: the bitmap names which 20 MHz subchannels are
# disabled, not how wide the channel is, so the three octets before it still
# carry the whole geometry.
_EHT_FIELD = "EHT Operation Info"

#: The field itself, and the field with the Disabled Subchannel Bitmap after it.
_EHT_OCTETS = 3
_EHT_OCTETS_WITH_BITMAP = 5

#: Control bits 0-2. Unlike HE there is no ambiguous code: every value named
#: here states a width outright, and nothing is left for a segment pair to
#: resolve. Codes 5-7 are reserved and are missing on purpose - an unknown code
#: has to yield nothing rather than a guess.
_EHT_CHAN_WIDTH_MASK = 0b111
_EHT_WIDTH = {0: 20, 1: 40, 2: 80, 3: 160, 4: 320}

#: Above this width the centre moves to the second segment; see _eht_geometry.
_EHT_WIDE = 160

#: Which decoded line should say what, by octet index. The width line is not
#: here because it is not compared to an octet but to the table's answer for
#: one; see _eht_agrees.
_EHT_CROSSCHECK = (
    ("Center Frequency Segment 0", 1),
    ("Center Frequency Segment 1", 2),
)

_EHT_WIDTH_LINE = "Channel Width"


def _eht_octets(children: list[str]) -> list[int] | None:
    """The first three octets of the field, or None if absent or malformed.

    Both lengths the field can have are accepted and only the three octets that
    carry geometry are returned; see above for why an unfamiliar length is not
    a reason to refuse the whole field.
    """
    raw = _plain_child(children, _EHT_FIELD)
    if raw is None or not raw.lower().startswith("0x"):
        return None
    digits = raw[2:]
    if len(digits) not in (_EHT_OCTETS * 2, _EHT_OCTETS_WITH_BITMAP * 2) or not _HEX.fullmatch(digits):
        return None
    return [int(digits[i : i + 2], 16) for i in range(0, _EHT_OCTETS * 2, 2)]


def _eht_agrees(children: list[str], octets: list[int]) -> bool:
    """Do iw's decoded lines say what the octets they came from say?

    Same rule as _he_6ghz_agrees: a line that is absent proves nothing and is
    skipped, a line that disagrees means one of the two readings is wrong with
    no way to tell which, so the caller produces no geometry rather than
    choosing.

    Unlike HE, the width line IS compared. HE leaves it out because its prose is
    ambiguous - "80+80 or 160 MHz" names no single number - and only that one
    spelling has ever been seen. EHT's prose is unambiguous: one width, one
    number. What is still unknown is how iw spells the other four, so no
    spelling is written down here. The first token is read as an integer and
    compared with what _EHT_WIDTH says the control octet means; a token that is
    not a number, like a future "80+80"-shaped phrasing, is skipped rather than
    guessed at.

    This is the only automatic defence we have for rows 0-3 of that table, which
    come from the kernel header and have no recording behind them. If one of
    them is wrong, the first real AP of that width makes iw's line and the table
    disagree, and the network comes back unknown - visibly missing rather than
    quietly carrying a wrong width. That is the trade this whole element exists
    to make.
    """
    for label, index in _EHT_CROSSCHECK:
        printed = _plain_child(children, label)
        if printed is None:
            continue
        if _ascii_int(printed) != octets[index]:
            return False

    printed = _plain_child(children, _EHT_WIDTH_LINE)
    if printed is None:
        return True
    token = _ascii_int(printed.split()[0] if printed.split() else "")
    if token is None:
        return True  # prose we cannot read is not evidence either way
    expected = _EHT_WIDTH.get(octets[0] & _EHT_CHAN_WIDTH_MASK)
    if expected is None:
        return True  # reserved code - the caller refuses it on its own
    return token == expected


def _eht_geometry(entries, band: str | None):
    """Derive (width, centre, second centre, source) from EHT Operation Info.

    Only on 6 GHz, and that limit is policy rather than arithmetic. 802.11be
    puts 320 MHz on 6 GHz alone; on 5 GHz EHT stops at 160, and VHT already
    says 160 there. Without the limit a 5 GHz EHT network would come back
    labelled "eht-6ghz", a source field lying about the band it read. The limit
    is not theoretical either: the WiFi 7 AP recordings carry four 5 GHz EHT
    Operation elements today (5200 twice, 5765 twice). None of them prints an
    Info sub-field yet, but a later firmware may, and _segment_center supports
    5 GHz (base 5000) - so without the check the arithmetic would succeed in
    silence, which is the worst way for this to be wrong.

    The centre comes from segment 0 at 20/40/80 and from segment 1 at 160 and
    320. That is the standard's own pattern, the same one VHT and HE follow:
    the wide centre lives in the second segment, and segment 0 names the centre
    of the narrower sub-block that holds the primary. The WiFi 7 router recording
    confirms it from inside the repository - its EHT segment 0 is 79 and its HE
    segment 1 is also 79, HE's backward-compatible 160 MHz description and
    EHT's 160 MHz sub-block naming the same thing.

    The second centre is always None. 80+80 does not exist in 802.11be: the
    disjoint-range case HE and VHT have to resolve simply cannot arise here.
    """
    if band != BAND_6:
        return None
    found = _first_ci(entries, "EHT Operation")
    if found is None:
        return None
    octets = _eht_octets(found[1])
    if octets is None or not _eht_agrees(found[1], octets):
        return None

    control, ccfs0, ccfs1 = octets
    width = _EHT_WIDTH.get(control & _EHT_CHAN_WIDTH_MASK)
    if width is None:
        return None  # reserved code 5-7 - an unknown width names no centre

    segment = ccfs1 if width >= _EHT_WIDE else ccfs0
    if width >= _EHT_WIDE and segment == 0:
        return None  # the wide centre is the only one that would do, and it is absent

    # The band check above guarantees a base, so this cannot come back None.
    return width, _segment_center(band, segment), None, CENTER_SOURCE_EHT_6GHZ


def _parse_geometry(entries, band: str | None, freq_mhz: int | None):
    """Return (width, centre, second centre, centre source).

    When nothing can be derived every value is None - no default 20 MHz is
    invented. The centre is not the primary channel frequency: at 40 MHz it
    shifts towards the secondary channel, and at 80/160 MHz it comes from the
    VHT CCFS fields - or, on 6 GHz where there is no VHT at all, from EHT
    Operation Info, and failing that from HE Operation's 6 GHz Operation
    Information.

    The elements are tried widest-capability first: EHT, VHT, HE, HT. That is
    not a preference between equals. An AP running 320 MHz advertises all of
    EHT, HE and HT at once, and each older element describes the largest
    sub-block it is able to name - HE's 6 GHz field cannot say 320, so it
    describes the 160 MHz half holding the primary instead. Asking HE first
    therefore does not fail; it answers 160, confidently and wrongly. Only the
    newest element present describes the whole channel.
    """
    # First, and only on 6 GHz: the sole element that can say 320 MHz. It
    # yields None whenever the Info sub-field is absent - the WiFi 7 AP's radios
    # print the EHT element without it - and the older elements then answer as
    # they always did.
    eht = _eht_geometry(entries, band)
    if eht is not None:
        return eht

    vht = _vht_geometry(entries, band)
    if vht is not None:
        width, center, center2 = vht
        return width, center, center2, CENTER_SOURCE_VHT

    # After VHT and before HT. An AP advertising both is not something 6 GHz
    # should produce, but if one does, VHT states its width outright and this
    # field may not - so the one that states wins. EHT is ahead of both for the
    # different reason given above: it is not that it states more firmly, it is
    # that the others cannot state 320 at all.
    he6 = _he_6ghz_geometry(entries, band)
    if he6 is not None:
        return he6

    found = _first(entries, "HT operation")
    if found is not None:
        offset = _child(found[1], "secondary channel offset")
        if offset in ("above", "below") and freq_mhz is not None:
            shift = 10 if offset == "above" else -10
            return 40, bounds.frequency_mhz(freq_mhz + shift), None, CENTER_SOURCE_HT
        if offset == "no secondary":
            return 20, freq_mhz, None, (CENTER_SOURCE_PRIMARY if freq_mhz is not None else None)
    return None, None, None, None


_SAE_AKMS = {"SAE", "FT-SAE", "SAE-EXT-KEY", "FT-SAE-EXT-KEY"}
_PSK_AKMS = {"PSK", "FT-PSK", "PSK-SHA256", "PSK-SHA384", "FT-PSK-SHA384"}


def _rsn_akms(children: list[str]) -> list[str]:
    """The RSN element's AKM suites as canonical names (glimta.core.scanner.
    suites). A missing Authentication suites field means the standard default,
    802.1X - the element is still there, and says what it says."""
    line = _child(children, "Authentication suites")
    if line is None:
        return list(suites.DEFAULT_AKM)
    return [akm for akm in suites.parse_akms(line) if akm is not None]


# The security labels - SECURITY_*, RSN_LABELS and their closed set
# SECURITY_LABELS - live with the models, in glimta.core.models.vocabulary;
# imported above, and reachable here.


def _rsn_label(children: list[str]) -> str | None:
    """RSN AKM suites -> label. An unrecognised suite yields None, not a guess.

    The fast-transition forms count as their base suite: an AP that offers
    only FT-PSK is WPA2, one that offers only FT-SAE is WPA3.
    """
    akms = _rsn_akms(children)
    has_sae = any(a in _SAE_AKMS for a in akms)
    has_psk = any(a in _PSK_AKMS for a in akms)
    has_8021x = any("802.1X" in a for a in akms)
    has_owe = "OWE" in akms

    if has_sae and has_psk:
        return SECURITY_WPA2_WPA3
    if has_sae:
        return SECURITY_WPA3
    if has_owe:
        return SECURITY_OWE
    if has_8021x:
        return SECURITY_WPA2_ENTERPRISE
    if has_psk:
        return SECURITY_WPA2
    return None


def _parse_security(entries) -> tuple[bool, str | None]:
    """Return (encrypted, security).

    - RSN and WPA together -> mixed mode (edge case 14)
    - No Privacy bit and no IE -> open (edge case 15)
    - Privacy bit but no IE -> encrypted=True, security=None (edge case 18)
    """
    capability = _first(entries, "capability")
    privacy = bool(capability and "Privacy" in capability[0])

    rsn = _first(entries, "RSN")
    wpa = _has(entries, "WPA")

    if rsn is not None:
        label = _rsn_label(rsn[1])
        if wpa and label is not None:
            return True, f"{SECURITY_WPA}/{label}"
        return True, label
    if wpa:
        return True, SECURITY_WPA
    if privacy:
        return True, None  # encrypted, type cannot be derived
    return False, SECURITY_OPEN


# --- RSN details, WPS, 802.11k/v/r -----------------------------------------
#
# A parsed scan always writes an explicit value for each of these; None in the
# model means "not recorded" (a scan file written before they were parsed).
# Without an RSN element there is nothing to read MFP, ciphers or AKMs from:
# mfp and group_cipher say "no_rsn", the lists are empty. The WPA (vendor)
# element's suites are not mixed in - these describe the RSN element only.
# Suite names are canonical (glimta.core.scanner.suites), not iw's spelling.
# The mfp values - NO_RSN, MFP_* and their closed set MFP_VALUES - live with
# the models, in glimta.core.models.vocabulary; they are imported above and
# stay reachable here.


def _parse_rsn_details(entries) -> dict:
    rsn = _first(entries, "RSN")
    if rsn is None:
        return {
            "mfp": NO_RSN,
            "group_cipher": NO_RSN,
            "pairwise_ciphers": [],
            "akm_suites": [],
        }
    children = rsn[1]
    capabilities = (_child(children, "Capabilities") or "").split()
    if "MFP-required" in capabilities:
        mfp = MFP_REQUIRED
    elif "MFP-capable" in capabilities:
        mfp = MFP_CAPABLE
    else:
        mfp = MFP_NONE
    # A field the element leaves out is the standard default. A suite whose
    # number no selector can carry is unknown: it leaves the lists, and a
    # group cipher that is one stays None rather than becoming the default.
    group = _child(children, "Group cipher")
    group_names = suites.parse_ciphers(group) if group is not None else []
    pairwise = _child(children, "Pairwise ciphers")
    return {
        "mfp": mfp,
        "group_cipher": group_names[0] if group_names else suites.DEFAULT_GROUP,
        "pairwise_ciphers": (
            list(suites.DEFAULT_PAIRWISE)
            if pairwise is None
            else [c for c in suites.parse_ciphers(pairwise) if c is not None]
        ),
        "akm_suites": _rsn_akms(children),
    }


def _listed(entries, element: str, capability: str) -> bool:
    """Whether a capability line appears under an element - bulleted ("* BSS
    Transition") or bare ("Neighbor Report"). False when the element is absent."""
    found = _first(entries, element)
    if found is None:
        return False
    return any(line.lstrip("* ").strip() == capability for line in found[1])


# --- BSS Load: station count and channel utilisation ----------------------
#
# iw prints the 802.11e BSS Load element as three bulleted sub-lines:
#
#     BSS Load:
#              * station count: 3
#              * channel utilisation: 35/255
#              * available admission capacity: 31250 [*32us]
#
# (British "utilisation", exactly as iw emits it.) Only the first two are read.
#
# "channel utilisation" is kept as iw's raw numerator. It is always "N/255", so
# a reader who wants a percentage can divide - storing 35 rather than "35/255"
# or 0.137 follows the same rule as generation_basis: a code or a raw number,
# never prose or a derived value. "available admission capacity" is not parsed
# at all (out of scope).
#
# The element is optional. Most BSSes in the fixtures do not publish it, and
# when it is absent this returns (None, None) - which is a different answer
# from "station count: 0", a real published value
# (ax56-scan-2.4-5ghz.txt:1024) that returns (0, ...). The two must
# never be conflated: "we don't know how many stations" and "no stations" are
# not the same fact.
_BSS_LOAD = "BSS Load"


def _bss_load_int(children: list[str], label: str) -> int | None:
    """A BSS Load sub-line's numeric value, or None if the line is missing or
    not a plain non-negative integer. "35/255" reads as 35 - the numerator is
    kept, the "/255" dropped."""
    raw = _child(children, label)
    if raw is None:
        return None
    return _ascii_int(raw.split("/", 1)[0].strip())


def _parse_bss_load(entries) -> tuple[int | None, int | None]:
    """Return (station_count, channel_utilisation) from the BSS Load element.

    Both are None when the element is absent for this BSS. When it is present
    but one sub-line is missing or unreadable, that field alone is None and the
    other keeps its value. channel_utilisation is the raw 0-255 numerator iw
    reports, not a percentage.
    """
    found = _first(entries, _BSS_LOAD)
    if found is None:
        return None, None
    children = found[1]
    return (
        bounds.two_octets(_bss_load_int(children, "station count")),
        bounds.octet(_bss_load_int(children, "channel utilisation")),
    )


def ie_flags(entries) -> dict[str, bool]:
    """Presence map of the IEs the generation inference needs."""
    return {
        # Legacy (802.11a/b/g) rates: only consulted when none of the four
        # below is there.
        "rates": _has_ie(entries, "Supported rates")
        or _has_ie(entries, "Extended supported rates"),
        "ht": _has_ie(entries, "HT capabilities") or _has_ie(entries, "HT operation"),
        "vht": _has_ie(entries, "VHT capabilities")
        or _has_ie(entries, "VHT operation"),
        # 5.19 never printed HE operation, so HE capabilities alone was the
        # signal. 6.17 prints both - see _has_ie for why the case differs.
        "he": _has_ie(entries, "HE capabilities") or _has_ie(entries, "HE operation"),
        "eht": _has_ie(entries, "EHT capabilities")
        or _has_ie(entries, "EHT operation"),
    }


def parse_block(block: str, vendor: VendorInfo | None = None) -> Network | None:
    """Turn a single BSS block into a Network. None when the BSSID is unreadable.

    `vendor` is the pre-resolved VendorInfo for this BSSID, which parse_scan
    computes once for the whole scan (local-MAC inference needs the other
    BSSIDs). Called on its own, with no scan context, this falls back to a
    plain OUI lookup on the BSSID alone - basis "oui" or "unknown", never
    "inferred-from-bssid".
    """
    header = _BSS_HEADER.match(block.split("\n", 1)[0])
    if header is None:
        return None
    bssid = header.group("bssid").lower()

    entries = _entries(block)
    ssid, hidden = _parse_ssid(entries)
    freq_mhz = _parse_freq(entries)
    band = band_for_freq(freq_mhz)
    channel, channel_source = _parse_channel(entries, freq_mhz)
    encrypted, security = _parse_security(entries)
    generation, generation_basis = infer_generation(band, ie_flags(entries))
    width, center, center2, center_source = _parse_geometry(entries, band, freq_mhz)
    station_count, channel_utilisation = _parse_bss_load(entries)
    rsn = _parse_rsn_details(entries)

    if vendor is None:
        name = oui_vendor(bssid)
        vendor = VendorInfo(name, BASIS_OUI if name is not None else BASIS_UNKNOWN)

    return Network(
        bssid=bssid,
        ssid=ssid,
        hidden=hidden,
        freq_mhz=freq_mhz,
        band=band,
        channel=channel,
        channel_source=channel_source,
        width_mhz=width,
        center_freq_mhz=center,
        center_freq2_mhz=center2,
        center_source=center_source,
        signal_dbm=_parse_signal(entries),
        last_seen_boottime_s=_parse_last_seen_boottime(entries),
        encrypted=encrypted,
        security=security,
        mfp=rsn["mfp"],
        group_cipher=rsn["group_cipher"],
        pairwise_ciphers=rsn["pairwise_ciphers"],
        akm_suites=rsn["akm_suites"],
        wps=_has(entries, "WPS"),
        rm_neighbor_report=_listed(entries, "RM enabled capabilities", "Neighbor Report"),
        bss_transition=_listed(entries, "Extended capabilities", "BSS Transition"),
        ft=any(suites.is_ft(akm) for akm in rsn["akm_suites"]),
        generation=generation,
        generation_basis=generation_basis,
        associated="-- associated" in header.group("tail"),
        vendor=vendor.vendor,
        vendor_basis=vendor.basis,
        station_count=station_count,
        channel_utilisation=channel_utilisation,
    )


def interface_in_scan(text: str) -> str | None:
    """Which interface the raw output was taken on, from the "(on wlp7s0)" suffix.

    Returns None when more than one interface appears - nothing is guessed. Mock
    mode uses this to learn the recorded output's own interface.
    """
    names = set()
    for block in split_blocks(text):
        header = _BSS_HEADER.match(block.split("\n", 1)[0])
        if header is not None and header.group("iface"):
            names.add(header.group("iface"))
    return names.pop() if len(names) == 1 else None


def parse_scan(text: str) -> list[Network]:
    """Return every BSS found in raw `iw scan` output."""
    blocks = split_blocks(text)

    # Resolve vendors for the whole scan at once: a locally-administered BSSID
    # borrows its manufacturer from a globally-administered sibling in the same
    # scan, so vendors_for_scan has to see every BSSID together. Cheap - it
    # only reads the header line of each block.
    bssids = []
    for block in blocks:
        header = _BSS_HEADER.match(block.split("\n", 1)[0])
        if header is not None:
            bssids.append(header.group("bssid").lower())
    vendors = vendors_for_scan(bssids)

    networks = []
    for block in blocks:
        header = _BSS_HEADER.match(block.split("\n", 1)[0])
        vendor = vendors.get(header.group("bssid").lower()) if header else None
        network = parse_block(block, vendor)
        if network is not None:
            networks.append(network)

    # Two or more blocks marked "-- associated" can mean the text was not all
    # the kernel's: iw prints the WPS device fields unescaped, and a neighbour can
    # put a line break and a whole fake "BSS ... -- associated" header into its
    # own beacon (found by fuzzing). They can also be the links of one
    # multi-link connection, and this reader cannot know that: it does not read
    # the MLD address from the text. Which mark is real cannot be told from the
    # scan alone (the scan flow has no `iw link` reading beside it), so each
    # marked record is unknown (None) - neither connected nor "not connected".
    # The others stay False: nothing in the text claims them.
    marked = [one for one in networks if one.associated]
    if len(marked) > 1:
        for n in marked:
            n.associated = None
    return networks
