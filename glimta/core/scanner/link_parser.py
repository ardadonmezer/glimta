"""Parsing the output of `iw dev <interface> link`.

Text only: no subprocess, no files, same split as the scan parser.

The format looks similar to `iw scan` but differs in ways that break a shared
parser, all confirmed against fixtures/intel-link-legacy-tx.txt with `cat -A`:

    Connected to 04:d9:f5:a5:cb:81 (on wlp7s0)
    <tab>SSID: bvj
    <tab>freq: 2437
    <tab>RX: 829228767 bytes (614981 packets)
    <tab>signal: -63 dBm
    <tab>rx bitrate: 115.6 MBit/s MCS 13 short GI
    <tab>tx bitrate: 1.0 MBit/s
    <blank line>
    <tab>bss flags:<tab>
    <tab>dtim period:<tab>3
    <tab>beacon int:<tab>100

- The header has a SPACE before "(on ...)"; the scan header does not.
- Some fields separate key from value with a TAB rather than a space.
- There is a blank line in the middle of the block; it ends nothing.
- "bss flags:" arrives with an empty value.
- rx bitrate carries an MCS index and a GI, tx bitrate carries neither.

A multi-link (WiFi 7) connection is printed in another shape
(fixtures/wifi7-client-link-three-links.txt):

    Connected to <address of the whole> (on wifi7)
    <tab>SSID: bvj
    <tab>Link 0 BSSID <address of the link>
    <tab><tab>freq: 2412.0
    MLD <address of the whole> stats:
    <tab>RX: 176224 bytes (685 packets)
    <tab>signal: -69 dBm

- The header's address is no BSSID; each link has a line with its own.
- The frequency is per link, two tabs deep; there is no one-tab "freq:".
- A link without an id is printed as "Link -1".
- The signal, the rates and the counters are printed once, for the whole.

`iw link` does NOT require root, unlike `iw scan`.
"""

from __future__ import annotations

import re
from dataclasses import replace

from glimta.core import bounds
from glimta.core.models import band_for_freq, channel_for_freq
from glimta.core.models.vocabulary import CHANNEL_SOURCE_FREQ
from glimta.core.scanner import numbers
from glimta.core.scanner.ssid import parse_ssid
from glimta.core.models.link import Bitrate, Link, LinkPart

_HEADER = re.compile(
    r"^Connected to\s+(?P<bssid>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
    r"(?:\s*\(on\s+(?P<iface>[^)]*)\))?"
)
_NOT_CONNECTED = re.compile(r"^Not connected\.?\s*$")

# A field line: one tab, a key, a colon, then a single space OR tab, then the
# value. The separator has to allow a tab: "bss flags:\t" and "dtim period:\t3"
# use one, while "SSID: bvj" uses a space.
_FIELD = re.compile(r"^\t([^:]+):[ \t]?(.*)$")

# The lines only a multi-link connection has: a link with its BSSID, that
# link's frequency under it, and the header of the statistics of the whole.
_LINK = re.compile(r"^\tLink (-?[0-9]{1,3}) BSSID ([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s*$")
_LINK_FREQ = re.compile(r"^\t\tfreq:[ \t]?(.*)$")
_MLD_STATS = re.compile(r"^MLD [0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5} stats:")
# The highest link id 802.11be allows; a number outside 0-14 is no id.
_LINK_ID_MAX = 14

# Numbers are read by glimta.core.scanner.numbers and bounded by
# glimta.core.bounds. The byte and packet counters get
# twenty digits (a 64-bit counter has at most twenty); bounding them is also
# what keeps _COUNTERS linear: unbounded, a long run of digits before a
# missing "bytes" made the search quadratic (found by fuzzing).
_COUNTERS = re.compile(r"(?<!\d)([0-9]{1,20})\s+bytes\s+\(([0-9]{1,20})\s+packets\)")

# Bitrate detail. iw prints MCS / VHT-MCS / HE-MCS / EHT-MCS depending on the
# generation, so the prefix is optional in the pattern.
_MCS = re.compile(r"\b(?:VHT-|HE-|EHT-)?MCS\s+([0-9]{1,10})(?![\w.])")
_NSS = re.compile(r"\b(?:VHT-|HE-|EHT-)?NSS\s+([0-9]{1,10})(?![\w.])")
_BW = re.compile(r"\b([0-9]{1,10})MHz\b")


def _fields(text: str) -> dict[str, str]:
    """Key -> value for every field line. A blank line ends nothing."""
    out: dict[str, str] = {}
    for line in text.split("\n"):
        m = _FIELD.match(line)
        if m:
            # First occurrence wins; iw does not repeat keys, but a duplicate
            # should not silently overwrite the value that was already read.
            out.setdefault(m.group(1), m.group(2))
    return out


def _frequency(value: str | None) -> int | None:
    freq = bounds.frequency_mhz(numbers.number(value))
    return None if freq is None else int(freq)


def _links(text: str) -> tuple[bool, list[LinkPart]]:
    """Whether the text is that of a multi-link connection, and its links in
    the order they are printed. An ordinary connection has none of the lines."""
    multi, links = False, []
    for line in text.split("\n"):
        if m := _LINK.match(line):
            number = int(m.group(1))
            links.append(LinkPart(bssid=m.group(2).lower(),
                                  link_id=number if 0 <= number <= _LINK_ID_MAX else None))
        elif links and links[-1].freq_mhz is None and (m := _LINK_FREQ.match(line)):
            links[-1] = replace(links[-1], freq_mhz=_frequency(m.group(1)))
        multi = multi or bool(links) or _MLD_STATS.match(line) is not None
    return multi, links


def _matched(pattern: re.Pattern, value: str, bound):
    """The number of an "MCS 13"-shaped part of a bitrate line, or None."""
    m = pattern.search(value)
    return bound(int(m.group(1))) if m else None


def _parse_bitrate(value: str | None) -> Bitrate:
    """Parse one bitrate line, keeping the original text.

    Whatever is absent stays None: the fixture's tx line is bare "1.0 MBit/s"
    with no MCS and no GI, and that is a normal reading, not a parse failure.
    """
    if value is None:
        return Bitrate()

    # "short GI" appears when short guard interval is in use. Its absence is not
    # proof of a long GI - some iw versions simply do not print it - so short_gi
    # is True or None, never False.
    short_gi = True if "short GI" in value else None

    return Bitrate(
        mbps=bounds.rate_mbps(numbers.number(value)),
        mcs=_matched(_MCS, value, bounds.octet),
        nss=_matched(_NSS, value, bounds.octet),
        width_mhz=_matched(_BW, value, bounds.channel_width_mhz),
        short_gi=short_gi,
        raw=value.strip() or None,
    )


def _parse_ssid(value: str | None) -> tuple[str | None, bool]:
    """Same contract and the same decoding as the scan parser: an empty SSID
    means hidden, and the name is decoded from iw's escaped text."""
    if value is None:
        return None, False
    return parse_ssid(value)


def _parse_flags(value: str | None) -> list[str] | None:
    """bss flags. An empty value is None, not [].

    iw prints the key even when nothing follows it, so an empty value cannot be
    told apart from "the driver did not report any"; claiming "no flags are set"
    would be a guess.
    """
    if value is None:
        return None
    flags = value.split()
    return flags or None


def interface_in_link(text: str) -> str | None:
    """Which interface the recording was taken on, from the header suffix.

    Mock mode uses this so the link view reads its own recording rather than
    inheriting the scan fixture's interface - the two fixtures in this repo were
    captured on different adapters.
    """
    for line in text.split("\n"):
        header = _HEADER.match(line)
        if header:
            return header.group("iface") or None
    return None


def parse_link(text: str) -> Link:
    """Turn raw `iw link` output into a Link.

    Unparseable or empty input yields Link(connected=False) rather than raising:
    "not connected" is a normal state, and the panel has to keep working.
    """
    for line in text.split("\n"):
        if _NOT_CONNECTED.match(line):
            return Link(connected=False)

    header = None
    for line in text.split("\n"):
        header = _HEADER.match(line)
        if header:
            break
    if header is None:
        return Link(connected=False)

    fields = _fields(text)
    ssid, hidden = _parse_ssid(fields.get("SSID"))
    freq_mhz = _frequency(fields.get("freq"))
    channel = channel_for_freq(freq_mhz)

    link = Link(
        connected=True,
        interface=header.group("iface") or None,
        bssid=header.group("bssid").lower(),
        ssid=ssid,
        hidden=hidden,
        freq_mhz=freq_mhz,
        band=band_for_freq(freq_mhz),
        channel=channel,
        # `iw link` carries no DS or HT IE, so the frequency is the only source.
        channel_source=CHANNEL_SOURCE_FREQ if channel is not None else None,
        signal_dbm=bounds.signal_dbm(numbers.number(fields.get("signal"))),
        signal_avg_dbm=bounds.signal_dbm(numbers.number(fields.get("signal avg"))),
        rx=_parse_bitrate(fields.get("rx bitrate")),
        tx=_parse_bitrate(fields.get("tx bitrate")),
        bss_flags=_parse_flags(fields.get("bss flags")),
        dtim_period=bounds.octet(numbers.integer(fields.get("dtim period"))),
        beacon_int_tu=bounds.two_octets(numbers.integer(fields.get("beacon int"))),
    )

    for key, byte_attr, packet_attr in (
        ("RX", "rx_bytes", "rx_packets"),
        ("TX", "tx_bytes", "tx_packets"),
    ):
        m = _COUNTERS.search(fields.get(key, ""))
        if m:
            setattr(link, byte_attr, bounds.counter(int(m.group(1))))
            setattr(link, packet_attr, bounds.counter(int(m.group(2))))

    # The header's address is that of the whole when the text names links or
    # the statistics of the whole; what is then the link's is of_links' to say.
    multi, links = _links(text)
    return link.of_links(link.bssid, links) if multi else link
