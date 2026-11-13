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

`iw link` does NOT require root, unlike `iw scan`.
"""

from __future__ import annotations

import re

from glimta.core.models import band_for_freq, channel_for_freq
from glimta.core.scanner.iw_parser import CHANNEL_SOURCE_FREQ
from glimta.core.scanner.ssid import parse_ssid
from glimta.core.models.link import Bitrate, Link

_HEADER = re.compile(
    r"^Connected to\s+(?P<bssid>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
    r"(?:\s*\(on\s+(?P<iface>[^)]*)\))?"
)
_NOT_CONNECTED = re.compile(r"^Not connected\.?\s*$")

# A field line: one tab, a key, a colon, then a single space OR tab, then the
# value. The separator has to allow a tab: "bss flags:\t" and "dtim period:\t3"
# use one, while "SSID: bvj" uses a space.
_FIELD = re.compile(r"^\t([^:]+):[ \t]?(.*)$")

# Every number is bounded in length and ASCII-only, with lookarounds so a
# longer run of digits reads as no number rather than as its first digits -
# see iw_parser._NUM for why. The byte and packet counters get
# twenty digits (a 64-bit counter has at most twenty); bounding them is also
# what keeps _COUNTERS linear: unbounded, a long run of digits before a
# missing "bytes" made the search quadratic (found by fuzzing).
_NUM = re.compile(r"(?<![\d.])-?\d{1,10}(?:\.\d{1,6})?(?![\d.])")
_COUNTERS = re.compile(r"(?<!\d)(\d{1,20})\s+bytes\s+\((\d{1,20})\s+packets\)")

# Bitrate detail. iw prints MCS / VHT-MCS / HE-MCS / EHT-MCS depending on the
# generation, so the prefix is optional in the pattern.
_MCS = re.compile(r"\b(?:VHT-|HE-|EHT-)?MCS\s+(\d{1,10})(?!\d)")
_NSS = re.compile(r"\b(?:VHT-|HE-|EHT-)?NSS\s+(\d{1,10})(?!\d)")
_BW = re.compile(r"\b(\d{1,10})MHz\b")


def _fields(text: str) -> dict[str, str]:
    """Key -> value for every field line. A blank line ends nothing."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = _FIELD.match(line)
        if m:
            # First occurrence wins; iw does not repeat keys, but a duplicate
            # should not silently overwrite the value that was already read.
            out.setdefault(m.group(1), m.group(2))
    return out


def _int(value: str | None) -> int | None:
    if value is None:
        return None
    m = _NUM.search(value)
    return int(float(m.group())) if m else None


def _float(value: str | None) -> float | None:
    if value is None:
        return None
    m = _NUM.search(value)
    return float(m.group()) if m else None


def _parse_bitrate(value: str | None) -> Bitrate:
    """Parse one bitrate line, keeping the original text.

    Whatever is absent stays None: the fixture's tx line is bare "1.0 MBit/s"
    with no MCS and no GI, and that is a normal reading, not a parse failure.
    """
    if value is None:
        return Bitrate()

    mcs = _MCS.search(value)
    nss = _NSS.search(value)
    width = _BW.search(value)
    # "short GI" appears when short guard interval is in use. Its absence is not
    # proof of a long GI - some iw versions simply do not print it - so short_gi
    # is True or None, never False.
    short_gi = True if "short GI" in value else None

    return Bitrate(
        mbps=_float(value),
        mcs=int(mcs.group(1)) if mcs else None,
        nss=int(nss.group(1)) if nss else None,
        width_mhz=int(width.group(1)) if width else None,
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
    for line in text.splitlines():
        header = _HEADER.match(line)
        if header:
            return header.group("iface") or None
    return None


def parse_link(text: str) -> Link:
    """Turn raw `iw link` output into a Link.

    Unparseable or empty input yields Link(connected=False) rather than raising:
    "not connected" is a normal state, and the panel has to keep working.
    """
    for line in text.splitlines():
        if _NOT_CONNECTED.match(line):
            return Link(connected=False)

    header = None
    for line in text.splitlines():
        header = _HEADER.match(line)
        if header:
            break
    if header is None:
        return Link(connected=False)

    fields = _fields(text)
    ssid, hidden = _parse_ssid(fields.get("SSID"))
    freq_mhz = _int(fields.get("freq"))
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
        signal_dbm=_float(fields.get("signal")),
        signal_avg_dbm=_float(fields.get("signal avg")),
        rx=_parse_bitrate(fields.get("rx bitrate")),
        tx=_parse_bitrate(fields.get("tx bitrate")),
        bss_flags=_parse_flags(fields.get("bss flags")),
        dtim_period=_int(fields.get("dtim period")),
        beacon_int_tu=_int(fields.get("beacon int")),
    )

    for key, byte_attr, packet_attr in (
        ("RX", "rx_bytes", "rx_packets"),
        ("TX", "tx_bytes", "tx_packets"),
    ):
        m = _COUNTERS.search(fields.get(key, ""))
        if m:
            setattr(link, byte_attr, int(m.group(1)))
            setattr(link, packet_attr, int(m.group(2)))

    return link
