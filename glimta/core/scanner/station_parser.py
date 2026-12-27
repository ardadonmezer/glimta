"""Parsing the output of `iw dev <interface> station dump`.

Confirmed against fixtures/ax210-station-dump.txt with `cat -A`
(Intel AX210 / iwlwifi, iw 6.17 - a single driver, a limitation this
carries):

    Station 36:c5:99:e1:4a:a6 (on wlp2s0)
    <tab>authorized:<tab>yes
    <tab>inactive time:<tab>29 ms
    <tab>rx bytes:<tab>883297035
    <tab>beacon loss:<tab>0
    <tab><tab>beacon rx:<tab>96101
    <tab>signal:  <tab>-76 [-88, -76] dBm
    <tab>signal avg:<tab>-80 dBm
    <tab>tx bitrate:<tab>48.7 MBit/s HE-MCS 4 HE-NSS 1 HE-GI 1 HE-DCM 0
    <tab>DTIM period:<tab>1
    <tab>beacon interval:100
    <tab>short slot time:yes
    <tab>connected time:<tab>18298 seconds
    <tab>associated at [boottime]:<tab>5210.806s

Three things differ from `iw link`'s format, all confirmed on hardware rather
than assumed:

- "beacon rx:" sits under "beacon loss:" with TWO leading tabs, not one - it
  is printed as a sub-item. The field regex accepts one-or-more leading tabs
  for this reason (`iw link`'s only ever needs exactly one).
- Some lines have no separator at all between the colon and the value
  ("beacon interval:100", "short slot time:yes") rather than a space or a tab.
- "DTIM period" is capitalised here; `iw link` prints "dtim period" in
  lowercase. Different command, different casing - matched literally rather
  than folded, so a real difference between the two commands is not hidden.

A multi-link (WiFi 7) connection is one block too, under the address of the
whole (fixtures/wifi7-client-station-dump-multi-link.txt). iw can print the
links after the station's own fields, each as "<tab>Link N:" with fields of
the same names two tabs deep; reading stops there, so a link's value is never
taken for the connection's.

The header line carries a MAC, not a BSSID - same shape as `iw link`'s
"Connected to <bssid> (on <if>)" (a space before the parenthesis), but the
output is a LIST of these blocks, not one. `station dump` prints one block per
associated station: usually one on a client interface, zero when nothing is
associated, more than one on an AP.

`tx bitrate` / `rx bitrate` use the exact same sub-language `iw link` does
(MCS / VHT-MCS / HE-MCS, optional NSS, optional width, "short GI" vs. HE's
GI index), so parsing them is not reimplemented here - `Bitrate` and its
parser are imported from `link_parser` rather than duplicated.

`iw dev <interface> station dump` needs no root, like `iw link`.
"""

from __future__ import annotations

import re

from glimta.core import bounds
from glimta.core.models.station import Station
from glimta.core.scanner import numbers
from glimta.core.scanner.link_parser import _parse_bitrate

_HEADER = re.compile(
    r"^Station\s+(?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
    r"(?:\s*\(on\s+(?P<iface>[^)]*)\))?"
)

# One-or-more leading tabs, unlike link_parser's single tab: "beacon rx:" is
# nested one level deeper than every other field in the same block. The key
# may not START with a tab: with "\t+" and "[^:]+" both able to take the
# tabs, a long line with no colon was matched quadratically (found by
# fuzzing); now the split between the two is the only one possible.
_FIELD = re.compile(r"^\t+([^:\t][^:]*):[ \t]?(.*)$")

# The first line of a link's own block; no field of the station itself is
# named so.
_LINK_BLOCK = re.compile(r"^\t+Link -?[0-9]{1,3}:")

_YES_NO = {"yes": True, "no": False}


def _fields(text: str) -> dict[str, str]:
    """Key -> value for every field line of the station itself, up to the
    first block of one of its links."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if _LINK_BLOCK.match(line):
            break
        m = _FIELD.match(line)
        if m:
            # First occurrence wins, matching link_parser's _fields.
            out.setdefault(m.group(1), m.group(2))
    return out


def _bool(value: str | None) -> bool | None:
    """"yes" / "no" -> True / False. Anything else, including absence, is
    None rather than a guess."""
    if value is None:
        return None
    return _YES_NO.get(value.strip())


def _str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _blocks(text: str) -> list[tuple[re.Match, str]]:
    """Split raw text into (header match, body text) pairs, one per station.

    A line that is not a header is appended to whichever station's body is
    currently open; text before the first header (there should be none) is
    dropped, the same way parse_link ignores anything before "Connected to".
    """
    found: list[tuple[re.Match, list[str]]] = []
    for line in text.splitlines():
        header = _HEADER.match(line)
        if header:
            found.append((header, []))
        elif found:
            found[-1][1].append(line)
    return [(header, "\n".join(lines)) for header, lines in found]


def _build_station(header: re.Match, body: str) -> Station:
    fields = _fields(body)

    station = Station(
        mac=header.group("mac").lower(),
        interface=header.group("iface") or None,
        inactive_time_ms=bounds.counter(numbers.integer(fields.get("inactive time"))),
        rx_bytes=bounds.counter(numbers.integer(fields.get("rx bytes"))),
        rx_packets=bounds.counter(numbers.integer(fields.get("rx packets"))),
        tx_bytes=bounds.counter(numbers.integer(fields.get("tx bytes"))),
        tx_packets=bounds.counter(numbers.integer(fields.get("tx packets"))),
        tx_retries=bounds.counter(numbers.integer(fields.get("tx retries"))),
        tx_failed=bounds.counter(numbers.integer(fields.get("tx failed"))),
        rx_drop_misc=bounds.counter(numbers.integer(fields.get("rx drop misc"))),
        # "signal:  \t-76 [-88, -76] dBm" - the first number is the instant
        # RSSI; the bracketed [min, max] per-chain spread is not parsed, there
        # is no field for it above and inventing one would be a guess about
        # what a caller wants from per-antenna data.
        signal_dbm=bounds.signal_dbm(numbers.number(fields.get("signal"))),
        signal_avg_dbm=bounds.signal_dbm(numbers.number(fields.get("signal avg"))),
        tx_bitrate=_parse_bitrate(fields.get("tx bitrate")),
        rx_bitrate=_parse_bitrate(fields.get("rx bitrate")),
        beacon_loss=bounds.counter(numbers.integer(fields.get("beacon loss"))),
        beacon_rx=bounds.counter(numbers.integer(fields.get("beacon rx"))),
        beacon_signal_avg_dbm=bounds.signal_dbm(numbers.number(fields.get("beacon signal avg"))),
        connected_time_s=bounds.counter(numbers.integer(fields.get("connected time"))),
        associated_at_boottime_s=bounds.seconds(numbers.seconds(fields.get("associated at [boottime]"))),
        dtim_period=bounds.octet(numbers.integer(fields.get("DTIM period"))),
        beacon_int_tu=bounds.two_octets(numbers.integer(fields.get("beacon interval"))),
        authorized=_bool(fields.get("authorized")),
        authenticated=_bool(fields.get("authenticated")),
        associated=_bool(fields.get("associated")),
        preamble=_str(fields.get("preamble")),
        wmm_wme=_bool(fields.get("WMM/WME")),
        mfp=_bool(fields.get("MFP")),
        tdls_peer=_bool(fields.get("TDLS peer")),
    )
    return station


def interface_in_station_dump(text: str) -> str | None:
    """Which interface the recording was taken on, from the first header.

    Same purpose as link_parser.interface_in_link: lets mock mode read the
    interface name from the recording itself rather than guessing one.
    """
    for header, _body in _blocks(text):
        return header.group("iface") or None
    return None


def parse_station_dump(text: str) -> list[Station]:
    """Turn raw `station dump` text into a list of Station.

    Empty or unparseable input yields an empty list, never an error: no
    associated stations is `station dump`'s normal, complete answer, printed
    as no output at all.
    """
    return [_build_station(header, body) for header, body in _blocks(text)]
