"""The kernel's scan table a test hands a RealScanner.

tests/conftest.py lets no test read this machine's table, so a RealScanner
that scans is given one of these: RealScanner(..., **kernel_has(entry(1))).
"""

from __future__ import annotations

from typing import Callable

from glimta.core.scanner import nl80211

#: The index every made-up card has.
IFINDEX = 7


def element(number: int, body: bytes = b"") -> bytes:
    """One information element."""
    return bytes([number, len(body)]) + body


def bssid(last: int) -> str:
    """The made-up address entry(last) has, as a record writes it."""
    return _address(last).hex(":")


def _address(last: int) -> bytes:
    return bytes([2, 0, 0, 0, 0, last])


def entry(last: int, name: bytes | None = b"example", more: bytes = b"", **fields) -> nl80211.BssEntry:
    """A BSS of the table with the address 02:00:00:00:00:<last>: an SSID
    element (none when `name` is None), Supported Rates, then `more`.
    `fields` are BssEntry's own; 2412 MHz, -50 dBm and an ESS without the
    Privacy bit when not given."""
    given = {"freq_mhz": 2412, "capability": 0x0001, "signal_mbm": -5000, **fields}
    given.setdefault("elements", (b"" if name is None else element(0, name)) + element(1, b"\x82\x84") + more)
    return nl80211.BssEntry(bssid=_address(last), **given)


def kernel_has(*entries: nl80211.BssEntry, reads: list | None = None) -> dict:
    """RealScanner arguments: the table holds `entries`. Each read is noted
    in `reads` as (index, timeout)."""
    return _reader(lambda: list(entries), reads)


def kernel_fails(error: BaseException, reads: list | None = None) -> dict:
    """RealScanner arguments: every read of the table raises `error`."""
    def fail():
        raise error

    return _reader(fail, reads)


def kernel_unreadable(cause: str = nl80211.CAUSE_SOCKET) -> dict:
    """RealScanner arguments: the table cannot be read on this system, so
    the scan is read from iw's text."""
    return kernel_fails(nl80211.TableUnusable(cause, "made up"))


def _reader(answer: Callable[[], list], reads: list | None) -> dict:
    def scan_table(ifindex, timeout):
        if reads is not None:
            reads.append((ifindex, timeout))
        return answer()

    return {"scan_table": scan_table, "ifindex_of": lambda _name: IFINDEX}
