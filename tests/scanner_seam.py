"""The one seam through which a test hands glimta-scan or the server command
the scanner it should run with - and, below it, the kernel's scan table a
test hands a RealScanner.

Both entry points choose their scanner through glimta.core.scanner.choice.
build_with(monkeypatch, make) makes the platform "linux" for the test and
has the "linux" registration build `make(settings)`, where `settings` is
what the entry point asked for (choice.ScannerSettings: scan_via, the mock's
recordings). The scan routes stay Linux's, so a test's command line is
parsed as on Linux. When the test ends, monkeypatch puts the registry entry
and the platform function back.

The product's own builder is not reached: what the entry point gets is
whatever `make` returns, so a test that goes through this seam starts no
program, on any platform, unless its own `make` does. (--mock does not go
through a registration at all.)
"""

from __future__ import annotations

from typing import Callable

import pytest

from glimta.core.scanner import choice, nl80211
from glimta.core.scanner.base import Scanner


def build_with(monkeypatch: pytest.MonkeyPatch, make: Callable[[choice.ScannerSettings], Scanner]) -> None:
    linux = choice.REGISTRY["linux"]
    monkeypatch.setattr(choice, "current_platform", lambda: "linux")
    monkeypatch.setitem(choice.REGISTRY, "linux", choice.Registration(make, linux.scan_via))


# --- the kernel's scan table --------------------------------------------------------
#
# tests/conftest.py lets no test read this machine's table, so a RealScanner
# that scans is given one of these: RealScanner(..., **kernel_has(entry(1))).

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
