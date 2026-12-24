"""glimta.core.scanner.nl80211: the reader of the kernel's scan table.

Every message here is built by the test, byte by byte, from the layouts in
<linux/netlink.h>, <linux/genetlink.h> and <linux/nl80211.h>, and arrives
through a made-up socket: no test opens a netlink socket. Held here are what
is asked, what is returned per BSS, and which of the four exceptions each
answer that is no table becomes. The socket is closed in every case.
"""

from __future__ import annotations

import errno
import socket
import struct

import pytest

from glimta.core.scanner import nl80211
from glimta.core.scanner.nl80211 import (
    CAUSE_FAMILY,
    CAUSE_REPLY,
    CAUSE_SOCKET,
    REREADS,
    BssEntry,
    TableInterrupted,
    TableRefused,
    TableTimedOut,
    TableUnusable,
    interface_index,
    scan_table,
)

FAMILY = 0x1C
CONTROL = 0x10
ERROR, DONE = 2, 3
MULTI, DUMP_INTR = 0x02, 0x10
IFINDEX = 7
FIRST = bytes([2, 0, 0, 0, 0, 1])
SECOND = bytes([2, 0, 0, 0, 0, 2])


# --- building messages -----------------------------------------------------------------

def attribute(kind: int, value: bytes) -> bytes:
    return struct.pack("=HH", 4 + len(value), kind) + value + bytes(-len(value) % 4)


def message(kind: int, payload: bytes, flags: int = 0, sequence: int = 0) -> bytes:
    whole = struct.pack("=IHHII", 16 + len(payload), kind, flags, sequence, 0) + payload
    return whole + bytes(-len(whole) % 4)


def family_reply(number: int = FAMILY) -> bytes:
    return message(CONTROL, struct.pack("=BBH", 1, 2, 0) + attribute(2, b"nl80211\0")
                   + attribute(1, struct.pack("=H", number)))


def bss(bssid: bytes | None = FIRST, more: bytes = b"") -> bytes:
    return (b"" if bssid is None else attribute(1, bssid)) + more


def result(inner: bytes, flags: int = MULTI, kind: int = FAMILY) -> bytes:
    """One NEW_SCAN_RESULTS message; the nested attribute carries NLA_F_NESTED."""
    return message(kind, struct.pack("=BBH", 34, 1, 0) + attribute(46, struct.pack("=I", 1))
                   + attribute(3, struct.pack("=I", IFINDEX)) + attribute(47 | 0x8000, inner), flags)


def done(number: int = 0, flags: int = MULTI) -> bytes:
    return message(DONE, struct.pack("=i", number), flags)


def error(number: int) -> bytes:
    return message(ERROR, struct.pack("=i", number) + bytes(16))


class Truncated(bytes):
    """A datagram the kernel says it cut to fit."""


class FromPort(bytes):
    """A datagram another process sent."""


class FakeSocket:
    """Answers request n with script[n]: a list of datagrams or exceptions.
    The sequence number of the request is written into every message, unless
    the message has one already."""

    def __init__(self, *script):
        self.script = [list(answer) for answer in script]
        self.sent: list[bytes] = []
        self.timeouts: list[float] = []
        self.waiting: list = []
        self.closed = 0

    def settimeout(self, seconds):
        self.timeouts.append(seconds)

    def send(self, data):
        self.sent.append(data)
        self.waiting += self.script.pop(0)
        return len(data)

    def recvmsg(self, _size):
        if not self.waiting:
            raise TimeoutError("timed out")
        answer = self.waiting.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        flags = socket.MSG_TRUNC if isinstance(answer, Truncated) else 0
        port = 4242 if isinstance(answer, FromPort) else 0
        return self._numbered(bytes(answer)), [], flags, (port, 0)

    def _numbered(self, data: bytes) -> bytes:
        sequence, out, at = struct.unpack_from("=I", self.sent[-1], 8)[0], bytearray(data), 0
        while at + 16 <= len(out):
            if struct.unpack_from("=I", out, at + 8)[0] == 0:
                struct.pack_into("=I", out, at + 8, sequence)
            at += max(16, (struct.unpack_from("=I", out, at)[0] + 3) & ~3)
        return bytes(out)

    def close(self):
        self.closed += 1


def read(*dumps, timeout=15.0, **kwargs):
    """(entries, socket) of a read whose family is resolved and whose dumps
    are answered with `dumps`."""
    sock = FakeSocket([family_reply()], *dumps)
    try:
        return scan_table(IFINDEX, timeout, open_socket=lambda: sock, **kwargs), sock
    finally:
        assert sock.closed == 1


def failure(kind, *dumps, **kwargs):
    with pytest.raises(nl80211.TableError) as caught:
        read(*dumps, **kwargs)
    assert type(caught.value) is kind
    return caught.value


# --- what is asked ---------------------------------------------------------------------

def test_the_family_is_resolved_and_one_dump_asked_for_the_index():
    _entries, sock = read([done()])
    family, dump = sock.sent
    assert struct.unpack_from("=IHHI", family) == (len(family), CONTROL, 0x01, 1)
    assert family[16:] == struct.pack("=BBH", 3, 1, 0) + attribute(2, b"nl80211\0")
    assert struct.unpack_from("=IHHI", dump) == (len(dump), FAMILY, 0x301, 2)
    assert dump[16:] == struct.pack("=BBH", 32, 1, 0) + attribute(3, struct.pack("=I", IFINDEX))


# --- a good table ----------------------------------------------------------------------

EVERYTHING = b"".join((
    attribute(2, struct.pack("=I", 5180)),
    attribute(5, struct.pack("=H", 0x0411)),
    attribute(6, b"\x00\x03one"),
    attribute(7, struct.pack("=i", -5550)),
    attribute(9, struct.pack("=I", 1)),
    attribute(15, struct.pack("=Q", 1_000_250_000_000)),
))


def test_every_value_of_an_entry():
    entries, _sock = read([result(bss(more=EVERYTHING)) + done()])
    assert entries == [BssEntry(bssid=FIRST, freq_mhz=5180, capability=0x0411, elements=b"\x00\x03one",
                                signal_mbm=-5550, last_seen_boottime_ns=1_000_250_000_000, status=1)]


def test_an_entry_with_nothing_but_its_address():
    entries, _sock = read([result(bss()) + done()])
    assert entries == [BssEntry(FIRST, None, None, b"", None, None, None)]


def test_a_table_with_no_entries():
    assert read([done()])[0] == []


def test_a_dump_over_several_datagrams_keeps_the_kernels_order():
    third = bytes([2, 0, 0, 0, 0, 3])
    entries, _sock = read([result(bss(SECOND)) + result(bss(FIRST)), result(bss(third)), done()])
    assert [e.bssid for e in entries] == [SECOND, FIRST, third]


def test_an_attribute_it_does_not_know_is_passed_over():
    entries, _sock = read([result(attribute(200, b"\x01\x02\x03") + bss(more=EVERYTHING + attribute(77, b""))) + done()])
    assert [(e.bssid, e.freq_mhz) for e in entries] == [(FIRST, 5180)]


def test_the_beacons_own_elements_are_not_the_entrys():
    """NL80211_BSS_BEACON_IES beside or without INFORMATION_ELEMENTS."""
    beacon = attribute(11, b"\x00\x06beacon")
    entries, _sock = read([result(bss(FIRST, attribute(6, b"\x00\x03one") + beacon))
                           + result(bss(SECOND, beacon)) + done()])
    assert [e.elements for e in entries] == [b"\x00\x03one", b""]


@pytest.mark.parametrize("payload", [bss(None, EVERYTHING), b""])
def test_a_message_without_an_address_is_no_entry(payload):
    entries, _sock = read([result(payload) + result(bss(SECOND)) + done()])
    assert [e.bssid for e in entries] == [SECOND]


def test_a_message_without_a_bss_is_no_entry():
    empty = message(FAMILY, struct.pack("=BBH", 34, 1, 0) + attribute(3, struct.pack("=I", IFINDEX)), MULTI)
    assert read([empty + done()])[0] == []


def test_what_does_not_answer_the_request_is_passed_over():
    """A datagram from another process, a message with another request's
    number, a NOOP and an acknowledgement."""
    stale = message(FAMILY, result(bss(SECOND))[16:], MULTI, sequence=99)
    entries, _sock = read([FromPort(result(bss(SECOND)) + done()), stale, message(1, b""), error(0),
                           result(bss(FIRST)) + done()])
    assert [e.bssid for e in entries] == [FIRST]


# --- the kernel's error numbers --------------------------------------------------------

def test_an_error_inside_the_done_message():
    refused = failure(TableRefused, [done(-19)])
    assert refused.errno == 19
    assert str(refused).endswith("(-19)")


def test_an_error_inside_the_done_message_after_entries_gives_no_partial_table():
    assert failure(TableRefused, [result(bss()), done(-100)]).errno == 100


def test_an_error_message():
    assert failure(TableRefused, [error(-1)]).errno == 1


def test_an_error_of_the_socket_itself_is_its_number():
    assert failure(TableRefused, [OSError(errno.ENOBUFS, "no room")]).errno == errno.ENOBUFS


@pytest.mark.parametrize("number, expected", [(19, 19), (None, 19), (100, 100)])
def test_a_name_without_an_index_is_a_card_that_is_not_there(monkeypatch, number, expected):
    def no_index(_name):
        raise OSError(number, "no interface with this name") if number else OSError("no interface with this name")

    monkeypatch.setattr(nl80211, "_name_to_index", no_index)
    with pytest.raises(TableRefused) as caught:
        interface_index("wlp2s0")
    assert caught.value.errno == expected
    assert "wlp2s0" not in str(caught.value)


def test_a_name_with_an_index(monkeypatch):
    monkeypatch.setattr(nl80211, "_name_to_index", {"wlp2s0": 7}.__getitem__)
    assert interface_index("wlp2s0") == 7


# --- a table that changes while it is read ----------------------------------------------

def changed(bssid=SECOND):
    return [result(bss(bssid), MULTI | DUMP_INTR), done()]


@pytest.mark.parametrize("times", [1, REREADS])
def test_an_interrupted_dump_is_read_again(times):
    entries, sock = read(*[changed()] * times, [result(bss(FIRST)) + done()])
    assert [e.bssid for e in entries] == [FIRST]
    assert len(sock.sent) == 1 + times + 1


def test_the_mark_on_the_done_message_counts_too():
    entries, sock = read([result(bss(SECOND)), done(flags=MULTI | DUMP_INTR)], [result(bss(FIRST)), done()])
    assert [e.bssid for e in entries] == [FIRST]
    assert len(sock.sent) == 3


def test_a_dump_interrupted_four_times_is_an_error():
    assert REREADS == 3
    sock = FakeSocket([family_reply()], *[changed()] * 4, [done()])
    with pytest.raises(TableInterrupted):
        scan_table(IFINDEX, 15.0, open_socket=lambda: sock)
    assert len(sock.sent) == 1 + 4
    assert sock.closed == 1


# --- answers that cannot be decoded -----------------------------------------------------

def cut(data: bytes, octets: int) -> bytes:
    return data[:-octets]


def with_length(data: bytes, length: int) -> bytes:
    return struct.pack("=I", length) + data[4:]


GOOD = result(bss(more=EVERYTHING))
UNDECODABLE = {
    "a message longer than its datagram": cut(GOOD, 8),
    "a message shorter than its header": with_length(GOOD, 8),
    "a header that is cut": GOOD + b"\x10\x00\x00\x00",
    "a datagram that was cut": Truncated(GOOD),
    "an empty datagram": b"",
    "an attribute longer than its message": result(bss() + struct.pack("=HH", 40, 6) + b"\x00\x03one\x00\x00\x00"),
    "an attribute shorter than its header": result(bss() + struct.pack("=HH", 2, 6)),
    "an attribute header that is cut": result(attribute(1, FIRST + b"\0\0") + b"\x01\x00")[:-2],
    "a number of the wrong size": result(bss(more=attribute(2, b"\x01\x02"))),
    "an address of the wrong size": result(bss(FIRST[:5])),
    "a message of another family": result(bss(), kind=FAMILY + 1),
    "a message without its generic header": message(FAMILY, b"\x22\x01", MULTI),
    "an end without its number": message(DONE, b"", MULTI),
    "an error without its number": message(ERROR, b"\x01"),
}


@pytest.mark.parametrize("what", list(UNDECODABLE))
def test_an_answer_that_cannot_be_decoded_gives_no_partial_table(what):
    unusable = failure(TableUnusable, [result(bss(SECOND)), UNDECODABLE[what], done()])
    assert unusable.cause == CAUSE_REPLY


# --- the family ------------------------------------------------------------------------

@pytest.mark.parametrize("answer", [
    [error(-2)],
    [message(CONTROL, struct.pack("=BBH", 1, 2, 0) + attribute(2, b"nl80211\0"))],
    [message(CONTROL, b"")],
    [],
], ids=["no such family", "no number in the reply", "a reply that is cut", "no reply"])
def test_a_family_that_cannot_be_resolved(answer):
    sock = FakeSocket(answer)
    with pytest.raises(TableUnusable) as caught:
        scan_table(IFINDEX, 15.0, open_socket=lambda: sock)
    assert caught.value.cause == CAUSE_FAMILY
    assert (len(sock.sent), sock.closed) == (1, 1)


# --- the socket and the clock -----------------------------------------------------------

@pytest.mark.parametrize("problem", [
    OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol"),
    PermissionError(errno.EPERM, "Operation not permitted"),
    AttributeError("module 'socket' has no attribute 'AF_NETLINK'"),
])
def test_a_socket_that_cannot_be_created(problem):
    def no_socket():
        raise problem

    with pytest.raises(TableUnusable) as caught:
        scan_table(IFINDEX, 15.0, open_socket=no_socket)
    assert caught.value.cause == CAUSE_SOCKET


def test_an_answer_that_does_not_end_is_a_timeout():
    failure(TableTimedOut, [result(bss())])


def test_the_time_given_is_for_the_whole_read():
    """Every wait gets what is left of it, a second dump included."""
    ticks = iter(range(100))
    _entries, sock = read(changed(), [done()], monotonic=lambda: float(next(ticks)))
    assert sock.timeouts == sorted(sock.timeouts, reverse=True)
    assert sock.timeouts[0] == 14.0 and len(set(sock.timeouts)) == len(sock.timeouts)


def test_time_that_is_up_between_two_datagrams_is_a_timeout():
    ticks = iter([0.0, 1.0, 2.0, 3.0, 4.0, 15.0])
    failure(TableTimedOut, [result(bss()), done()], monotonic=lambda: next(ticks))
