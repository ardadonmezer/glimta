"""The kernel's scan table, read over netlink.

scan_table(ifindex, timeout) asks nl80211 for every BSS the kernel holds for
one interface (NL80211_CMD_GET_SCAN with the dump flag) and returns one
BssEntry per BSS, in the kernel's order. It starts no scan and changes
nothing, and it needs no privilege. Standard library only.

The values are the kernel's own, as they came: no range is checked, no name
is decoded, and the element bytes are not looked into. Turning an entry into
a Network is glimta.core.scanner.bss.

What can go wrong is four different things, one exception each:

- TableUnusable: the table cannot be read this way on this system. `cause`
  is one of CAUSES: the socket cannot be created, the nl80211 family cannot
  be resolved, or a reply cannot be decoded. A message or an attribute that
  is cut short is the last of these: a table with a hole in it is never
  returned.
- TableRefused: the kernel answered with an error number. For a dump that
  number arrives inside NLMSG_DONE, the message that also ends a good one;
  for any other request in NLMSG_ERROR. Both are read.
- TableTimedOut: the whole answer did not arrive in `timeout` seconds.
- TableInterrupted: the table changed under every read. The kernel marks
  such a dump NLM_F_DUMP_INTR; it is read again, REREADS times at most.

Attributes this module does not know are passed over. The module loads on
every platform; where there are no netlink sockets, scan_table() raises
TableUnusable.
"""

from __future__ import annotations

import errno
import os
import socket
import struct
import time
from dataclasses import dataclass

# <linux/netlink.h>
_NETLINK_GENERIC = 16
_NLMSG_NOOP, _NLMSG_ERROR, _NLMSG_DONE = 1, 2, 3
_NLMSG_MIN_TYPE = 0x10
_NLM_F_REQUEST, _NLM_F_DUMP_INTR, _NLM_F_DUMP = 0x01, 0x10, 0x300
_NLA_TYPE_MASK = 0x3FFF

# <linux/genetlink.h>
_GENL_ID_CTRL = 0x10
_CTRL_CMD_GETFAMILY = 3
_CTRL_ATTR_FAMILY_ID, _CTRL_ATTR_FAMILY_NAME = 1, 2

# <linux/nl80211.h>
_CMD_GET_SCAN = 32
_ATTR_IFINDEX, _ATTR_BSS = 3, 47
_BSS_BSSID, _BSS_FREQUENCY, _BSS_CAPABILITY, _BSS_INFORMATION_ELEMENTS = 1, 2, 5, 6
_BSS_SIGNAL_MBM, _BSS_STATUS, _BSS_LAST_SEEN_BOOTTIME = 7, 9, 15

#: BssEntry.status of the BSS this machine is associated with
#: (NL80211_BSS_STATUS_ASSOCIATED).
STATUS_ASSOCIATED = 1

_NLMSGHDR = struct.Struct("=IHHII")
_GENLMSGHDR = struct.Struct("=BBH")
_NLATTR = struct.Struct("=HH")
_S32 = struct.Struct("=i")
_U16 = struct.Struct("=H")
_U32 = struct.Struct("=I")
_U64 = struct.Struct("=Q")

#: "No such device", as Linux numbers it.
_ENODEV = 19

#: One read. The kernel fills at most 32 KiB per datagram of a dump.
_RECEIVE_BYTES = 1 << 16

#: How many times an interrupted dump is read again.
REREADS = 3

#: TableUnusable.cause.
CAUSE_SOCKET = "socket"
CAUSE_FAMILY = "family"
CAUSE_REPLY = "reply"
CAUSES = (CAUSE_SOCKET, CAUSE_FAMILY, CAUSE_REPLY)


class TableError(Exception):
    """Base of the four ways scan_table() fails."""


class TableUnusable(TableError):
    """The table cannot be read this way on this system. `cause` is one of
    CAUSES; `detail` is the fact behind it, for a log line."""

    def __init__(self, cause: str, detail: str) -> None:
        self.cause = cause
        self.detail = detail
        super().__init__(f"{cause}: {detail}")

    @property
    def log_facts(self) -> tuple[str, ...]:
        """For a log line (glimta.core.logline): the cause, not the detail,
        which can be the system's own text."""
        return (self.cause,)


class TableRefused(TableError):
    """The kernel answered with an error number, given here positive."""

    def __init__(self, number: int) -> None:
        self.errno = number
        super().__init__(f"{os.strerror(number)} (-{number})")


class TableTimedOut(TableError):
    """The answer was not complete when the time was up."""


class TableInterrupted(TableError):
    """The table changed during every read."""


@dataclass(frozen=True)
class BssEntry:
    """One BSS of the table. Everything but the BSSID may be missing."""

    bssid: bytes
    freq_mhz: int | None = None
    capability: int | None = None
    #: NL80211_BSS_INFORMATION_ELEMENTS, empty when the kernel gave none.
    elements: bytes = b""
    signal_mbm: int | None = None
    last_seen_boottime_ns: int | None = None
    status: int | None = None


# The two calls that reach the kernel, by name so that a test can stand in
# their way (tests/conftest.py does, for every test).

def _name_to_index(name: str) -> int:
    return socket.if_nametoindex(name)


def _netlink_socket():
    return socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_GENERIC)


def interface_index(name: str) -> int:
    """The kernel's index of the interface with this name. A name without
    one is a card that is not there: TableRefused with ENODEV, which Python
    before 3.14 leaves out of its own error."""
    try:
        return _name_to_index(name)
    except OSError as exc:
        raise TableRefused(exc.errno or _ENODEV) from exc


def scan_table(ifindex: int, timeout: float, *, open_socket=None, monotonic=time.monotonic) -> list[BssEntry]:
    """Every BSS the kernel holds for the interface with this index.

    `timeout` bounds the whole call, rereads included. `open_socket` and
    `monotonic` are seams for the tests."""
    try:
        sock = (open_socket or _netlink_socket)()
    except (OSError, AttributeError) as exc:   # AttributeError: no AF_NETLINK on this platform
        raise TableUnusable(CAUSE_SOCKET, str(exc)) from exc
    try:
        conversation = _Conversation(sock, monotonic() + timeout, monotonic)
        family = _family_id(conversation)
        request = _attribute(_ATTR_IFINDEX, _U32.pack(ifindex))
        for _ in range(1 + REREADS):
            payloads, interrupted = conversation.dump(family, _CMD_GET_SCAN, request)
            if not interrupted:
                return [entry for entry in map(_entry, payloads) if entry is not None]
        raise TableInterrupted()
    finally:
        sock.close()


def _family_id(conversation: _Conversation) -> int:
    """The number the kernel gave the nl80211 family. Whatever keeps it from
    being read is one cause: CAUSE_FAMILY."""
    try:
        payload = conversation.ask(_GENL_ID_CTRL, _CTRL_CMD_GETFAMILY,
                                   _attribute(_CTRL_ATTR_FAMILY_NAME, b"nl80211\0"))
        found = _number(_attributes(payload), _CTRL_ATTR_FAMILY_ID, _U16)
    except TableError as exc:
        raise TableUnusable(CAUSE_FAMILY, str(exc) or type(exc).__name__) from exc
    if found is None:
        raise TableUnusable(CAUSE_FAMILY, "the reply names no family")
    return found


class _Conversation:
    """Requests and their answers on one socket, up to one deadline."""

    def __init__(self, sock, deadline: float, monotonic) -> None:
        self._sock = sock
        self._deadline = deadline
        self._monotonic = monotonic
        self._sequence = 0

    def _wait_at_most_the_rest(self) -> None:
        left = self._deadline - self._monotonic()
        if left <= 0:
            raise TableTimedOut()
        self._sock.settimeout(left)

    def _send(self, kind: int, command: int, attributes: bytes, flags: int) -> None:
        self._sequence += 1
        body = _GENLMSGHDR.pack(command, 1, 0) + attributes
        self._wait_at_most_the_rest()
        try:
            self._sock.send(_NLMSGHDR.pack(_NLMSGHDR.size + len(body), kind, flags, self._sequence, 0) + body)
        except OSError as exc:
            raise _of_the_socket(exc) from exc

    def _messages(self):
        """(type, flags, payload) of every message that answers the last
        request. What another process sent (a port other than the kernel's
        0) and what answers an earlier request is passed over."""
        while True:
            self._wait_at_most_the_rest()
            try:
                data, _ancillary, flags, address = self._sock.recvmsg(_RECEIVE_BYTES)
            except OSError as exc:
                raise _of_the_socket(exc) from exc
            if address[0] != 0:
                continue
            if flags & socket.MSG_TRUNC:
                raise TableUnusable(CAUSE_REPLY, "a datagram was cut short")
            if not data:
                raise TableUnusable(CAUSE_REPLY, "an empty datagram")
            for kind, message_flags, sequence, payload in _split_messages(data):
                if sequence == self._sequence and kind != _NLMSG_NOOP:
                    yield kind, message_flags, payload

    def ask(self, kind: int, command: int, attributes: bytes) -> bytes:
        """The attributes of the one message that answers a request."""
        self._send(kind, command, attributes, _NLM_F_REQUEST)
        for answered, _flags, payload in self._messages():
            if answered == _NLMSG_ERROR:
                _raise_for(payload)
                continue   # error 0 is an acknowledgement, not an answer
            return _generic_payload(answered, kind, payload)
        raise AssertionError("unreachable: _messages() ends by raising")

    def dump(self, kind: int, command: int, attributes: bytes) -> tuple[list[bytes], bool]:
        """The attributes of every message of a dump, and whether the kernel
        marked it interrupted. Read to its end in either case, so the next
        request starts on an empty socket."""
        self._send(kind, command, attributes, _NLM_F_REQUEST | _NLM_F_DUMP)
        payloads: list[bytes] = []
        interrupted = False
        for answered, flags, payload in self._messages():
            interrupted = interrupted or bool(flags & _NLM_F_DUMP_INTR)
            if answered == _NLMSG_DONE:
                _raise_for(payload)
                return payloads, interrupted
            if answered == _NLMSG_ERROR:
                _raise_for(payload)
                continue
            payloads.append(_generic_payload(answered, kind, payload))
        raise AssertionError("unreachable: _messages() ends by raising")


def _of_the_socket(error: OSError) -> TableError:
    """What an error of send() or recvmsg() is: the time being up, or a
    number like the ones the kernel puts into a message."""
    return TableTimedOut() if isinstance(error, TimeoutError) else TableRefused(error.errno or errno.EIO)


def _raise_for(payload: bytes) -> None:
    """Raise TableRefused for the error number at the start of NLMSG_ERROR or
    NLMSG_DONE; return when it is 0."""
    if len(payload) < _S32.size:
        raise TableUnusable(CAUSE_REPLY, "an end or error message without its number")
    number = _S32.unpack_from(payload)[0]
    if number:
        raise TableRefused(abs(number))


def _split_messages(data: bytes):
    """(type, flags, sequence, payload) of each message of one datagram."""
    at = 0
    while at < len(data):
        if len(data) - at < _NLMSGHDR.size:
            raise TableUnusable(CAUSE_REPLY, "a message header is cut short")
        length, kind, flags, sequence, _port = _NLMSGHDR.unpack_from(data, at)
        if not _NLMSGHDR.size <= length <= len(data) - at:
            raise TableUnusable(CAUSE_REPLY, "a message is cut short")
        yield kind, flags, sequence, data[at + _NLMSGHDR.size:at + length]
        at += _aligned(length)


def _generic_payload(kind: int, expected: int, payload: bytes) -> bytes:
    """What follows the generic netlink header of a message of the expected
    family."""
    if kind != expected or kind < _NLMSG_MIN_TYPE:
        raise TableUnusable(CAUSE_REPLY, f"a message of type {kind}")
    if len(payload) < _GENLMSGHDR.size:
        raise TableUnusable(CAUSE_REPLY, "a generic header is cut short")
    return payload[_GENLMSGHDR.size:]


# --- attributes -------------------------------------------------------------------

def _aligned(length: int) -> int:
    return (length + 3) & ~3


def _attribute(kind: int, value: bytes) -> bytes:
    return _NLATTR.pack(_NLATTR.size + len(value), kind) + value + bytes(-len(value) % 4)


def _attributes(data: bytes) -> dict[int, bytes]:
    """{type: value} of a run of attributes. Of two with one type the later
    wins, as in the kernel's own reader."""
    found: dict[int, bytes] = {}
    at = 0
    while at < len(data):
        if len(data) - at < _NLATTR.size:
            raise TableUnusable(CAUSE_REPLY, "an attribute header is cut short")
        length, kind = _NLATTR.unpack_from(data, at)
        if not _NLATTR.size <= length <= len(data) - at:
            raise TableUnusable(CAUSE_REPLY, "an attribute is cut short")
        found[kind & _NLA_TYPE_MASK] = data[at + _NLATTR.size:at + length]
        at += _aligned(length)
    return found


def _number(attributes: dict[int, bytes], kind: int, form: struct.Struct) -> int | None:
    """One number, None when its attribute is absent."""
    value = attributes.get(kind)
    if value is None:
        return None
    if len(value) != form.size:
        raise TableUnusable(CAUSE_REPLY, f"attribute {kind} holds {len(value)} bytes")
    return form.unpack(value)[0]


def _entry(payload: bytes) -> BssEntry | None:
    """The BSS of one message, None when it has no BSS or no BSSID: the
    kernel leaves the address out when it is all zero, and iw prints no such
    BSS either."""
    outer = _attributes(payload)
    if _ATTR_BSS not in outer:
        return None
    bss = _attributes(outer[_ATTR_BSS])
    bssid = bss.get(_BSS_BSSID)
    if bssid is None:
        return None
    if len(bssid) != 6:
        raise TableUnusable(CAUSE_REPLY, f"a BSSID of {len(bssid)} bytes")
    return BssEntry(
        bssid=bssid,
        freq_mhz=_number(bss, _BSS_FREQUENCY, _U32),
        capability=_number(bss, _BSS_CAPABILITY, _U16),
        elements=bss.get(_BSS_INFORMATION_ELEMENTS, b""),
        signal_mbm=_number(bss, _BSS_SIGNAL_MBM, _S32),
        last_seen_boottime_ns=_number(bss, _BSS_LAST_SEEN_BOOTTIME, _U64),
        status=_number(bss, _BSS_STATUS, _U32),
    )
