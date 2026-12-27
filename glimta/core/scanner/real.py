"""The scanner that runs `iw` against real hardware.

The subprocess call is kept separate from parsing: command execution lives in
exactly one place (`_run`) and can be replaced in tests, so the parsing side is
validated against recorded fixtures rather than a live scan. That also keeps the
module usable on a machine with no wireless hardware, where only the parsing
half can run.

Since v1.3 the scan does not run `iw` itself. It runs a small privileged helper
(`glimta/core/scanner/helper.py`) which runs `iw` and prints what it said, and
the privilege for that comes from polkit. Everything else here - `iw dev`,
`iw link`, `iw phy` - still runs directly and unprivileged, because none of it
needs privilege (see `iwtext.IwTextScanner`).

A scan can also go through NetworkManager, with no privilege at all: NM is
asked to scan over D-Bus (glimta.core.scanner.nm), its LastScan property says
when the scan is done. scan_via "nm" takes only that route; "auto" - the
default - takes it when it can and pkexec when it cannot.

Whichever way the scan was asked for, its results are then read from the
kernel's own table, over netlink and with no privilege
(glimta.core.scanner.nl80211 and .bss). The text a scan command printed only
says that the scan finished. Reading text is what is left for a system where
the table cannot be read that way (TableUnusable): the scan command's own
output, or after a NetworkManager scan an unprivileged `iw dev X scan dump`,
through the iw text parser. A warning is logged once per process, and
last_scan_read_text says it of the last scan. No other failure leads there:
a card that is gone or down is an error on either way of reading.

The mechanism is CHOSEN, never fallen back to - with one narrow, written
exception. The rule's reason stands: a path that engages when another one
fails is a path whose use depends on the weather. On a machine with a
misconfigured polkit, an unprivileged server would suddenly start asking for a
sudo password, which is the thing v1.3 exists to stop. So `scan_via` is an
explicit setting, it is reported to the user, and a failure is a failure.

What "auto" may do, and nothing more:

- It knows two routes, NetworkManager and pkexec. It NEVER goes to sudo or to
  direct: those stay explicit choices.
- Everything up to NetworkManager ACCEPTING the scan request is choosing the
  route: NM absent, the card not managed, polkit saying this session may not
  scan without a password, NM refusing the request - each of these sends
  "auto" to pkexec, and the route it took is reported (last_route).
- Everything after NM accepted it is a failure, and pkexec is not tried: a
  scan that was started and then did not finish is a fact about the radio,
  not about the route, and asking for a password then would be the weather
  again.
- With "nm" nothing falls back: a route that cannot be used is
  ScanRouteUnavailable.
"""

from __future__ import annotations

import logging
import os
import subprocess
import time
from collections.abc import Sequence

from glimta.core import authorize, card_label
from glimta.core.logline import one_line
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.vocabulary import RADIO_OFF_HARD, RADIO_OFF_SOFT, RADIO_UNKNOWN
from glimta.core.models.network import ScanResult
from glimta.core.scanner import nl80211, nm
from glimta.core.scanner.base import ScanRoute, boottime_clock
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.iwtext import IwTextScanner, parsed
from glimta.core.scanner.errors import (
    AmbiguousInterface,
    HelperNotFound,
    IwFailed,
    IwNotFound,
    NoLinkInterface,
    NoScanInterface,
    NoWirelessHardware,
    ScanDeviceBusy,
    ScanInterfaceDown,
    ScanInterfaceGone,
    ScannerError,
    ScanNotAuthorised,
    ScanRadioOff,
    ScanResultsChanged,
    ScanResultsUnread,
    ScanRouteUnavailable,
    ScanTimedOut,
    UnknownInterface,
)
from glimta.core.scanner.helper import (
    EXIT_BAD_INTERFACE,
    EXIT_IW_FAILED,
    EXIT_NO_IW,
    EXIT_OK,
    decoded,
    find_iw,
)
from glimta.core.scanner.iface import (
    parse_iw_dev,
    scannable,
    select_interface,
    select_link_interface,
)
from glimta.core.scanner.radio import SYSFS_ROOT
from glimta.core.scanner.radio import radio_state as read_radio_state

log = logging.getLogger(__name__)

# What `iw dev` prints when the kernel has no nl80211 support - no wireless
# driver loaded, or no wireless hardware at all.
_NO_NL80211 = "nl80211 not found"

# Failures worth telling apart, by the fragment of iw's own message that names
# them. Order matters only if a message could match two, which none does today.
# Everything not listed stays a plain IwFailed: a fragment is added here when a
# failure has its own remedy, not merely its own wording.
#
# This table survived the move to the helper unchanged, because the helper
# forwards iw's stderr verbatim. The wording it matches was confirmed against
# real hardware, and keeping the match here rather than in the helper keeps the
# privileged program free of judgements about what iw meant.
_SCAN_FAILURES = (
    ("not permitted", ScanNotAuthorised),
    ("resource busy", ScanDeviceBusy),
)

# ENETDOWN, kept out of the table above because its class carries one more
# fact - the interface that is down - which the table's constructors do not
# take. Measured 2026-09-17 on the AX210 after a firmware crash: iw said
# "command failed: Network is down (-100)". Matched on these words only. The
# one failure told apart by its number is ENODEV, below.
_INTERFACE_DOWN = "network is down"

# ENODEV: iw was asked about one card and that card is not there. Measured
# with the real iw for a card that does not exist: `iw dev <card> link`,
# `station dump`, `scan dump` and `info` print nothing on stdout and exactly
# "command failed: No such device (-19)" on stderr. Matched on a whole line -
# the line iw writes for a failed command, ending in this errno - and only
# for a command that names a card (_classify). The words alone are not
# enough: ENXIO, "No such device or address (-6)", ends in another number,
# and a network's name in a scan's output starts its line with "SSID:".
_COMMAND_FAILED = "command failed:"
_NO_SUCH_DEVICE = "(-19)"

#: What the errors of the table read name as their command: the request, and
#: no card. ScanInterfaceDown and ScanRadioOff carry the card as they do for
#: a scan command.
TABLE_READ = "nl80211 get-scan"

# The kernel's error numbers with a class of their own here, as Linux numbers
# them - the errno module of the platform the tests run on may not. The same
# four failures the words above tell apart.
_EPERM, _EBUSY, _ENODEV, _ENETDOWN = 1, 16, 19, 100

#: What an interrupted table read has to show for itself.
_TABLE_CHANGED = "NLM_F_DUMP_INTR"

#: How the scan gets its privilege. "nm" needs none (NetworkManager scans);
#: "auto", the default, is NM when it can be used and pkexec when it cannot
#: (see above).
SCAN_VIA_AUTO = "auto"
SCAN_VIA_NM = "nm"
SCAN_VIA_PKEXEC = "pkexec"
SCAN_VIA_SUDO = "sudo"
SCAN_VIA_DIRECT = "direct"
SCAN_VIA = (SCAN_VIA_AUTO, SCAN_VIA_NM, SCAN_VIA_PKEXEC, SCAN_VIA_SUDO, SCAN_VIA_DIRECT)
DEFAULT_SCAN_VIA = SCAN_VIA_AUTO

#: What blocks a scan on the direct route (ScanRoute.blocked_by): iw runs in
#: this process, and the process is not root.
BLOCKED_NEEDS_ROOT = "needs_root"

#: Why the NetworkManager route is not taken (ScanRoute.reason,
#: ScanRouteUnavailable.reason).
REASON_NO_NM = "no_nm"
REASON_UNMANAGED = "unmanaged"
REASON_NOT_LOCAL = "not_local"
REASON_REFUSED = "refused"

#: The polkit action NetworkManager checks for RequestScan. Asked of pkcheck
#: WITHOUT --allow-user-interaction: "yes without a prompt" is the only
#: answer that makes the route usable.
NM_SCAN_ACTION = "org.freedesktop.NetworkManager.wifi.scan"
#: How often LastScan is read while NM scans, and for how long. Measured on
#: the desk (NM 1.54.3): LastScan changed 2.9-5.1 s after the request, ~8 s
#: when requests came back to back; 30 s is several sweeps' worth.
NM_SCAN_POLL_S = 0.25
NM_SCAN_WAIT_S = 30.0
#: busctl's own --timeout for one call: below COMMAND_TIMEOUT_S, so busctl
#: gives up and says so before the runner has to kill it.
NM_CALL_TIMEOUT_S = 10

#: Where a system installation puts the helper. polkit needs an absolute path
#: (it is named in the .policy file), and it has to be one pkexec will accept -
#: root-owned and not writable by anyone else, which rules out a virtualenv.
HELPER_PATH = "/usr/libexec/glimta-scan-helper"
# The kernel's per-interface state; see RealScanner.operstate and admin_up.
SYSFS_NET = "/sys/class/net"
# IFF_UP in <linux/if.h>: the interface is administratively up.
IFF_UP = 0x1

# pkexec's own exit codes, used when it never got as far as running the helper.
# Measured on hardware, no longer an assumption:
#   126 - not authorised, or the prompt was dismissed
#   127 - the program was not found (the helper is not installed)
# Both still land in ScanNotAuthorised, which is exact for 126 and loose for
# 127. It stays loose on purpose: we check the helper is there before calling
# pkexec at all, so 127 can only mean it vanished between that check and the
# call, and that is a case nobody can act on differently. What the user reads is
# pkexec's own wording, forwarded verbatim, so the two failures do not look
# alike on screen even though they share a class.
_PKEXEC_REFUSED = (126, 127)

# sudo says 1 when it refuses. It cannot collide with the helper's own codes,
# which start at 2 for that reason.
_SUDO_REFUSED = 1

#: A scan takes seconds; an authorisation prompt takes as long as a person does.
#: One number has to cover both, because pkexec only runs the helper AFTER the
#: prompt is answered and tells us nothing in between. 120 s is generous enough
#: for somebody to find and type a password, and finite - which is the point.
#: Without it a dismissed prompt holds ScanService's lock for ever and every
#: later scan answers 409, indistinguishable on screen from a busy one.
#:
#: Measured: a scan takes seconds, answering the
#: prompt took 5-15 s, and an untouched prompt hit this limit at exactly 120 s
#: and released the lock. Killing pkexec also closes the polkit dialog, so the
#: prompt does not survive the timeout to confuse the next scan.
SCAN_TIMEOUT_S = 120.0

#: `iw dev`, `iw link` and `iw phy` return immediately. If one of them has not
#: answered in 15 seconds something is wrong that waiting will not fix.
COMMAND_TIMEOUT_S = 15.0


#: The routes this scanner knows (ScanRoute.route), and the two that ask for
#: an authorisation on every scan unless a permanent grant was made.
#: Documentation and route_of's table, not a check: a route not listed here
#: is accepted.
ROUTES = ("nm", "pkexec", "sudo", "direct")
_PER_SCAN = ("pkexec", "sudo")


def route_of(route: str | None, reason: str | None = None,
             blocked_by: str | None = None) -> ScanRoute:
    """The ScanRoute of one of this scanner's routes: `authorisation` and
    `can_grant` derived from the route's name (ROUTES), `reason` and
    `blocked_by` passed on as given. A route it does not know gets "none"
    and False."""
    return ScanRoute(route=route, reason=reason,
                     authorisation="per_scan" if route in _PER_SCAN else "none",
                     can_grant=route == "pkexec", blocked_by=blocked_by)


#: The route of each fixed mechanism: the same every scan, no reason.
_FIXED_ROUTES = {
    SCAN_VIA_PKEXEC: route_of(SCAN_VIA_PKEXEC),
    SCAN_VIA_SUDO: route_of(SCAN_VIA_SUDO),
    SCAN_VIA_DIRECT: route_of(SCAN_VIA_DIRECT),
}
#: What a probe of the direct route answers while the process is not root.
_DIRECT_NEEDS_ROOT = route_of(SCAN_VIA_DIRECT, blocked_by=BLOCKED_NEEDS_ROOT)


#: Whether this process has logged that the kernel's table cannot be read.
_text_warning_logged = False


def _log_text_fallback(why: nl80211.TableUnusable) -> None:
    """One WARNING per process that scan results are read from iw's text."""
    global _text_warning_logged
    if not _text_warning_logged:
        _text_warning_logged = True
        log.warning("the kernel's scan table cannot be read on this system (%s); "
                    "scan results are read from the text iw prints", one_line(why))


def _running_as_root() -> bool:
    """Whether this process's effective user is root, read when asked. A
    platform with no effective user id at all (no os.geteuid) is not root."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


class _CompletedWhenRead(Sequence):
    """The cards of the scan choice's AmbiguousInterface (resolve_interface),
    their network names completed the first time they are read.

    The cards are read only to word the message (messages.describe): the
    CLI's, /api/scan's, the auto-scan and snapshot starts' refusal. A
    caller that catches the exception and keeps only "no card" - the link
    poll's note, the default scan card - never reads them, and so asks no
    card its link. Completed once; the same objects, in the same order.
    The exception's type, its fields and its str() are unchanged.
    """

    def __init__(self, cards, complete) -> None:
        self._cards = list(cards)
        self._complete = complete

    def _read(self) -> list:
        complete, self._complete = self._complete, None
        if complete is not None:
            complete(self._cards)
        return self._cards

    def __getitem__(self, index):
        return self._read()[index]

    def __iter__(self):
        return iter(self._read())

    def __len__(self) -> int:
        return len(self._cards)

    def __repr__(self) -> str:
        # A developer's view runs no command: the cards as they are now.
        return repr(self._cards)


class RealScanner(IwTextScanner):
    def __init__(
        self,
        iw_path: str | None = None,
        runner=None,
        scan_via: str = DEFAULT_SCAN_VIA,
        helper_path: str = HELPER_PATH,
        scan_timeout: float = SCAN_TIMEOUT_S,
        command_timeout: float = COMMAND_TIMEOUT_S,
        exists=os.path.exists,
        sysfs_net: str = SYSFS_NET,
        sysfs_root: str | None = None,
        busctl_path: str | None = None,
        process_triple=authorize._own_process_triple,
        sleep=time.sleep,
        monotonic=time.monotonic,
        nm_scan_wait: float = NM_SCAN_WAIT_S,
        nm_scan_poll: float = NM_SCAN_POLL_S,
        boottime=boottime_clock,
        running_as_root=None,
        scan_table=None,
        ifindex_of=None,
    ) -> None:
        if scan_via not in SCAN_VIA:
            raise ValueError(f"scan_via must be one of {SCAN_VIA}: {scan_via!r}")
        # Not a bare "iw" looked up on PATH: Debian keeps iw in /usr/sbin, which
        # a normal user's PATH does not have, and the interface list, the link
        # and the station dump all failed there. The helper's own candidates,
        # in its order, through the same `exists` seam as the helper check;
        # PATH only when none of them is there. A given path is used as given.
        if iw_path is None:
            iw_path = find_iw(exists=exists) or "iw"
        self.iw_path = iw_path
        self._run = runner or _run_command
        # The scan's own output keeps its bytes (_run_scan_command).
        self._run_scan = runner or _run_scan_command
        self.scan_via = scan_via
        self.helper_path = helper_path
        self.scan_timeout = scan_timeout
        self.command_timeout = command_timeout
        self._exists = exists
        # Where operstate and flags are read from; a parameter so tests never read the
        # development machine's own cards by name.
        self.sysfs_net = sysfs_net
        # Where rfkill is read from (glimta.core.scanner.radio). Given, or
        # the real /sys when operstate is read from the real /sys too; a
        # test that moved sysfs_net elsewhere and named no root reads no
        # radio state at all - "unknown" - rather than this machine's.
        if sysfs_root is None and sysfs_net == SYSFS_NET:
            sysfs_root = str(SYSFS_ROOT)
        self.sysfs_root = sysfs_root
        # The NetworkManager route (scan_via "auto" and "nm"). busctl is
        # looked up when that route is first used, through the same `exists`
        # seam; a given path is used as given. The process triple is what
        # pkcheck is asked about (glimta.core.authorize - it reads /proc,
        # hence a seam), and the clock and the sleep are seams so that a test
        # of the wait never waits.
        self._busctl_path = busctl_path
        self._process_triple = process_triple
        self._sleep = sleep
        self._monotonic = monotonic
        self.nm_scan_wait = nm_scan_wait
        self.nm_scan_poll = nm_scan_poll
        # CLOCK_BOOTTIME, read when a scan's results have arrived (age_s); a
        # seam so a test gives the instant.
        self._boottime = boottime
        # Whether the process is root (_running_as_root when not given),
        # asked by every probe of the direct route, never kept; a seam so a
        # test says it.
        self._running_as_root = running_as_root
        # The kernel's scan table for an interface index and a timeout, and
        # the index of a card's name; seams so that no test reads a real
        # table. Looked up when used, not here: nothing is opened until a
        # scan has results to read.
        self._scan_table = scan_table
        self._ifindex_of = ifindex_of
        self._read_text = False

    # --- running commands ---------------------------------------------------

    def _exec(self, argv: list[str], timeout: float, missing: ScannerError, run=None):
        """Run one command. Returns (code, stdout, stderr); raises on no-return.

        `missing` is the error for "the program is not there" - which is a
        different fact depending on what we were trying to run, and not
        something this method can work out for itself. `run` is the scan's
        runner for a command that prints a scan, the ordinary one otherwise.
        """
        try:
            return (run or self._run)(argv, timeout=timeout)
        except FileNotFoundError as exc:
            raise missing from exc
        except subprocess.TimeoutExpired as exc:
            # The child is already killed by subprocess.run; what is left is to
            # say so, so the caller's lock is released and the screen stops
            # showing a scan that is not happening.
            raise ScanTimedOut(command=" ".join(argv), timeout_s=timeout) from exc

    def _classify(
        self,
        command: str,
        detail: str | None,
        code: int | None,
        interface: str | None = None,
        *,
        names_card: bool = False,
    ) -> IwFailed:
        """Which failure iw's own words describe.

        Case is folded for the reason the IE headers are: iw 6.17 changed the
        capitalisation of its own output once already, and it silently disabled
        a whole feature.

        `interface` is the card a SCAN was asked for, when this is a scan:
        ScanInterfaceDown names it. The listing commands pass nothing.

        `names_card` says that the command was about one card although no
        scan was asked for (`iw dev <card> link`, `station dump`): with
        `interface` it decides whether ENODEV means that card is gone
        (ScanInterfaceGone). The listing and `iw phy` name no card, and
        their ENODEV stays a plain IwFailed. Checked after every other
        class, so that a text one of them matches stays that class.
        """
        folded = (detail or "").casefold()
        if interface is not None and _INTERFACE_DOWN in folded:
            return self._card_down(command, detail, code, interface)
        for fragment, failure in _SCAN_FAILURES:
            if fragment in folded:
                return failure(command=command, detail=detail, exit_code_from_iw=code)
        if (interface is not None or names_card) and _says_no_such_device(detail):
            return ScanInterfaceGone(command=command, detail=detail, exit_code_from_iw=code)
        return IwFailed(command=command, detail=detail, exit_code_from_iw=code)

    def _card_down(self, command: str, detail: str | None, code: int | None,
                   interface: str) -> ScanInterfaceDown:
        """The error of a scan that found its card down. The kernel says the
        same for a radio switched off and a card that is down for any other
        reason (a crashed firmware, measured 2026-09-17). rfkill tells them
        apart; read only when it can say "off"."""
        radio = self.radio_state(interface)
        if radio in (RADIO_OFF_SOFT, RADIO_OFF_HARD):
            return ScanRadioOff(
                command=command, detail=detail, exit_code_from_iw=code, interface=interface,
                switch="hard" if radio == RADIO_OFF_HARD else "soft",
            )
        return ScanInterfaceDown(
            command=command, detail=detail, exit_code_from_iw=code, interface=interface
        )

    def _iw(
        self, *args: str, timeout: float | None = None, scan_interface: str | None = None
    ) -> str:
        argv = [self.iw_path, *args]
        code, out, err = self._exec(
            argv,
            self.command_timeout if timeout is None else timeout,
            IwNotFound(self.iw_path),
            # Named for a scan and for nothing else.
            self._run_scan if scan_interface is not None else None,
        )
        if code != 0:
            # iw's own words are kept verbatim - they are evidence about the
            # system, not a sentence of ours to phrase or translate.
            detail = (err or out).strip() or None
            if detail and _NO_NL80211 in detail:
                raise NoWirelessHardware(detail)
            # `iw dev <card> ...` is about that card; `iw dev` alone and
            # `iw phy` are about none.
            names_card = len(args) > 1 and args[0] == "dev"
            raise self._classify(" ".join(argv), detail, code, scan_interface, names_card=names_card)
        return out

    # --- the contract -------------------------------------------------------

    def list_interfaces(self) -> list[WirelessInterface]:
        found = parsed(parse_iw_dev, self._iw("dev"), f"{self.iw_path} dev")
        card_label.seen(iface.name for iface in found)
        return found

    def resolve_interface(self, requested: str | None = None) -> str | None:
        """select_interface over `iw dev`. The choice never depends on which
        card is connected, but its AmbiguousInterface message says it per
        card, so the message's cards are completed (_complete_listing) to
        agree with the card list - when the message is read, not
        when the exception is raised: the link poll's note
        (LinkService.scan_interface) and the default scan card
        (ScanService.default_interface) catch it and keep only "no card",
        and they cost no command."""
        found = self.list_interfaces()
        try:
            return select_interface(found, requested).name
        except AmbiguousInterface as exc:
            exc.interfaces = _CompletedWhenRead(exc.interfaces, self._complete_listing)
            raise

    def resolve_link_interface(self, requested: str | None = None) -> str | None:
        """The associated interface, chosen without asking the user.

        Independent of the scan interface: on a machine with a connected onboard
        card and an idle USB adapter, the panel follows the connection while the
        scan is free to run on the adapter that sees more.

        "Connected" is the card list's answer (_complete_listing): a
        card whose `iw dev` block has a channel but no ssid line is completed
        from its own link first - but only when the choice depends on it,
        i.e. no card was asked for and there is more than one managed card
        (select_link_interface's own rule). One card, a named one, or an
        idle one (no channel line) costs no command more.
        """
        found = self.list_interfaces()
        if requested is None and len(scannable(found)) > 1:
            self._complete_listing(found)
        chosen = select_link_interface(found, requested)
        return chosen.name if chosen is not None else None

    def scan(self, requested: str | None = None) -> ScanResult:
        """Scanner.scan(): the scan is asked for (_ask_for_scan), and its
        results are read from the kernel's table - or, where that cannot be
        read at all, from text (the module docstring)."""
        interface = self.resolve_interface(requested)
        printed = self._ask_for_scan(interface)
        try:
            entries = self._read_table(interface)
        except nl80211.TableUnusable as why:
            _log_text_fallback(why)
            self._read_text = True
            return self._result_of_text(interface, self._scan_text(interface, printed))
        self._read_text = False
        return self._result_of(interface, networks_of, entries)

    @property
    def last_scan_read_text(self) -> bool:
        return self._read_text

    def _read_table(self, interface: str) -> list[nl80211.BssEntry]:
        """The kernel's scan table for one card, its failures as the errors
        a scan command's failures are. TableUnusable passes through: it is
        about this system, not about this scan."""
        ifindex_of = self._ifindex_of or nl80211.interface_index
        scan_table = self._scan_table or nl80211.scan_table
        try:
            return scan_table(ifindex_of(interface), self.command_timeout)
        except nl80211.TableRefused as refused:
            raise self._table_refused(refused, interface) from refused
        except nl80211.TableTimedOut as exc:
            raise ScanTimedOut(TABLE_READ, self.command_timeout, waited_for="results") from exc
        except nl80211.TableInterrupted as exc:
            raise ScanResultsChanged(TABLE_READ, _TABLE_CHANGED) from exc

    def _table_refused(self, refused: nl80211.TableRefused, interface: str) -> IwFailed:
        """Which failure the kernel's error number is: the classes
        _classify gives iw's words for the same number, and for a number
        without a class that the results could not be read."""
        detail = str(refused)
        if refused.errno == _ENETDOWN:
            return self._card_down(TABLE_READ, detail, None, interface)
        if refused.errno == _EPERM:
            return ScanNotAuthorised(TABLE_READ, detail, refused_by="kernel")
        kind = {_ENODEV: ScanInterfaceGone, _EBUSY: ScanDeviceBusy}
        return kind.get(refused.errno, ScanResultsUnread)(TABLE_READ, detail)

    def raw_scan(self, interface: str | None) -> str:
        """The scan as text: what scan() reads where the kernel's table
        cannot be read."""
        return self._scan_text(interface, self._ask_for_scan(interface))

    def _scan_text(self, interface: str, printed: str | None) -> str:
        """The text of the scan that was just asked for: what its command
        printed, or - NetworkManager scanned and printed nothing - the
        output of an unprivileged `iw dev X scan dump`."""
        if printed is not None:
            return printed
        try:
            return self._iw("dev", interface, "scan", "dump", scan_interface=interface)
        except ScanTimedOut as exc:
            raise ScanTimedOut(exc.command, exc.timeout_s, waited_for="scan") from exc

    def _ask_for_scan(self, interface: str | None) -> str | None:
        """One scan by the route scan_via says, returning when it is done:
        what the scan command printed, or None when NetworkManager scanned."""
        if interface is None:
            raise NoScanInterface()
        with self._scan_request(interface):
            return self._scan_by_route(interface)

    def _scan_by_route(self, interface: str) -> str | None:
        if self.scan_via in (SCAN_VIA_AUTO, SCAN_VIA_NM):
            return self._scan_via_nm(interface)
        self._last_route = _FIXED_ROUTES[self.scan_via]
        if self.scan_via == SCAN_VIA_DIRECT:
            # We run iw ourselves, so the process has to be privileged already.
            # A refusal here comes from iw, not from an authorisation service.
            return self._iw(
                "dev", interface, "scan", timeout=self.scan_timeout, scan_interface=interface
            )
        return self._scan_via_helper(interface, self.scan_via)

    # --- the NetworkManager route -------------------------------------------

    def _nm_client(self) -> nm.NmClient | None:
        """A client for busctl, or None when there is no busctl to run."""
        busctl = self._busctl_path or nm.find_busctl(exists=self._exists)
        if busctl is None:
            return None
        return nm.NmClient(self._run, busctl, NM_CALL_TIMEOUT_S, self.command_timeout)

    def _nm_scan_permitted(self) -> bool | None:
        """pkcheck for NM_SCAN_ACTION, for this process, with no prompt:
        True or False, or None when polkit cannot be asked here (no
        pkcheck, no /proc, no answer in time) - then the step is skipped and
        NM's own answer to RequestScan decides. The call of
        glimta.core.authorize.is_authorised, for NetworkManager's action,
        through this scanner's runner; only the exit code is read."""
        try:
            triple = self._process_triple()
        except OSError:
            return None
        try:
            code, _out, _err = self._run(
                ["pkcheck", "--action-id", NM_SCAN_ACTION, "--process", triple],
                timeout=authorize.PKCHECK_TIMEOUT_S,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None
        return code == 0

    def _nm_preflight(self, interface: str):
        """Steps 1-5 of the route decision: (client, device, None, "") when
        the NM route looks usable, (None, None, reason, diagnostic) when it
        is not. Calls nothing that starts a scan.

        A card NM reports unavailable (State 20) is neither: it cannot scan
        by any route, so the failure is raised as iw's ENETDOWN would be -
        ScanRadioOff when rfkill says the radio is off, ScanInterfaceDown
        otherwise - and no route is tried.
        """
        if not nm.valid_interface_name(interface):
            raise UnknownInterface(interface, [])
        client = self._nm_client()
        if client is None:
            return None, None, REASON_NO_NM, ""
        try:
            try:
                version = client.version()
            except FileNotFoundError:
                return None, None, REASON_NO_NM, ""
            if not version.ok:
                return None, None, REASON_NO_NM, version.diagnostic
            device = client.device(interface)
            if not device.ok:
                return None, None, REASON_UNMANAGED, device.diagnostic
            managed = client.managed(device.value)
            if not managed.ok:
                return None, None, REASON_REFUSED, managed.diagnostic
            if managed.value is False:
                return None, None, REASON_UNMANAGED, ""
            state = client.state(device.value)
            if not state.ok:
                return None, None, REASON_REFUSED, state.diagnostic
        except (nm.NmOutputUnreadable, FileNotFoundError):
            return None, None, REASON_REFUSED, ""
        if state.value == nm.STATE_UNMANAGED:
            return None, None, REASON_UNMANAGED, ""
        if state.value == nm.STATE_UNAVAILABLE:
            raise self._unavailable(client, device.value, interface)
        if self._nm_scan_permitted() is False:
            return None, None, REASON_NOT_LOCAL, ""
        return client, device.value, None, ""

    def _unavailable(self, client: nm.NmClient, device: str, interface: str) -> IwFailed:
        """A card NetworkManager calls unavailable: the radio switched off,
        or the card down for another reason - today's ENETDOWN sentences.
        The command is the State query; the detail is what it read."""
        command = " ".join(nm.state_argv(client.busctl, client.call_timeout_s, device))
        detail = f"{nm.DEVICE_IFACE}.State = {nm.STATE_UNAVAILABLE}"
        radio = self.radio_state(interface)
        if radio in (RADIO_OFF_SOFT, RADIO_OFF_HARD):
            return ScanRadioOff(
                command=command, detail=detail, interface=interface,
                switch="hard" if radio == RADIO_OFF_HARD else "soft",
            )
        return ScanInterfaceDown(command=command, detail=detail, interface=interface)

    def _is_root(self) -> bool:
        """Whether the process is root now: the constructor's seam when one
        was given, else _running_as_root - asked at each call, never kept."""
        ask = self._running_as_root if self._running_as_root is not None else _running_as_root
        return bool(ask())

    @property
    def permission_flow(self):
        """The permanent polkit grant (glimta.core.polkit_flow.PolkitFlow):
        what pkexec's route can give so that a scan stops asking (can_grant).
        Offered whatever the scan setting, as the server always offered the
        grant. Imported when asked, so loading this module loads no flow
        module."""
        from glimta.core.polkit_flow import PolkitFlow

        return PolkitFlow()

    def probe_route(self, interface: str | None = None) -> ScanRoute:
        """The route a scan on `interface` would take now, WITHOUT scanning:
        steps 1-5 only, RequestScan is never called. Keeps the contract of
        Scanner.probe_route: it raises nothing, whatever the runner does.

        Fixed mechanisms (pkexec, sudo, direct) answer their fixed route -
        direct with blocked_by "needs_root" (BLOCKED_NEEDS_ROOT) while the
        process is not root, asked at every probe: iw runs in this process
        then, and nothing in the application can give it root. Every other
        answer has blocked_by None. "auto" answers nm when the NM route
        looks usable, pkexec with the reason when it does not; "nm" answers
        nm, with the reason when it cannot be used. A card NM calls
        unavailable answers nm with no reason: the scan would fail there by
        any route, and "auto" would not go to pkexec for it.

        With no card (`interface` None) nothing is asked: "auto" answers
        pkexec, the careful answer - without the card there is no knowing
        whether NM manages it, and the NM route is not promised on a guess -
        and "nm" answers nm.

        Anything else the runner or the pkcheck step raises (an OSError
        other than "not found", an exception nobody expected) is a route
        that cannot be used: "refused". This wide catch is for the probe
        only; a scan raises as it always did.
        """
        if self.scan_via == SCAN_VIA_DIRECT and not self._is_root():
            return _DIRECT_NEEDS_ROOT
        if self.scan_via in _FIXED_ROUTES:
            return _FIXED_ROUTES[self.scan_via]
        if interface is None:
            return route_of(SCAN_VIA_PKEXEC if self.scan_via == SCAN_VIA_AUTO else SCAN_VIA_NM)
        try:
            _client, _device, reason, _diagnostic = self._nm_preflight(interface)
        except UnknownInterface:
            reason = REASON_UNMANAGED
        except (ScanRadioOff, ScanInterfaceDown):
            reason = None
        except Exception:  # noqa: BLE001 - the contract: a probe raises nothing
            reason = REASON_REFUSED
        if reason is not None and self.scan_via == SCAN_VIA_AUTO:
            return route_of(SCAN_VIA_PKEXEC, reason)
        return route_of(SCAN_VIA_NM, reason)

    def setting_with_route(self, interface: str | None) -> str:
        """The setting as a person reads it at startup: scan_via, and for
        "auto" the route a scan on `interface` would take now as well
        ("auto: nm"). Only "auto" when no card can be chosen: without the
        card the probe answers for no card, and that would not be a route
        anybody's scan takes. A probe - nothing is scanned or asked."""
        if self.scan_via != SCAN_VIA_AUTO or interface is None:
            return self.scan_via
        return f"{self.scan_via}: {self.probe_route(interface).route}"

    def _nm_route_not_taken(self, interface: str, reason: str, diagnostic: str) -> str | None:
        """Before NM accepted the scan: "auto" takes pkexec, "nm" stops."""
        if self.scan_via == SCAN_VIA_AUTO:
            self._last_route = route_of(SCAN_VIA_PKEXEC, reason)
            return self._scan_via_helper(interface, SCAN_VIA_PKEXEC)
        self._last_route = route_of(SCAN_VIA_NM, reason)
        raise ScanRouteUnavailable(reason, interface, diagnostic)

    def _scan_via_nm(self, interface: str) -> str | None:
        """Ask NetworkManager to scan and wait for LastScan to change. None:
        it prints nothing, and the results are the caller's to read. Text
        only when "auto" took pkexec instead.

        Until NM accepts the request (RequestScan exit code 0) every finding
        is a route decision (_nm_route_not_taken); from then on every
        failure is raised, and pkexec is not tried.
        """
        client, device, reason, diagnostic = self._nm_preflight(interface)
        if reason is not None:
            return self._nm_route_not_taken(interface, reason, diagnostic)
        try:
            before = client.last_scan(device)
            if not before.ok:
                return self._nm_route_not_taken(interface, REASON_REFUSED, before.diagnostic)
            request = client.request_scan(device)
        except (nm.NmOutputUnreadable, FileNotFoundError):
            return self._nm_route_not_taken(interface, REASON_REFUSED, "")
        if not request.ok:
            return self._nm_route_not_taken(interface, REASON_REFUSED, request.diagnostic)

        # Accepted. From here on nothing falls back.
        self._last_route = route_of(SCAN_VIA_NM)
        self._wait_for_last_scan(client, device, before.value)
        return None

    def _wait_for_last_scan(self, client: nm.NmClient, device: str, before) -> None:
        """Read LastScan every nm_scan_poll seconds until it differs from
        `before`; ScanTimedOut (waited_for "scan") after nm_scan_wait
        seconds. A read that fails or cannot be parsed counts as
        "not changed yet" - the wait goes on.

        The timeout carries no command: RequestScan had returned at once,
        and no command was still running when the wait ended - what did not
        finish is NetworkManager's scan."""
        start = self._monotonic()
        while True:
            self._sleep(self.nm_scan_poll)
            try:
                now = client.last_scan(device)
            except (nm.NmOutputUnreadable, FileNotFoundError):
                now = None
            if now is not None and now.ok and now.value != before:
                return
            if self._monotonic() - start >= self.nm_scan_wait:
                raise ScanTimedOut("", self.nm_scan_wait, waited_for="scan")

    # --- the privileged helper ----------------------------------------------

    def _scan_via_helper(self, interface: str, via: str) -> str:
        """Ask the privileged helper to scan, and read back what iw printed.

        The helper's existence is checked here rather than inferred from what
        pkexec says afterwards: "the program is not installed" and "you may not
        run it" are different sentences to a user, and pkexec reports them with
        codes this project has not yet confirmed on hardware.
        """
        if not self._exists(self.helper_path):
            raise HelperNotFound(self.helper_path)

        argv = [via, self.helper_path, interface]
        command = " ".join(argv)
        code, out, err = self._exec(
            argv, self.scan_timeout, HelperNotFound(via), self._run_scan
        )
        detail = (err or "").strip() or None

        if code == EXIT_OK:
            return out
        if code == EXIT_IW_FAILED:
            # iw's stderr, forwarded untouched - so the table above matches the
            # same wording it matched before the helper existed.
            raise self._classify(command, detail, code, interface)
        if code == EXIT_BAD_INTERFACE:
            # The helper checked the name against its own `iw dev` and did not
            # find it. Between our resolution and its check the adapter can have
            # been unplugged; that is an interface problem, not a scan one.
            raise UnknownInterface(interface, [])
        if code == EXIT_NO_IW:
            raise IwNotFound(detail or "iw")
        if via == SCAN_VIA_PKEXEC and code in _PKEXEC_REFUSED:
            raise ScanNotAuthorised(command, detail, code, refused_by="polkit")
        if via == SCAN_VIA_SUDO and code == _SUDO_REFUSED:
            raise ScanNotAuthorised(command, detail, code, refused_by="sudo")
        raise self._classify(command, detail, code, interface)

    def boottime_now(self) -> float | None:
        """This machine's CLOCK_BOOTTIME (or the one given), which is what
        iw's boottime values are on - whichever route the scan took."""
        return self._boottime()

    def operstate(self, interface: str) -> str | None:
        """/sys/class/net/<interface>/operstate, stripped, or None.

        One file, no command, no root. None for anything that keeps it from
        being read - no such directory, no permission, an empty file - and
        None is "not known", never "down": the page shows such a card as a
        normal one. Only the raw string travels; nothing here decides what a
        state means.
        """
        try:
            with open(os.path.join(self.sysfs_net, interface, "operstate"), encoding="ascii") as fh:
                return fh.read().strip() or None
        except (OSError, ValueError):
            return None

    def admin_up(self, interface: str) -> bool | None:
        """The IFF_UP bit of /sys/class/net/<interface>/flags, or None.

        operstate cannot answer this: a card that is up and not associated
        reads "down" there exactly like one that was taken down (measured
        2026-10-09: flags 0x1003, operstate "down", carrier 0 on the idle
        USB adapter). The flags file can - "0x1003" is up, "0x1002" is not.
        Anything that keeps it from being read or parsed is None, "not
        known", which the page shows as a normal card.
        """
        try:
            with open(os.path.join(self.sysfs_net, interface, "flags"), encoding="ascii") as fh:
                flags = int(fh.read().strip(), 16)
        except (OSError, ValueError):
            return None
        return bool(flags & IFF_UP)

    def radio_state(self, interface: str) -> str:
        """rfkill for this card, from sysfs (glimta.core.scanner.radio)."""
        if self.sysfs_root is None:
            return RADIO_UNKNOWN
        return read_radio_state(interface, self.sysfs_root)

    def raw_phy(self) -> str | None:
        """`iw phy` output. Needs no root; a failure is not fatal.

        Band support is an enrichment - if the command is unavailable or the
        build prints something unexpected, the interfaces simply come back
        without it rather than the listing failing.
        """
        try:
            return self._iw("phy")
        except ScannerError:
            return None

    def raw_link(self, interface: str | None) -> str:
        # No root needed here, and no NetworkManager either: whatever route
        # raw_scan takes, the link is read directly.
        if interface is None:
            raise NoLinkInterface()
        return self._iw("dev", interface, "link")

    def raw_station_dump(self, interface: str | None) -> str:
        # No root needed here either - measured on hardware at 3-4 ms.
        if interface is None:
            raise NoLinkInterface()
        return self._iw("dev", interface, "station", "dump")

    def source_label(self, interface: str | None) -> str:
        return f"iw:{interface}" if interface else "iw"

    def station_source_label(self, interface: str) -> str:
        """The station dump's own command, as _iw() names it when the
        command itself fails: one label for both ways the read can fail."""
        return " ".join([self.iw_path, "dev", interface, "station", "dump"])


def _says_no_such_device(detail: str | None) -> bool:
    """Whether some line of iw's words, case-folded and stripped, is the
    line of a failed command that ended in ENODEV (see _NO_SUCH_DEVICE)."""
    for line in (detail or "").splitlines():
        folded = line.casefold().strip()
        if folded.startswith(_COMMAND_FAILED) and folded.endswith(_NO_SUCH_DEVICE):
            return True
    return False


def _run_scan_command(argv: list[str], timeout: float | None = None) -> tuple[int, str, str]:
    """_run_command for a command that prints a scan: a carriage return in the
    output stays one, because iw ends its lines with "\\n" alone."""
    return _run_command(argv, timeout, keep_cr=True)


def _run_command(
    argv: list[str], timeout: float | None = None, *, keep_cr: bool = False
) -> tuple[int, str, str]:
    """The single subprocess call site: returns (exit code, stdout, stderr).

    `timeout` is part of the seam rather than applied around it: a runner that
    cannot be told when to give up is a runner that can hang for ever, and the
    caller holds a lock while it waits.
    """
    # UTF-8 with the undecodable bytes kept as `\xNN` escapes rather than
    # `text=True`, which is strict: iw prints the WPS Device name, Manufacturer,
    # Model and Serial Number fields straight from the beacon, unescaped (the
    # SSID it escapes), so one neighbour whose device name is not UTF-8 made
    # every scan die in the decode. The helper reads
    # its own iw the same way (glimta.core.scanner.helper._run).
    # A scan is read as bytes, and decoded() does the same to them.
    text = {} if keep_cr else {"encoding": "utf-8", "errors": "backslashreplace"}
    proc = subprocess.run(argv, capture_output=True, timeout=timeout, **text)
    return decoded(proc) if keep_cr else (proc.returncode, proc.stdout, proc.stderr)
