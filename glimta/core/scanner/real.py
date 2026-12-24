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
needs privilege (see `base.Scanner`).

The mechanism is CHOSEN, never fallen back to. A path that engages when another
one fails is a path whose use depends on the weather: on a machine with a
misconfigured polkit, an unprivileged server would suddenly start asking for a
sudo password, which is the thing v1.3 exists to stop. So `scan_via` is an
explicit setting, it is reported to the user, and a failure is a failure.

Whichever way the scan was asked for, its results are then read from the
kernel's own table, over netlink and with no privilege
(glimta.core.scanner.nl80211 and .bss). The text the scan command printed only
says that the scan finished. It is parsed only on a system where the table
cannot be read that way (TableUnusable), and a warning is logged once per
process. No other failure leads there: a card that is gone or down is an error
on either way of reading.

nl80211 and bss are imported where they are used, not at the top: the
privileged helper imports this package, and with it this module, and what it
loads stays as it is (tests/test_helper_modules.py).
"""

from __future__ import annotations

import logging
import os
import subprocess
from collections.abc import Sequence
from typing import TYPE_CHECKING

from glimta.core.models import ScanResult
from glimta.core.scanner.base import Scanner, parsed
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
    ScannerError,
    ScanNotAuthorised,
    ScanRadioOff,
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
    WirelessInterface,
    parse_iw_dev,
    scannable,
    select_interface,
    select_link_interface,
)
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.scanner.radio import (
    RADIO_OFF_HARD,
    RADIO_OFF_SOFT,
    RADIO_UNKNOWN,
    SYSFS_ROOT,
)
from glimta.core.scanner.radio import radio_state as read_radio_state

if TYPE_CHECKING:
    from glimta.core.scanner import nl80211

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
# "command failed: Network is down (-100)". Only this errno; nothing else is
# inferred from a number.
_INTERFACE_DOWN = "network is down"

#: What the errors of the table read name as their command: the request, and
#: no card. ScanInterfaceDown and ScanRadioOff carry the card as they do for
#: a scan command.
TABLE_READ = "nl80211 get-scan"

# The kernel's error numbers with a class of their own here, as Linux numbers
# them. The same three failures the words above tell apart.
_EPERM, _EBUSY, _ENETDOWN = 1, 16, 100

#: What an interrupted table read has to show for itself.
_TABLE_CHANGED = "NLM_F_DUMP_INTR"

#: How the scan gets its privilege.
SCAN_VIA_PKEXEC = "pkexec"
SCAN_VIA_SUDO = "sudo"
SCAN_VIA_DIRECT = "direct"
SCAN_VIA = (SCAN_VIA_PKEXEC, SCAN_VIA_SUDO, SCAN_VIA_DIRECT)
DEFAULT_SCAN_VIA = SCAN_VIA_PKEXEC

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


#: Whether this process has logged that the kernel's table cannot be read.
_text_warning_logged = False


def _log_text_fallback(why: nl80211.TableUnusable) -> None:
    """One WARNING per process that scan results are read from iw's text."""
    global _text_warning_logged
    if not _text_warning_logged:
        _text_warning_logged = True
        log.warning("the kernel's scan table cannot be read on this system (%s); "
                    "scan results are read from the text iw prints", why)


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


class RealScanner(Scanner):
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
        # The kernel's scan table for an interface index and a timeout, and
        # the index of a card's name; seams so that no test reads a real
        # table. Looked up when used, not here: nothing is opened until a
        # scan has results to read.
        self._scan_table = scan_table
        self._ifindex_of = ifindex_of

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
    ) -> IwFailed:
        """Which failure iw's own words describe.

        Case is folded for the reason the IE headers are: iw 6.17 changed the
        capitalisation of its own output once already, and it silently disabled
        a whole feature.

        `interface` is the card a SCAN was asked for, when this is a scan:
        ScanInterfaceDown names it. The listing commands pass nothing.
        """
        folded = (detail or "").casefold()
        if interface is not None and _INTERFACE_DOWN in folded:
            return self._card_down(command, detail, code, interface)
        for fragment, failure in _SCAN_FAILURES:
            if fragment in folded:
                return failure(command=command, detail=detail, exit_code_from_iw=code)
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
            raise self._classify(" ".join(argv), detail, code, scan_interface)
        return out

    # --- the contract -------------------------------------------------------

    def list_interfaces(self) -> list[WirelessInterface]:
        return parsed(parse_iw_dev, self._iw("dev"), f"{self.iw_path} dev")

    def resolve_interface(self, requested: str | None = None) -> str | None:
        """select_interface over `iw dev`. The choice never depends on which
        card is connected, but its AmbiguousInterface message says it per
        card, so the message's cards are completed (_complete_listing) to
        agree with the card list - when the message is read, not when the
        exception is raised: the link poll's note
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

        "Connected" is the card list's answer (_complete_listing): a card
        whose `iw dev` block has a channel but no ssid line is completed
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
        """Scanner.scan(): the scan is asked for (raw_scan), and its results
        are read from the kernel's table - or, where that cannot be read at
        all, from the text the scan command printed (the module docstring)."""
        from glimta.core.scanner import nl80211
        from glimta.core.scanner.bss import networks_of
        interface = self.resolve_interface(requested)
        printed = self.raw_scan(interface)
        try:
            parser, read = networks_of, self._read_table(interface)
        except nl80211.TableUnusable as why:
            _log_text_fallback(why)
            parser, read = parse_scan, printed
        source = self.source_label(interface)
        return ScanResult(networks=parsed(parser, read, source), interface=interface, source=source)

    def _read_table(self, interface: str) -> list[nl80211.BssEntry]:
        """The kernel's scan table for one card, its failures as the errors
        a scan command's failures are. TableUnusable passes through: it is
        about this system, not about this scan."""
        from glimta.core.scanner import nl80211
        ifindex_of = self._ifindex_of or nl80211.interface_index
        scan_table = self._scan_table or nl80211.scan_table
        try:
            return scan_table(ifindex_of(interface), self.command_timeout)
        except nl80211.TableRefused as refused:
            raise self._table_refused(refused, interface) from refused
        except nl80211.TableTimedOut as exc:
            raise ScanTimedOut(TABLE_READ, self.command_timeout) from exc
        except nl80211.TableInterrupted as exc:
            raise IwFailed(TABLE_READ, _TABLE_CHANGED) from exc

    def _table_refused(self, refused: nl80211.TableRefused, interface: str) -> IwFailed:
        """Which failure the kernel's error number is: the classes
        _classify gives iw's words for the same number."""
        detail = str(refused)
        if refused.errno == _ENETDOWN:
            return self._card_down(TABLE_READ, detail, None, interface)
        kind = {_EBUSY: ScanDeviceBusy, _EPERM: ScanNotAuthorised}
        return kind.get(refused.errno, IwFailed)(TABLE_READ, detail)

    def raw_scan(self, interface: str | None) -> str:
        """One scan by the way scan_via says, returning when it is done, and
        the text its command printed."""
        if interface is None:
            raise NoScanInterface()
        if self.scan_via == SCAN_VIA_DIRECT:
            # We run iw ourselves, so the process has to be privileged already.
            # A refusal here comes from iw, not from an authorisation service.
            return self._iw(
                "dev", interface, "scan", timeout=self.scan_timeout, scan_interface=interface
            )
        return self._scan_via_helper(interface)

    def _scan_via_helper(self, interface: str) -> str:
        """Ask the privileged helper to scan, and read back what iw printed.

        The helper's existence is checked here rather than inferred from what
        pkexec says afterwards: "the program is not installed" and "you may not
        run it" are different sentences to a user, and pkexec reports them with
        codes this project has not yet confirmed on hardware.
        """
        if not self._exists(self.helper_path):
            raise HelperNotFound(self.helper_path)

        argv = [self.scan_via, self.helper_path, interface]
        command = " ".join(argv)
        code, out, err = self._exec(
            argv, self.scan_timeout, HelperNotFound(self.scan_via), self._run_scan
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
        if self.scan_via == SCAN_VIA_PKEXEC and code in _PKEXEC_REFUSED:
            raise ScanNotAuthorised(command, detail, code, refused_by="polkit")
        if self.scan_via == SCAN_VIA_SUDO and code == _SUDO_REFUSED:
            raise ScanNotAuthorised(command, detail, code, refused_by="sudo")
        raise self._classify(command, detail, code, interface)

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
        # No root needed here, unlike raw_scan.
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
