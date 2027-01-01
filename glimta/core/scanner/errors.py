"""Scanner errors: what went wrong, in data.

These carry facts - which interfaces were candidates, which one was asked for,
which fixture could not be read - and no sentences. Wording lives in the
presentation layer (`glimta/messages.py`), for two reasons.

The immediate one is translation. A core that raises "Use --interface to say
which one to scan" cannot be translated without either giving core a locale
(the wrong layer knowing the wrong thing) or having the presentation layer
recognise English text to rewrite it. Neither survives contact with seven
languages.

The lasting one is that this text is not the only text there will ever be. The
same "two adapters, no choice made" fact has to become an error line in a
terminal, a JSON body, a sentence in a report and eventually a dropdown - and
those cannot all be one string decided down here.

`exit_code` stays: it is not wording, it is the CLI contract, and it belongs to
the kind of failure rather than to the way it is shown.

`str(exc)` is a developer's view - the class and its fields - and is never what
a user sees. Anything user-facing goes through glimta.messages.

What the presentation layer reads is the reason: `reason_id`, a short id that
names why the scan failed without naming a class, and `reason_params`, the
plain values its sentence is filled with. The ids are listed below, the ones
any scanner can meet apart from the ones only one platform's scanner has.
"""

from __future__ import annotations

#: Reasons any scanner can meet, whatever the platform.
NEUTRAL_REASON_IDS = frozenset({
    # What the bases say when nothing more is known.
    "scanner_failed",
    "no_card_chosen",
    "scan_failed",
    "scan_refused",
    # A refusal the platform gave a reason for (ScanRefused.reason).
    "location_off",
    "interface_gone",
    "scan_unanswered",
    # The scan ran; reading what it found did not work.
    "scan_results_changed",
    "scan_results_unread",
    "ambiguous_interface",
    "ambiguous_link_interface",
    "link_interface_unread",
    "unknown_interface",
    "fixture_interface_mismatch",
    "no_wireless_hardware",
    "no_scan_interface",
    "no_link_interface",
    "no_interface_found",
    "fixture_unreadable",
    "command_failed",
    "radio_busy",
    "radio_off_soft",
    "radio_off_hard",
    "interface_down",
    "scan_refused_by_user",
    "scan_refused_unprivileged",
    "scan_timed_out",
    "scan_timed_out_prompt",
    "scan_route_unavailable",
    "no_scanner_for_platform",
})

#: Reasons that involve one platform's own component: the iw program, the
#: privileged scan helper, NetworkManager.
PLATFORM_REASON_IDS = frozenset({
    "iw_not_found",
    "helper_not_found",
    "nm_scan_unfinished",
    "nm_not_running",
    "nm_unmanaged",
    "nm_not_local",
    "nm_refused",
})

#: Every reason id an error of this module can name.
REASON_IDS = NEUTRAL_REASON_IDS | PLATFORM_REASON_IDS

#: ScanRefused.reason -> its reason id: the reasons a platform can give for a
#: refusal. A reason that is not here is a refusal without one.
REFUSAL_REASON_IDS = {
    "location_off": "location_off",
}

#: ScanRouteUnavailable.reason -> its reason id: NetworkManager's four
#: findings. The one place the codes become ids.
ROUTE_REASON_IDS = {
    "no_nm": "nm_not_running",
    "unmanaged": "nm_unmanaged",
    "not_local": "nm_not_local",
    "refused": "nm_refused",
}


class ScannerError(Exception):
    """Base class for every scanner failure.

    Subclasses set attributes in __init__ and nothing else; there is no message
    argument on purpose, so a sentence cannot quietly reappear in core.
    """

    exit_code = 1
    #: Attributes that make up this error, for __str__ and for the formatter.
    fields: tuple[str, ...] = ()
    #: Why it failed, as one of REASON_IDS. Every base has one, so a class
    #: that names no reason of its own - a platform's own scanner may raise a
    #: base as it is - still ends at a sentence. An id that is not one of
    #: REASON_IDS, None included, gets the sentence of "scanner_failed". Not
    #: one of the `fields`, so str() and every log line built from it stay as
    #: they are. A class whose reason depends on a field answers with a
    #: read-only property.
    reason_id: str | None = "scanner_failed"

    @property
    def reason_params(self) -> dict:
        """The plain values the reason's sentence is filled with, in a new
        dict each time. Read when the sentence is made, not when the error
        is raised: a field can be completed after the raise
        (AmbiguousInterface's listing). Not stored on the instance."""
        return {}

    @property
    def log_facts(self) -> tuple[str, ...]:
        """What a log line may say of this failure beside its class
        (glimta.core.logline.kind_of): the reason, when it is one of
        REASON_IDS, and a command's exit code. The fields and str() are not
        for the log: they can hold a card's name, a path, or a text heard
        over the air."""
        reason, code = self.reason_id, getattr(self, "exit_code_from_iw", None)
        return ((reason,) if isinstance(reason, str) and reason in REASON_IDS else ()) + (
            (f"exit code {code:d}",) if isinstance(code, int) else ())

    def __str__(self) -> str:
        shown = ", ".join(f"{name}={getattr(self, name)!r}" for name in self.fields)
        return f"{type(self).__name__}({shown})"


class NoScannerForPlatform(ScannerError):
    """No scanner is registered for the platform this process runs on.

    Nothing was tried: no card was looked for and no scan was started, so
    it is neither an InterfaceError nor a ScanFailed. `platform` is the
    value the choice of scanner was made for, as it is (sys.platform). The
    sentence a user reads does not name it; str() does.

    Exit code 2, set on this class rather than taken from a base.
    """

    exit_code = 2
    fields = ("platform",)
    reason_id = "no_scanner_for_platform"

    def __init__(self, platform: str) -> None:
        self.platform = platform
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"platform": self.platform}


class InterfaceError(ScannerError):
    """No wireless interface could be selected (missing, ambiguous or unknown)."""

    exit_code = 2
    reason_id = "no_card_chosen"


class NoInterfaceFound(InterfaceError):
    """No wireless interface exists on this machine at all."""

    reason_id = "no_interface_found"


class NoScanInterface(InterfaceError):
    """Interfaces exist but which one to scan could not be determined."""

    reason_id = "no_scan_interface"


class NoLinkInterface(InterfaceError):
    """Interfaces exist but which one to query for a link could not be determined."""

    reason_id = "no_link_interface"


class NoWirelessHardware(InterfaceError):
    """`iw` reports no nl80211 support - typically a missing driver, or a
    machine with no wireless hardware at all.

    `detail` is iw's own output, kept verbatim: it is evidence, not prose we
    wrote, and translating it would misquote the tool.
    """

    fields = ("detail",)
    reason_id = "no_wireless_hardware"

    def __init__(self, detail: str) -> None:
        self.detail = detail
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"detail": self.detail}


class _Candidates(InterfaceError):
    """Shared shape: several interfaces, no choice made.

    Both the names and the interface objects are kept. The names are what the
    API and the page consume; the objects carry the MAC and the connected SSID,
    which is what makes a message useful enough to choose from.
    """

    fields = ("candidates",)

    def __init__(self, candidates: list) -> None:
        self.interfaces = list(candidates)
        self.candidates = [getattr(c, "name", c) for c in candidates]
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"interfaces": self.interfaces}


class AmbiguousInterface(_Candidates):
    """Several candidates exist - no automatic choice is made, the user picks.

    Scanning is never auto-selected, not even to the interface that is idle.
    Which adapter is scanned decides which networks are seen at all: one may
    cover 5 GHz while the other does not, and a user who did not notice the
    choice would read a short list as the whole picture.
    """

    reason_id = "ambiguous_interface"


class AmbiguousLinkInterface(_Candidates):
    """More than one interface is associated - the link view cannot pick either.

    Two connected adapters have two different signals. Showing one of them
    without saying which would file a reading under the wrong adapter.
    """

    reason_id = "ambiguous_link_interface"


class LinkInterfaceUnread(InterfaceError):
    """Several cards, none known to be connected, and the connection of at
    least one could not be read: which one the link view should follow is not
    known, and "none is connected" would be a claim."""

    reason_id = "link_interface_unread"


class UnknownInterface(InterfaceError):
    fields = ("requested", "available")
    reason_id = "unknown_interface"

    def __init__(self, requested: str, available: list[str]) -> None:
        self.requested = requested
        self.available = available
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"requested": self.requested, "available": self.available}


class FixtureInterfaceMismatch(InterfaceError):
    """The requested interface differs from the one the fixture was recorded on.

    Mock mode does not select an interface, it reads the recorded one. Asking
    for a different interface is not silently ignored, because the data being
    shown does not belong to it.
    """

    fields = ("requested", "recorded")
    reason_id = "fixture_interface_mismatch"

    def __init__(self, requested: str, recorded: str) -> None:
        self.requested = requested
        self.recorded = recorded
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"requested": self.requested, "recorded": self.recorded}


class ScanFailed(ScannerError):
    """The scan command could not be run, or returned an error."""

    exit_code = 3
    reason_id = "scan_failed"


class ScanBusy(ScanFailed):
    """The radio was busy; expected to clear by itself.

    Not one platform's: any scanner can find the radio in use. The layers
    above the scanner name this base, never a platform's own class under it,
    when they decide that a failure is worth trying again. Exit code 4, the
    one scan failure a script may simply retry.
    """

    exit_code = 4
    reason_id = "radio_busy"


class ScanRefused(ScanFailed):
    """The scan was refused for lack of authorisation.

    Not one platform's: any scanner can be refused. `by_user` says whether a
    person was asked and declined or dismissed the question - not the same
    situation as a refusal nobody was asked about, and not the same answer.
    It is not one of the `fields`, so str() - and every log line built from
    it - stays the class and the fields alone. A platform's own class under
    this base answers `by_user` from what it knows; this base answers what it
    was given (False unless said otherwise).

    `reason` says why, where the platform knows it: a key of
    REFUSAL_REASON_IDS, so that a platform raises
    ScanRefused(reason="location_off") and needs no class of its own. None,
    or a word that is not a key, is a refusal with no reason to give. Like
    `by_user` it is not one of the `fields`.
    """

    exit_code = 3
    #: The answer when nobody said otherwise. Kept on the class, so an
    #: instance holds `_by_user` only when it was given True - and a
    #: platform's own class, which answers `by_user` itself, holds none.
    _by_user = False
    #: Kept the same way.
    _reason: str | None = None

    def __init__(self, *, by_user: bool = False, reason: str | None = None) -> None:
        if by_user:
            self._by_user = by_user
        if reason is not None:
            self._reason = reason
        super().__init__()

    @property
    def by_user(self) -> bool:
        """Whether the person asked declined or dismissed the request."""
        return self._by_user

    @property
    def reason(self) -> str | None:
        """Why it was refused, as the platform said it; None when it did not."""
        return self._reason

    @property
    def reason_id(self) -> str:
        if isinstance(self.reason, str) and self.reason in REFUSAL_REASON_IDS:
            return REFUSAL_REASON_IDS[self.reason]
        return "scan_refused_by_user" if self.by_user else "scan_refused"


class InterfaceGone(ScanFailed):
    """The card the scanner was working with is no longer there.

    Not one platform's: any scanner can lose its card - unplugged, or
    removed by its driver - between choosing it and using it. The scanner
    says so; the layers above it name this base, never a platform's own
    class under it, and never read the words of a failure to find it out.
    Exit code 3, a scan failure like the others. No fields.
    """

    exit_code = 3
    reason_id = "interface_gone"


class ScanUnanswered(ScanFailed):
    """The scan was asked for and the card never answered.

    Not one platform's: any scanner that waits for its system to say that a
    scan has ended can wait in vain. It is not ScanTimedOut, which is a
    command still running, NetworkManager's scan not finishing or a read of
    the results that did not end, and has a sentence for each. Linux's
    scanner does not raise it. Exit code 3, a scan failure like the others.
    No fields.
    """

    exit_code = 3
    reason_id = "scan_unanswered"


class RadioOff(ScanFailed):
    """The radio is switched off.

    Not one platform's: any scanner can find it off. `switch` is "soft"
    (turned off in software - the desktop's WiFi toggle, airplane mode) or
    "hard" (a hardware switch or key); a platform that cannot tell says
    "soft", the one a person can always try. Exit code 3, and not transient:
    a scheduler cannot wait it out.
    """

    exit_code = 3
    fields = ("switch",)

    def __init__(self, *, switch: str = "soft") -> None:
        self.switch = switch
        super().__init__()

    @property
    def reason_id(self) -> str:
        return "radio_off_hard" if self.switch == "hard" else "radio_off_soft"


class FixtureUnreadable(ScanFailed):
    fields = ("path", "reason")
    reason_id = "fixture_unreadable"

    def __init__(self, path, reason: str | None) -> None:
        self.path = path
        self.reason = reason
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"path": self.path, "reason": self.reason}


class IwNotFound(ScanFailed):
    fields = ("iw_path",)
    reason_id = "iw_not_found"

    def __init__(self, iw_path: str) -> None:
        self.iw_path = iw_path
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"path": self.iw_path}


class IwFailed(ScanFailed):
    """`iw` ran and returned an error.

    `detail` is iw's own stderr, or "exit code N" when it said nothing - again
    evidence rather than our own wording, so it is carried through unchanged.
    """

    fields = ("command", "detail", "exit_code_from_iw")
    reason_id = "command_failed"

    def __init__(
        self, command: str, detail: str | None = None, exit_code_from_iw: int | None = None
    ) -> None:
        self.command = command
        self.detail = detail
        self.exit_code_from_iw = exit_code_from_iw
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"command": self.command, "detail": self.detail, "exit_code": self.exit_code_from_iw}


class IwOutputUnreadable(IwFailed):
    """iw ran and answered, and the parser failed on what it printed.

    An IwFailed rather than a class of its own voice: the user-facing
    sentences a generic iw failure already has ("the scan could not be
    completed", the raw diagnostic underneath) are the right ones here too,
    and the message layer needs no new text for it. `command` is where the
    text came from (the source label - "iw:wlp2s0", "mock:<fixture>"),
    `detail` the exception's class and words: evidence, like iw's stderr,
    not a sentence of ours. Raised by glimta.core.scanner.iwtext.parsed, the
    one place a parser is called from, so that a parser bug - or an input
    the fuzzer found - is a scan failure (exit code 3, HTTP 503)
    and never a traceback or a 500.
    """


class ScanNotAuthorised(IwFailed, ScanRefused):
    """Scanning was refused for lack of authorisation.

    It was called ScanNeedsRoot until v1.3. "Needs root" names a REMEDY, and the
    remedy changed the moment the scan started going through polkit - so the
    name would have had to be read as historical rather than as a fact. This one
    names the refusal itself, which is what the class actually knows.

    `refused_by` says who did the refusing, because the two are not the same
    situation and do not have the same answer:

    - "iw": the command itself was refused. We ran it directly, unprivileged.
    - "polkit": the authorisation was denied, or the prompt was dismissed.
    - "kernel": the kernel refused to give the scan's results. No helper and
      no command took part, so neither is the remedy.

    A field rather than two classes: the difference is one of wording, and
    wording is not core's business (see this module's docstring).

    Under ScanRefused, with IwFailed first: `by_user` is True only when polkit
    refused - the person was asked. A refusal by iw, by sudo or by the kernel
    asked nobody.
    """

    exit_code = 3
    fields = ("command", "detail", "exit_code_from_iw", "refused_by")

    def __init__(
        self,
        command: str,
        detail: str | None = None,
        exit_code_from_iw: int | None = None,
        refused_by: str = "iw",
    ) -> None:
        super().__init__(command, detail, exit_code_from_iw)
        self.refused_by = refused_by

    @property
    def reason_id(self) -> str:
        # polkit asked the person; iw, sudo and the kernel asked nobody.
        if self.refused_by == "kernel":
            return "scan_refused"
        return "scan_refused_by_user" if self.refused_by == "polkit" else "scan_refused_unprivileged"

    @property
    def by_user(self) -> bool:
        """Whether the person asked declined or dismissed the request."""
        return self.refused_by == "polkit"


class ScanInterfaceDown(IwFailed):
    """The interface iw was asked to scan on is administratively down.

    Measured once, on 2026-09-17: the AX210's firmware crashed, the kernel left
    wlp2s0 in "state DOWN", and `iw dev wlp2s0 scan` answered "command failed:
    Network is down (-100)" - ENETDOWN. Its own class because its remedy is
    its own: pick another card, or bring this one up. The exit code stays 3
    (a scan failure, like any other IwFailed); only the wording changes, and
    only where there is a menu to point at (glimta.messages.describe_for_web).

    Matched on iw's wording for that one errno and no other: the other errnos
    a scan can end in have not been seen on hardware, so they stay a plain
    IwFailed rather than get a sentence guessed for them.

    `interface` is the name the scan was asked for - the sentence names it, so
    the reader knows WHICH card is down when there are two.
    """

    fields = ("command", "detail", "exit_code_from_iw", "interface")

    def __init__(
        self,
        command: str,
        detail: str | None = None,
        exit_code_from_iw: int | None = None,
        interface: str | None = None,
    ) -> None:
        super().__init__(command, detail, exit_code_from_iw)
        self.interface = interface

    @property
    def reason_id(self) -> str:
        # No card named: nothing to say about which card is down, so the
        # reason is the plain failed command's.
        return "interface_down" if self.interface is not None else "command_failed"

    @property
    def reason_params(self) -> dict:
        return {**super().reason_params, "interface": self.interface}


class ScanRadioOff(ScanInterfaceDown, RadioOff):
    """The interface is down because its radio is switched off (rfkill).

    The same "Network is down" from iw as ScanInterfaceDown, told apart by the
    kernel's rfkill state for that card (glimta.core.scanner.radio), read
    when the failure is classified. `switch` is RadioOff's. Only its two
    values make it a ScanRadioOff: an rfkill state that is on or cannot be
    read leaves the failure a plain ScanInterfaceDown, as before.

    Under RadioOff, with ScanInterfaceDown first: this class keeps iw's facts
    and the card, and its reason is the base's.
    """

    fields = ("command", "detail", "exit_code_from_iw", "interface", "switch")

    def __init__(
        self,
        command: str,
        detail: str | None = None,
        exit_code_from_iw: int | None = None,
        interface: str | None = None,
        switch: str = "soft",
    ) -> None:
        super().__init__(command, detail, exit_code_from_iw, interface)
        self.switch = switch

    reason_id = RadioOff.reason_id


class ScanInterfaceGone(IwFailed, InterfaceGone):
    """iw, or the kernel itself when its scan table was read, was asked
    about one card and answered that there is no such device (ENODEV): the
    card is gone.

    Under InterfaceGone, with IwFailed first: the layers above the scanner
    see the base; this class keeps iw's facts - the command, iw's own words
    and its exit code - and adds none. Its reason is the base's: the scanner,
    not a reader of iw's words, says the card is gone.
    """

    reason_id = "interface_gone"


class ScanTimedOut(ScanFailed):
    """The scan command was still running when we stopped waiting.

    Its own exit code, for the reason ScanDeviceBusy has one: a script has to
    tell "try again" from "a human has to do something". A busy radio clears
    itself; a timeout usually means an authorisation prompt is sitting open on
    somebody's screen, and retrying in a loop makes that worse.

    `waited_for` says what the wait was for, because the two have different
    remedies: "prompt" (pkexec or sudo - an authorisation prompt can be
    what held it) or "scan" (the NetworkManager route - nobody was asked
    anything, so there is no prompt to answer). A "scan" wait has two
    forms: NetworkManager accepted the scan and its LastScan never changed
    - no command was still running, and `command` is empty - or the
    unprivileged read of the results after a scan did not end, which is the
    command: `iw ... scan dump`. "results" is the kernel's own table: the
    scan was over, and reading what it found did not end.
    """

    exit_code = 5
    fields = ("command", "timeout_s", "waited_for")

    def __init__(self, command: str, timeout_s: float, *, waited_for: str = "prompt") -> None:
        self.command = command
        self.timeout_s = timeout_s
        self.waited_for = waited_for
        super().__init__()

    @property
    def reason_id(self) -> str:
        if self.waited_for == "results":
            return "scan_results_unread"
        if self.waited_for == "scan":
            # No command: NetworkManager accepted the scan and it did not
            # finish. A command: the read of its results did not end.
            return "scan_timed_out" if self.command else "nm_scan_unfinished"
        return "scan_timed_out_prompt"

    @property
    def reason_params(self) -> dict:
        return {"command": self.command, "timeout_s": self.timeout_s}


class ScanRouteUnavailable(ScanFailed):
    """The scan was to go through NetworkManager (scan_via "nm") and that
    route cannot be used for this card. Raised only BEFORE NetworkManager
    accepted the scan: once it has, a failure is one of the ordinary scan
    failures. With scan_via "auto" the same findings choose pkexec instead,
    and nothing is raised.

    `reason` is the finding, a code:

    - "no_nm": busctl is not there, or NetworkManager does not answer on
      the system bus;
    - "unmanaged": NetworkManager has no device by this name, or does not
      manage it;
    - "not_local": polkit says this process may not ask NetworkManager for
      a scan without authentication (not a local, active session);
    - "refused": NetworkManager refused the request, or answered with
      something that could not be read.

    `diagnostic` is what busctl said on stderr - NetworkManager's own
    message, verbatim, possibly empty. Evidence, never matched: the
    decision above rests on exit codes and property values only.
    """

    fields = ("reason", "interface", "diagnostic")

    def __init__(self, reason: str, interface: str | None, diagnostic: str = "") -> None:
        self.reason = reason
        self.interface = interface
        self.diagnostic = diagnostic
        super().__init__()

    @property
    def reason_id(self) -> str:
        # None keeps the "refused" reason it always had. Any other value -
        # not one of the four codes, an empty string, or not a string at all
        # (never hashed) - is the neutral "this route cannot be used".
        if self.reason is None:
            return ROUTE_REASON_IDS["refused"]
        if isinstance(self.reason, str) and self.reason in ROUTE_REASON_IDS:
            return ROUTE_REASON_IDS[self.reason]
        return "scan_route_unavailable"

    @property
    def reason_params(self) -> dict:
        return {"route_reason": self.reason, "interface": self.interface, "diagnostic": self.diagnostic}


class HelperNotFound(ScanFailed):
    """The privileged scan helper is not installed where we expected it.

    IwNotFound's sibling. Kept apart from it because the remedy is ours to
    describe - the helper is a part of Glimta, and its absence is an installation
    problem rather than a missing system tool.
    """

    fields = ("helper_path",)
    reason_id = "helper_not_found"

    def __init__(self, helper_path: str) -> None:
        self.helper_path = helper_path
        super().__init__()

    @property
    def reason_params(self) -> dict:
        return {"path": self.helper_path}


class ScanDeviceBusy(IwFailed, ScanBusy):
    """The radio was busy - typically NetworkManager scanning at the same moment.

    Its own exit code, because it is the one scan failure that is expected to fix
    itself. On the two-card machine it shared code 3 with a refused scan, so a script
    could not tell "you will never be allowed to do this" from "try again in a
    second" - and the two call for opposite responses.

    Under ScanBusy, with IwFailed first: the layers above the scanner see the
    base; this class keeps iw's facts and its own exit code.
    """

    exit_code = 4
    reason_id = "radio_busy"


class ScanResultsChanged(IwFailed, ScanBusy):
    """The scan's results changed during every read of them.

    Under ScanBusy: like a busy radio this clears by itself, so the layers
    above try again within the turn, and a turn that still fails is skipped.
    """

    exit_code = 4
    reason_id = "scan_results_changed"


class ScanResultsUnread(IwFailed):
    """The scan ran, and the read of its results failed with an error number
    that has no class of its own."""

    reason_id = "scan_results_unread"
