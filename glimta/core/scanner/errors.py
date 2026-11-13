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
"""

from __future__ import annotations


class ScannerError(Exception):
    """Base class for every scanner failure.

    Subclasses set attributes in __init__ and nothing else; there is no message
    argument on purpose, so a sentence cannot quietly reappear in core.
    """

    exit_code = 1
    #: Attributes that make up this error, for __str__ and for the formatter.
    fields: tuple[str, ...] = ()

    def __str__(self) -> str:
        shown = ", ".join(f"{name}={getattr(self, name)!r}" for name in self.fields)
        return f"{type(self).__name__}({shown})"


class InterfaceError(ScannerError):
    """No wireless interface could be selected (missing, ambiguous or unknown)."""

    exit_code = 2


class NoInterfaceFound(InterfaceError):
    """No wireless interface exists on this machine at all."""


class NoScanInterface(InterfaceError):
    """Interfaces exist but which one to scan could not be determined."""


class NoLinkInterface(InterfaceError):
    """Interfaces exist but which one to query for a link could not be determined."""


class NoWirelessHardware(InterfaceError):
    """`iw` reports no nl80211 support - typically a missing driver, or a
    machine with no wireless hardware at all.

    `detail` is iw's own output, kept verbatim: it is evidence, not prose we
    wrote, and translating it would misquote the tool.
    """

    fields = ("detail",)

    def __init__(self, detail: str) -> None:
        self.detail = detail
        super().__init__()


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


class AmbiguousInterface(_Candidates):
    """Several candidates exist - no automatic choice is made, the user picks.

    Scanning is never auto-selected, not even to the interface that is idle.
    Which adapter is scanned decides which networks are seen at all: one may
    cover 5 GHz while the other does not, and a user who did not notice the
    choice would read a short list as the whole picture.
    """


class AmbiguousLinkInterface(_Candidates):
    """More than one interface is associated - the link view cannot pick either.

    Two connected adapters have two different signals. Showing one of them
    without saying which would file a reading under the wrong adapter.
    """


class UnknownInterface(InterfaceError):
    fields = ("requested", "available")

    def __init__(self, requested: str, available: list[str]) -> None:
        self.requested = requested
        self.available = available
        super().__init__()


class FixtureInterfaceMismatch(InterfaceError):
    """The requested interface differs from the one the fixture was recorded on.

    Mock mode does not select an interface, it reads the recorded one. Asking
    for a different interface is not silently ignored, because the data being
    shown does not belong to it.
    """

    fields = ("requested", "recorded")

    def __init__(self, requested: str, recorded: str) -> None:
        self.requested = requested
        self.recorded = recorded
        super().__init__()


class ScanFailed(ScannerError):
    """The scan command could not be run, or returned an error."""

    exit_code = 3


class FixtureUnreadable(ScanFailed):
    fields = ("path", "reason")

    def __init__(self, path, reason: str | None) -> None:
        self.path = path
        self.reason = reason
        super().__init__()


class IwNotFound(ScanFailed):
    fields = ("iw_path",)

    def __init__(self, iw_path: str) -> None:
        self.iw_path = iw_path
        super().__init__()


class IwFailed(ScanFailed):
    """`iw` ran and returned an error.

    `detail` is iw's own stderr, or "exit code N" when it said nothing - again
    evidence rather than our own wording, so it is carried through unchanged.
    """

    fields = ("command", "detail", "exit_code_from_iw")

    def __init__(
        self, command: str, detail: str | None = None, exit_code_from_iw: int | None = None
    ) -> None:
        self.command = command
        self.detail = detail
        self.exit_code_from_iw = exit_code_from_iw
        super().__init__()


class IwOutputUnreadable(IwFailed):
    """iw ran and answered, and the parser failed on what it printed.

    An IwFailed rather than a class of its own voice: the user-facing
    sentences a generic iw failure already has ("the scan could not be
    completed", the raw diagnostic underneath) are the right ones here too,
    and the message layer needs no new text for it. `command` is where the
    text came from (the source label - "iw:wlp2s0", "mock:<fixture>"),
    `detail` the exception's class and words: evidence, like iw's stderr,
    not a sentence of ours. Raised by glimta.core.scanner.base.parsed, the
    one place a parser is called from, so that a parser bug - or an input
    the fuzzer found - is a scan failure (exit code 3, HTTP 503)
    and never a traceback or a 500.
    """


class ScanNotAuthorised(IwFailed):
    """Scanning was refused for lack of authorisation.

    It was called ScanNeedsRoot until v1.3. "Needs root" names a REMEDY, and the
    remedy changed the moment the scan started going through polkit - so the
    name would have had to be read as historical rather than as a fact. This one
    names the refusal itself, which is what the class actually knows.

    `refused_by` says who did the refusing, because the two are not the same
    situation and do not have the same answer:

    - "iw": the command itself was refused. We ran it directly, unprivileged.
    - "polkit": the authorisation was denied, or the prompt was dismissed.

    A field rather than two classes: the difference is one of wording, and
    wording is not core's business (see this module's docstring).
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


class ScanRadioOff(ScanInterfaceDown):
    """The interface is down because its radio is switched off (rfkill).

    The same "Network is down" from iw as ScanInterfaceDown, told apart by the
    kernel's rfkill state for that card (glimta.core.scanner.radio), read
    when the failure is classified. `switch` is "soft" (turned off in
    software - the desktop's WiFi toggle, airplane mode) or "hard" (a hardware
    switch or key). Only these two make it a ScanRadioOff: an rfkill state that
    is on or cannot be read leaves the failure a plain ScanInterfaceDown, as
    before. Exit code 3, and not transient: a scheduler cannot wait it out.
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


class ScanTimedOut(ScanFailed):
    """The scan command was still running when we stopped waiting.

    Its own exit code, for the reason ScanDeviceBusy has one: a script has to
    tell "try again" from "a human has to do something". A busy radio clears
    itself; a timeout usually means an authorisation prompt is sitting open on
    somebody's screen, and retrying in a loop makes that worse.
    """

    exit_code = 5
    fields = ("command", "timeout_s")

    def __init__(self, command: str, timeout_s: float) -> None:
        self.command = command
        self.timeout_s = timeout_s
        super().__init__()


class HelperNotFound(ScanFailed):
    """The privileged scan helper is not installed where we expected it.

    IwNotFound's sibling. Kept apart from it because the remedy is ours to
    describe - the helper is a part of Glimta, and its absence is an installation
    problem rather than a missing system tool.
    """

    fields = ("helper_path",)

    def __init__(self, helper_path: str) -> None:
        self.helper_path = helper_path
        super().__init__()


class ScanDeviceBusy(IwFailed):
    """The radio was busy - typically NetworkManager scanning at the same moment.

    Its own exit code, because it is the one scan failure that is expected to fix
    itself. On the two-card machine it shared code 3 with a refused scan, so a script
    could not tell "you will never be allowed to do this" from "try again in a
    second" - and the two call for opposite responses.
    """

    exit_code = 4
