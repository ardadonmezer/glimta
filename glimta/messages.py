"""Turning core errors into sentences.

Core raises facts; this is where they become sentences. It sits in the
presentation layer and reads `locales/<lang>.json` through `i18n.t`, so a new
language is a new file rather than a change to the scanners.

One formatter serves both the CLI and the web API, and that is deliberate: the
two differ in how they *deliver* a failure - stderr with a prefix and an exit
code, or a JSON body with a status - but not in what the failure says. Writing
the same eight sentences twice would guarantee they drift.

The wording is unchanged from when it lived in core; this module only moved it,
and then the text moved again into the locale files.

A scanner error names its reason with an id (`reason_id`) and the plain values
its sentence needs (`reason_params`). The tables below map each id to the
sentence on each surface; this module asks no error which class it is and
reads no field of one. An id a table does not have - or no id at all - gets
that surface's general sentence, never the name of a class or the id.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Callable

from glimta.i18n import t

if TYPE_CHECKING:
    from collections.abc import Mapping

    from glimta.core.scanner.errors import ScannerError

log = logging.getLogger(__name__)


def describe_interfaces(interfaces) -> str:
    """One aligned line per interface: name, MAC, and whether it is connected.

    Choosing between two adapters needs more than two names. Which one is
    associated, and to what, is the fact that makes the choice possible - and it
    is already in the `iw dev` output the candidates came from.

    Accepts either WirelessInterface objects or bare names, so a caller that has
    only names still produces a usable message.
    """
    rows = []
    for item in interfaces:
        name = getattr(item, "name", item)
        addr = getattr(item, "addr", None) or ""
        ssid = getattr(item, "ssid", None)
        if ssid is None and getattr(item, "connected", False):
            # Connected to a network that hides its name, or has none to show.
            state = t("web.walktest_tag_connected")
        elif ssid is None:
            state = t("error.interface_unread" if getattr(item, "link_unread", False) else "error.interface_idle")
        else:
            channel = getattr(item, "channel", None)
            state = t("error.interface_connected", 
                ssid=ssid,
                channel=t("error.interface_channel", channel=channel)
                if channel is not None
                else "",
            )
        rows.append((str(name), str(addr), state))

    name_width = max((len(r[0]) for r in rows), default=0)
    addr_width = max((len(r[1]) for r in rows), default=0)
    return "\n".join(
        t("error.interface_line", 
            name=card.ljust(name_width), addr=address.ljust(addr_width), state=its_state
        ).rstrip()
        for card, address, its_state in rows
    )


def bitrate(rate) -> str | None:
    """A negotiated rate, built from the fields that were parsed.

    Reading `raw` alone - the line as iw printed it - looked equivalent while
    there was only one scanner, but it fails in both directions. A platform
    without a text line to quote (Windows returns numbers) would show a known
    rate as unknown; and an iw build whose wording we do not recognise would
    leave `raw` full and the fields empty, which is the same mistake wearing
    the opposite hat.

    So: compose what is known, fall back to the original line when nothing was
    parsed, and only then admit to knowing nothing. None means "nothing at all",
    which the caller renders as the usual dash.
    """
    if rate is None:
        return None

    # The sign before a value worked out from the rate, not reported.
    about = "≈ " if rate.approximate else ""
    parts = []
    if rate.mbps is not None:
        parts.append(t("bitrate.mbps", mbps=f"{rate.mbps:g}"))
    if rate.mcs is not None:
        parts.append(t("bitrate.mcs", mcs=f"{about}{rate.mcs}"))
    if rate.width_mhz is not None:
        parts.append(t("bitrate.width", width=f"{about}{rate.width_mhz}"))
    if rate.nss is not None:
        parts.append(t("bitrate.nss", nss=f"{about}{rate.nss}"))
    # short_gi is True or None, never False: absence is not evidence of a long
    # guard interval, so nothing is said when it is unknown.
    if rate.short_gi:
        parts.append(t("bitrate.short_gi"))

    if parts:
        return " ".join(parts)
    return rate.raw or None


def _seconds(value: float) -> str:
    """A duration without a trailing ".0" - 120 rather than 120.0."""
    return f"{value:g}"


# --- the pieces the tables are made of ------------------------------------------
#
# A row is given the error's parameters (`reason_params`) and nothing else:
# never the error itself. Every locale key is a literal in a t() call, so the
# locale tests see it.


class _MissingParameter(Exception):
    """A row asked for a parameter the error does not give."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


class _Params(dict):
    """The parameters a row reads. Asking for one the error does not give is
    told apart from every other failure inside a row."""

    def __missing__(self, name: str):
        raise _MissingParameter(name)


_Sentence = Callable[[_Params], "str | None"]


def _command_line(p: _Params) -> str:
    """The command that ran and what it said - or its exit code when it said
    nothing."""
    detail = p["detail"] or t("error.iw_exit_code", code=p["exit_code"])
    return t("error.iw_failed", command=p["command"], detail=detail)


def _timed_out_line(p: _Params) -> str:
    """The command that was still running, and for how long."""
    return t("error.scan_timed_out", command=p["command"], timeout=_seconds(p["timeout_s"]))


def _read_fact(p: _Params) -> str:
    """The read of a scan's results: how long it had run, or what it said."""
    return _timed_out_line(p) if "timeout_s" in p else _command_line(p)


def _fact(p: _Params) -> str | None:
    """The command line, or None when the error has no command: a reason one
    platform's scanner gives with the command it ran, and another's without."""
    return _command_line(p) if "command" in p else None


def _after_fact(p: _Params, sentence: str) -> str:
    """The command's own words first, when there was a command, ours after."""
    fact = _fact(p)
    return f"{fact}\n{sentence}" if fact else sentence


def _route_line(p: _Params) -> str | None:
    """What the route's own service said, verbatim - or nothing."""
    return p["diagnostic"] or None


def _with_route_line(p: _Params, sentence: str) -> str:
    """The service's own words first, when it said any, ours after. Its words
    are a diagnostic line, never part of the sentence."""
    line = _route_line(p)
    return f"{line}\n{sentence}" if line else sentence


def _listing(p: _Params) -> str:
    return describe_interfaces(p["interfaces"])


def _available(p: _Params) -> str:
    return ", ".join(p["available"]) if p["available"] else t("error.no_interfaces_available")


def _timeout(p: _Params) -> str:
    return _seconds(p["timeout_s"])


#: Why the requested route cannot be used, one sentence per route reason.
_ROUTE: dict[str, _Sentence] = {
    "nm_not_running": lambda p: t("error.scan_route_unavailable.no_nm"),
    "nm_unmanaged": lambda p: t("error.scan_route_unavailable.unmanaged", interface=p["interface"]),
    "nm_not_local": lambda p: t("error.scan_route_unavailable.not_local"),
    "nm_refused": lambda p: t("error.scan_route_unavailable.refused"),
    "scan_route_unavailable": lambda p: t("error.scan_route_unavailable.other", reason=p["route_reason"]),
}

#: One sentence per switch, the same on every surface that has one.
_RADIO: dict[str, _Sentence] = {
    "radio_off_soft": lambda p: t("error.scan_radio_off_soft"),
    "radio_off_hard": lambda p: t("error.scan_radio_off_hard"),
}

#: The reasons with a command behind them that said something.
_COMMAND_IDS = ("command_failed", "interface_down",
                "scan_refused_unprivileged", "scan_results_changed")

#: The reasons that may have a command behind them: a base names them alone,
#: a class that ran a command names them with it.
_MAYBE_COMMAND_IDS = ("radio_busy", "radio_off_soft", "radio_off_hard", "scan_refused", "scan_refused_by_user", "location_off",
                      "interface_gone", "scan_unanswered")


# --- the tables: reason id -> sentence, one table per surface --------------------

#: The raw fact behind a scan failure: the command that ran and what it said
#: (or how long it ran). Evidence for a bug report, not a sentence that tells
#: anyone what to do - the CLI puts it first, the page shows it as a
#: secondary line. Not here: None.
_DIAGNOSTIC: dict[str, _Sentence] = {
    **dict.fromkeys(_COMMAND_IDS, _command_line),
    **dict.fromkeys(_MAYBE_COMMAND_IDS, _fact),
    "scan_results_unread": _read_fact,
    "scan_timed_out": _timed_out_line,
    "scan_timed_out_prompt": _timed_out_line,
    # No command ran long: NetworkManager's scan did not finish.
    "nm_scan_unfinished": lambda p: None,
    **dict.fromkeys(_ROUTE, _route_line),
}

#: The CLI's sentence (describe). Not here: the "scanner_failed" one.
_CLI: dict[str, _Sentence] = {
    "scanner_failed": lambda p: t("error.scanner_failed"),
    "no_card_chosen": lambda p: t("error.no_card_chosen"),
    "scan_failed": lambda p: t("error.scan_failed"),
    "ambiguous_interface": lambda p: t("error.ambiguous_interface", listing=_listing(p)),
    "ambiguous_link_interface": lambda p: t("error.ambiguous_link_interface", listing=_listing(p)),
    "link_interface_unread": lambda p: t("error.link_unreadable"),
    "unknown_interface": lambda p: t("error.unknown_interface", requested=p["requested"], available=_available(p)),
    "fixture_interface_mismatch": lambda p: t(
        "error.fixture_interface_mismatch", requested=p["requested"], recorded=p["recorded"]),
    "no_wireless_hardware": lambda p: f"{p['detail']}\n{t('error.mock_hint')}",
    "no_scan_interface": lambda p: t("error.no_scan_interface", hint=t("error.mock_hint")),
    "no_link_interface": lambda p: t("error.no_link_interface", hint=t("error.mock_hint")),
    "no_interface_found": lambda p: t("error.no_interface_found"),
    "no_scanner_for_platform": lambda p: t("error.no_scanner_for_platform"),
    "fixture_unreadable": lambda p: t("error.fixture_unreadable", path=p["path"], reason=p["reason"]),
    "iw_not_found": lambda p: t("error.iw_not_found", iw_path=p["path"]),
    "helper_not_found": lambda p: t("error.helper_not_found", helper_path=p["path"]),
    **{reason_id: (lambda p, sentence=sentence: _with_route_line(p, sentence(p)))
       for reason_id, sentence in _ROUTE.items()},
    # The fact (with the command) and the hint are two keys, joined here, so
    # the web can keep the hint and replace the fact with its own
    # command-free one. No hint when the wait was for NetworkManager's scan:
    # nobody was asked anything, so there is no prompt to answer.
    "nm_scan_unfinished": lambda p: t("error.scan_timed_out_nm", timeout=_timeout(p)),
    "scan_timed_out": _timed_out_line,
    "scan_timed_out_prompt": lambda p: f"{_timed_out_line(p)} {t('error.scan_timed_out_hint')}",
    # The command's own words first, ours after - composed here rather than
    # in the locale, so the sentence exists once and the web can show it
    # alone. Two refusal sentences, not one with a branch inside it: "the
    # prompt was dismissed" and "it ran without the privilege" send the
    # reader to different places.
    "radio_busy": lambda p: _after_fact(p, t("error.scan_device_busy")),
    "radio_off_soft": lambda p: _after_fact(p, t("error.scan_radio_off_soft")),
    "radio_off_hard": lambda p: _after_fact(p, t("error.scan_radio_off_hard")),
    "scan_refused": lambda p: _after_fact(p, t("error.scan_refused")),
    "location_off": lambda p: _after_fact(p, t("error.location_off")),
    "scan_refused_by_user": lambda p: _after_fact(p, t("error.scan_not_authorised.polkit")),
    "scan_refused_unprivileged": lambda p: f"{_command_line(p)}\n{t('error.scan_not_authorised.iw')}",
    "interface_gone": lambda p: _after_fact(p, t("error.interface_gone")),
    "scan_unanswered": lambda p: _after_fact(p, t("error.scan_unanswered")),
    "scan_results_changed": lambda p: f"{_command_line(p)}\n{t('error.scan_results_changed')}",
    "scan_results_unread": lambda p: f"{_read_fact(p)}\n{t('error.scan_results_unread')}",
    "command_failed": _command_line,
    "interface_down": _command_line,
}

#: The web page's sentence (describe_for_web). Not here: the CLI's sentence.
_WEB: dict[str, _Sentence] = {
    "fixture_interface_mismatch": lambda p: t(
        "error.fixture_interface_mismatch_web", requested=p["requested"], recorded=p["recorded"]),
    "no_interface_found": lambda p: t("error.no_interface_found_web"),
    "no_scanner_for_platform": lambda p: t("error.no_scanner_for_platform"),
    "nm_scan_unfinished": lambda p: t("error.scan_timed_out_nm", timeout=_timeout(p)),
    "scan_timed_out": lambda p: t("error.scan_timed_out_web", timeout=_timeout(p)),
    "scan_timed_out_prompt": lambda p: (
        f"{t('error.scan_timed_out_web', timeout=_timeout(p))} {t('error.scan_timed_out_hint')}"),
    **_ROUTE,
    **_RADIO,
    "interface_down": lambda p: t("error.scan_interface_down", interface=p["interface"]),
    "interface_gone": lambda p: t("error.interface_gone"),
    "scan_unanswered": lambda p: t("error.scan_unanswered"),
    "radio_busy": lambda p: t("error.scan_device_busy"),
    "scan_refused": lambda p: t("error.scan_refused"),
    "location_off": lambda p: t("error.location_off_web"),
    "scan_refused_by_user": lambda p: t("error.scan_not_authorised.polkit"),
    "scan_refused_unprivileged": lambda p: t("error.scan_not_authorised.iw_web"),
    "scan_results_changed": lambda p: t("error.scan_results_changed"),
    "scan_results_unread": lambda p: t("error.scan_results_unread"),
    # Any other failed command - an errno nobody has measured. Honest and
    # vague; the command's own words are one line down, via
    # diagnostic_for_web.
    "command_failed": lambda p: t("error.scan_failed_web"),
}

#: The auto-scan panel, a turn skipped (transient). Not here: the busy line.
_PANEL_TRANSIENT: dict[str, _Sentence] = {
    **dict.fromkeys(("nm_scan_unfinished", "scan_timed_out", "scan_timed_out_prompt"),
                    lambda p: t("autoscan_error.scan_timed_out")),
    # Transient only as a read that did not end; a read that failed stops the
    # session and has its own line below.
    "scan_results_unread": lambda p: t("autoscan_error.scan_results_timed_out"),
    "scan_results_changed": lambda p: t("autoscan_error.scan_results_changed"),
    "scan_unanswered": lambda p: t("autoscan_error.scan_unanswered"),
}

#: The auto-scan panel, the session stopped (structural). Not here: the
#: "a problem it cannot retry past" line.
_PANEL_STRUCTURAL: dict[str, _Sentence] = {
    "unknown_interface": lambda p: t("autoscan_error.unknown_interface", requested=p["requested"]),
    "interface_gone": lambda p: t("autoscan_error.interface_gone"),
    "scan_refused": lambda p: t("autoscan_error.scan_refused"),
    "location_off": lambda p: t("autoscan_error.location_off"),
    "scan_results_unread": lambda p: t("autoscan_error.scan_results_unread"),
    "scan_refused_by_user": lambda p: t("autoscan_error.scan_not_authorised.polkit"),
    "scan_refused_unprivileged": lambda p: t("autoscan_error.scan_not_authorised.iw"),
    "helper_not_found": lambda p: t("autoscan_error.helper_not_found"),
    "iw_not_found": lambda p: t("autoscan_error.iw_not_found"),
    "no_wireless_hardware": lambda p: t("autoscan_error.no_wireless_hardware"),
    "no_scanner_for_platform": lambda p: t("error.no_scanner_for_platform"),
    # Structural like the card-down case below: the session is over, and the
    # remedy (turn WiFi on) is the user's.
    **_RADIO,
    # The same sentence the Live page shows for a card that is down: it names
    # the card and points at the picker, which the panel's page has in its
    # header too.
    "interface_down": lambda p: t("error.scan_interface_down", interface=p["interface"]),
}

_TABLES: dict[str, dict[str, _Sentence]] = {
    "cli": _CLI,
    "web": _WEB,
    "diagnostic": _DIAGNOSTIC,
    "panel_transient": _PANEL_TRANSIENT,
    "panel_structural": _PANEL_STRUCTURAL,
}

#: What a surface's table gives when it has no sentence for the error.
_NO_SENTENCE = object()


def reason_ids_worded(surface: str) -> frozenset[str]:
    """The reason ids `surface` has a sentence of its own for - "cli",
    "web", "diagnostic", "panel_transient" or "panel_structural". Any other
    id on that surface gets the surface's fallback."""
    return frozenset(_TABLES[surface])


def _worded(surface: str, error: ScannerError):
    """The surface's sentence for the error's reason - or _NO_SENTENCE when
    the error names no reason the table has, or when the row reads a
    parameter the error does not give. That last one is a programming error
    (no class of the scanner's errors module has it): it is logged once, as
    one line naming the reason and the parameter, and the surface falls back
    as for an error nobody wrote a sentence for. Anything else a row raises
    propagates."""
    reason_id = getattr(error, "reason_id", None)
    table = _TABLES[surface]
    if not isinstance(reason_id, str) or reason_id not in table:
        if surface == "cli":
            # Every reason has a row in this table, so this one is unknown.
            # The class is named here, so the gap is findable; a reader gets
            # the general sentence.
            log.warning("no sentence for %s (reason %r); the general one is shown",
                        type(error).__name__, reason_id)
        return _NO_SENTENCE
    try:
        return table[reason_id](_Params(error.reason_params))
    except _MissingParameter as missing:
        log.warning("reason %s has no parameter %s for its %s sentence; the fallback is shown",
                    reason_id, missing.name, surface)
        return _NO_SENTENCE


# --- the surfaces ------------------------------------------------------------------

def describe(error: ScannerError) -> str:
    """The sentence a user should read for this failure: the CLI's, and the
    full text /api/scan and the auto-scan record keep."""
    sentence = _worded("cli", error)
    return t("error.scanner_failed") if sentence is _NO_SENTENCE else sentence


def describe_for_web(error: ScannerError) -> str:
    """The sentence the web page shows for this failure - the PRIMARY text,
    which says what happened and what to do, and never the raw command,
    the exit code or a CLI flag.

    `describe` is the CLI's voice and stays exactly as it reads: on a
    terminal the failed command is the first thing worth seeing and a flag
    like --interface or --fixture is the right remedy. In a browser neither
    holds - the page has a menu where the CLI has a flag, and a
    quoted `pkexec ...` line tells nobody what to do - so:

    - the flag-carrying sentences that have a web remedy get their own
      wording (fixture mismatch, no interface at all, a refusal nobody was
      asked about);
    - the sentences `describe` prefixes with the command (busy, refused,
      timed out, any other failed command) are shown WITHOUT it - the
      command travels separately, via `diagnostic_for_web`;
    - a card that is down is named, and the sentence points at the picker.

    Every other reason falls through to `describe` unchanged. The sentences
    that still name a flag on the web (fixture_unreadable, helper_not_found,
    the mock hints) are listed in tests/test_messages.py as what remains,
    not hidden here.
    """
    sentence = _worded("web", error)
    return describe(error) if sentence is _NO_SENTENCE else sentence


def diagnostic_for_web(error: ScannerError) -> str | None:
    """What the page shows UNDER the sentence, dim: the command that ran and
    what it said, exactly as `describe` would have opened with on a
    terminal. None for failures that have no command behind them (an
    interface problem, an unreadable fixture) - the page then shows nothing
    there."""
    sentence = _worded("diagnostic", error)
    return None if sentence is _NO_SENTENCE else sentence


#: The reasons that say the connection was never asked about: no card to ask,
#: a card that is gone, or nothing on this machine to ask with. The connection
#: views show their own sentence; every other failure there is a read that did
#: not work.
_NOT_A_FAILED_LINK_READ = frozenset({
    "no_card_chosen", "ambiguous_interface", "ambiguous_link_interface", "unknown_interface",
    "fixture_interface_mismatch", "no_wireless_hardware", "no_scan_interface", "no_link_interface",
    "no_interface_found", "interface_gone", "fixture_unreadable", "iw_not_found", "helper_not_found",
    "no_scanner_for_platform",
})


def _failed_link_read(error: ScannerError) -> bool:
    reason_id = getattr(error, "reason_id", None)
    return not (isinstance(reason_id, str) and reason_id in _NOT_A_FAILED_LINK_READ)


def describe_link(error: ScannerError) -> str:
    """`describe` for glimta-scan --link: a read of the connection that failed
    says that, after the command's own words, and never the sentence of a
    failed scan."""
    if not _failed_link_read(error):
        return describe(error)
    diagnostic = diagnostic_for_web(error)
    sentence = t("error.link_unreadable")
    return f"{diagnostic}\n{sentence}" if diagnostic else sentence


def describe_link_for_web(error: ScannerError) -> str:
    """`describe_for_web` for the page's connection panel."""
    return t("error.link_unreadable") if _failed_link_read(error) else describe_for_web(error)


#: Why the connection cannot be read, for a block outside the application: a
#: reason of the capability object's table (glimta.core.capability). No word of
#: scanning again: nothing was scanned.
_BLOCKED_READ: dict[str, Callable[[], str]] = {
    "location_off": lambda: t("error.location_off"),
}


def describe_block(reason: str | None) -> str | None:
    """The sentence for a block that keeps the connection from being read;
    None for a reason that has none."""
    sentence = _BLOCKED_READ.get(reason) if isinstance(reason, str) else None
    return None if sentence is None else sentence()


def names_no_cause(error: ScannerError) -> bool:
    """Whether a scanner failure leaves open what kept the card from being
    read. Not so where it says that there is no card to ask, that the card is
    gone, or names the block itself."""
    return _failed_link_read(error) and describe_block(getattr(error, "reason_id", None)) is None


def describe_for_panel(error: ScannerError, *, transient: bool) -> str:
    """The auto-scan panel's own sentence for one turn's outcome - never the
    raw `iw`/pkexec command or exit code `describe` above may include.

    `describe` is unchanged and stays exactly as it reads: it is right for
    the CLI and `/api/scan`, where the user has a Rescan button and the
    command that failed is diagnostic information worth keeping. In a
    session there is nothing to press and the scheduler already retries, so
    the panel needs its own voice, in two registers - and it never shows the
    internal error detail:

    - TRANSIENT (`transient=True`): what happened, and that the scheduler
      tries again next turn. No action is implied - there is nothing for the
      user to do.
    - STRUCTURAL (`transient=False`): the turn aborted the session, so here
      the user is the one who has to act. What to change, deliberately a
      different register from the transient one above.

    `transient` is passed in rather than re-derived here: which exceptions
    are transient is already decided once, where the SKIPPED/ABORT outcome
    itself is decided (`glimta.web.app._TRANSIENT_SCANNER_ERRORS`) - a second
    table in this module could only drift from that one.

    The exception's full `describe(error)` text (command, exit code
    included) still goes into session-meta.json's `skipped_turns` unchanged
    - this function only replaces what the *panel* shows.
    """
    if transient:
        sentence = _worded("panel_transient", error)
        if sentence is _NO_SENTENCE:
            # A busy radio, and anything else transient: one line, since
            # there is nothing more specific for a user to act on either way.
            return t("autoscan_error.scan_device_busy")
        return sentence
    sentence = _worded("panel_structural", error)
    if sentence is _NO_SENTENCE:
        # A structural failure nobody wrote a specific sentence for (a
        # generic failed command, a mock-only fixture mismatch reached
        # through auto-scan's own --mock path, or a reason no table has).
        # Honest and vague rather than the raw exception - which is still in
        # skipped_turns.
        return t("autoscan_error.structural_unknown")
    return sentence


def _known_route_reason(reason: object) -> bool:
    """Whether `reason` is one of the four NetworkManager reason codes
    this module has sentences for. The one place that question is
    answered: the error sentence and glimta-scan's note both ask here,
    and the layers above only call the functions below. Anything else -
    a reason another platform's scanner brings, an empty string, a value
    that is not a string at all - is not known, and is never compared
    with a set (a list or a dict would not hash)."""
    return isinstance(reason, str) and reason in ("no_nm", "unmanaged", "not_local", "refused")


def route_reason(reason: object, interface: str | None) -> str:
    """Why the requested route is not the one taken, one sentence per
    reason code (ScanRoute.reason, ScanRouteUnavailable.reason), the same
    on every surface: the error of --scan-via nm, and glimta-scan's note
    after an auto scan that went through pkexec. Each key spelled out so
    the locale test sees it - a key built from the reason would be
    invisible to it.

    The four NetworkManager codes have their own sentences. Any other
    value gets the neutral sentence, with the value in it as the scanner
    gave it: it names no program, since the scanner that gave it need not
    be NetworkManager's. None keeps the "refused" sentence it always had
    (this platform's scanner never raises with None)."""
    if reason is None:
        return t("error.scan_route_unavailable.refused")
    if not _known_route_reason(reason):
        return t("error.scan_route_unavailable.other", reason=reason)
    if reason == "no_nm":
        return t("error.scan_route_unavailable.no_nm")
    if reason == "unmanaged":
        return t("error.scan_route_unavailable.unmanaged", interface=interface)
    if reason == "not_local":
        return t("error.scan_route_unavailable.not_local")
    return t("error.scan_route_unavailable.refused")


def scan_route_note(reason: object, interface: str | None) -> str | None:
    """glimta-scan's note on stderr after a scan that went through, or None
    when there is nothing to say.

    No reason: the route taken is the one that was chosen, and there is no
    note. One of the four NetworkManager codes: the note says the scan did
    not go through NetworkManager, with the code's sentence after it. Any
    other value: a neutral note with the value in it, naming no program -
    the scanner that gave it need not be NetworkManager's."""
    if reason is None:
        return None
    if _known_route_reason(reason):
        return t("cli.warn.scan_route", why=route_reason(reason, interface))
    return t("cli.warn.scan_route_other", reason=reason)


def scan_text_note(read_text: bool) -> str | None:
    """glimta-scan's note on stderr after a scan whose results could not be
    read from the kernel and were read from iw's text
    (Scanner.last_scan_read_text), or None when there is nothing to say."""
    return t("cli.warn.scan_read_text") if read_text else None


#: A failed grant or revoke: the failure's id -> its sentence, from the
#: failure's plain values.
_AUTHORIZE_FAILURE: dict[str, _Sentence] = {
    "refused": lambda p: t("cli.authorize.error.refused"),
    "helper_missing": lambda p: t("cli.authorize.error.helper_missing", path=p["path"]),
    "no_pkexec_uid": lambda p: t("cli.authorize.error.no_pkexec_uid"),
    "unknown_uid": lambda p: t("cli.authorize.error.unknown_uid"),
    "other": lambda p: t("cli.authorize.error.other", detail=p["detail"]),
}


def describe_authorize_failure(reason_id: str,
                               reason_params: Mapping[str, object] | None = None) -> str:
    """The sentence for a failed `grant` or `revoke` - used by both
    `glimta-scan-authorize` and `POST /api/authorize`, the same one-formatter
    rule `describe` above follows for scanning.

    Worded from the failure's id and its plain values only, as a scanner
    error is: this module reads no failure class. An id the table does not
    have, or a row whose value is not given, gets the "other" sentence with
    the id as its detail."""
    row = _AUTHORIZE_FAILURE.get(reason_id) if isinstance(reason_id, str) else None
    if row is not None:
        try:
            return row(_Params(reason_params or {}))
        except _MissingParameter as missing:
            log.warning("authorisation failure %s has no parameter %s for its sentence; "
                        "the fallback is shown", reason_id, missing.name)
    return t("cli.authorize.error.other", detail=reason_id)
