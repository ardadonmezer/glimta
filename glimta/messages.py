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
"""

from __future__ import annotations

from glimta.i18n import t
from glimta.core import authorize
from glimta.core.scanner import errors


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
        if ssid is None:
            state = t("error.interface_idle")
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
            name=name.ljust(name_width), addr=addr.ljust(addr_width), state=state
        ).rstrip()
        for name, addr, state in rows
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

    parts = []
    if rate.mbps is not None:
        parts.append(t("bitrate.mbps", mbps=f"{rate.mbps:g}"))
    if rate.mcs is not None:
        parts.append(t("bitrate.mcs", mcs=rate.mcs))
    if rate.width_mhz is not None:
        parts.append(t("bitrate.width", width=rate.width_mhz))
    if rate.nss is not None:
        parts.append(t("bitrate.nss", nss=rate.nss))
    # short_gi is True or None, never False: absence is not evidence of a long
    # guard interval, so nothing is said when it is unknown.
    if rate.short_gi:
        parts.append(t("bitrate.short_gi"))

    if parts:
        return " ".join(parts)
    return rate.raw or None


def _iw_detail(error: errors.IwFailed) -> str:
    """What iw said, or the exit code when it said nothing."""
    if error.detail:
        return error.detail
    return t("error.iw_exit_code", code=error.exit_code_from_iw)


def _seconds(value: float) -> str:
    """A duration without a trailing ".0" - 120 rather than 120.0."""
    return f"{value:g}"


def describe(error: errors.ScannerError) -> str:
    """The sentence a user should read for this failure.

    Ordered from the most specific subclass to the least, since
    ScanNotAuthorised is an IwFailed and the candidate errors share a base.
    """
    if isinstance(error, errors.AmbiguousInterface):
        return t("error.ambiguous_interface", 
            listing=describe_interfaces(error.interfaces)
        )
    if isinstance(error, errors.AmbiguousLinkInterface):
        return t("error.ambiguous_link_interface", 
            listing=describe_interfaces(error.interfaces)
        )
    if isinstance(error, errors.UnknownInterface):
        listed = (
            ", ".join(error.available)
            if error.available
            else t("error.no_interfaces_available")
        )
        return t("error.unknown_interface", 
            requested=error.requested, available=listed
        )
    if isinstance(error, errors.FixtureInterfaceMismatch):
        return t("error.fixture_interface_mismatch", 
            requested=error.requested, recorded=error.recorded
        )
    if isinstance(error, errors.NoWirelessHardware):
        return f"{error.detail}\n{t('error.mock_hint')}"
    if isinstance(error, errors.NoScanInterface):
        return t("error.no_scan_interface", hint=t("error.mock_hint"))
    if isinstance(error, errors.NoLinkInterface):
        return t("error.no_link_interface", hint=t("error.mock_hint"))
    if isinstance(error, errors.NoInterfaceFound):
        return t("error.no_interface_found")
    if isinstance(error, errors.FixtureUnreadable):
        return t("error.fixture_unreadable", 
            path=error.path, reason=error.reason
        )
    if isinstance(error, errors.IwNotFound):
        return t("error.iw_not_found", iw_path=error.iw_path)
    if isinstance(error, errors.HelperNotFound):
        return t("error.helper_not_found", helper_path=error.helper_path)
    if isinstance(error, errors.ScanTimedOut):
        # The fact (with the command) and the hint are two keys, joined here,
        # so the web can keep the hint and replace the fact with its own
        # command-free one (describe_for_web). The CLI reads as before.
        return f"{_diagnostic(error)} {t('error.scan_timed_out_hint')}"
    if isinstance(error, errors.ScanDeviceBusy):
        # iw's own words first, ours after - composed here rather than in the
        # locale, so the sentence exists once and the web can show it alone.
        return f"{_diagnostic(error)}\n{t('error.scan_device_busy')}"
    if isinstance(error, errors.ScanRadioOff):
        # iw's words first, ours after - the ScanDeviceBusy shape. The radio
        # sentence replaces "the card is down": rfkill said why it is down.
        return f"{_diagnostic(error)}\n{_radio_off(error)}"
    if isinstance(error, errors.ScanNotAuthorised):
        # Two sentences, not one with a branch inside it: "the prompt was
        # dismissed" and "we ran iw without the privilege" send the reader to
        # different places. Both keys are spelled out so the locale test can see
        # them - a key built from error.refused_by would be invisible to it.
        if error.refused_by == "polkit":
            return f"{_diagnostic(error)}\n{t('error.scan_not_authorised.polkit')}"
        return f"{_diagnostic(error)}\n{t('error.scan_not_authorised.iw')}"
    if isinstance(error, errors.IwFailed):
        return _diagnostic(error)
    # An error type nobody wrote a sentence for. The developer view is a poor
    # message but an honest one, and it names the class so the gap is findable.
    return str(error)


def _radio_off(error: errors.ScanRadioOff) -> str:
    """One sentence per switch, the same on every surface. Both keys spelled
    out so the locale test sees them."""
    if error.switch == "hard":
        return t("error.scan_radio_off_hard")
    return t("error.scan_radio_off_soft")


def _diagnostic(error: errors.ScannerError) -> str | None:
    """The raw fact behind a scan failure: the command that ran and what it
    said (or how long it ran). Evidence for a bug report, not a sentence
    that tells anyone what to do - `describe` puts it first on a terminal,
    `diagnostic_for_web` hands it to the page as a secondary line."""
    if isinstance(error, errors.ScanTimedOut):
        return t("error.scan_timed_out",
            command=error.command, timeout=_seconds(error.timeout_s)
        )
    if isinstance(error, errors.IwFailed):
        return t("error.iw_failed",
            command=error.command, detail=_iw_detail(error)
        )
    return None


def describe_for_web(error: errors.ScannerError) -> str:
    """The sentence the web page shows for this failure - the PRIMARY text,
    which says what happened and what to do, and never the raw command,
    the exit code or a CLI flag.

    `describe` is the CLI's voice and stays exactly as it reads: on a
    terminal the failed command is the first thing worth seeing and a flag
    like --interface or --fixture is the right remedy. In a browser neither
    holds - the page has a menu where the CLI has a flag, and a
    quoted `pkexec ...` line tells nobody what to do - so:

    - the flag-carrying sentences that have a web remedy get their own
      wording (fixture mismatch, no interface at all, a refusal from iw);
    - the sentences `describe` prefixes with the command (busy, refused,
      timed out, any other iw failure) are shown WITHOUT it - the command
      travels separately, via `diagnostic_for_web`;
    - ENETDOWN (ScanInterfaceDown, measured 2026-09-17) names the card
      that is down and points at the picker.

    Everything else falls through to `describe` unchanged. The sentences
    that still name a flag on the web (fixture_unreadable, helper_not_found,
    the mock hints) are listed in tests/test_messages.py as what remains,
    not hidden here.
    """
    if isinstance(error, errors.FixtureInterfaceMismatch):
        return t("error.fixture_interface_mismatch_web",
            requested=error.requested, recorded=error.recorded
        )
    if isinstance(error, errors.NoInterfaceFound):
        return t("error.no_interface_found_web")
    if isinstance(error, errors.ScanTimedOut):
        return (
            f"{t('error.scan_timed_out_web', timeout=_seconds(error.timeout_s))} "
            f"{t('error.scan_timed_out_hint')}"
        )
    if isinstance(error, errors.ScanRadioOff):
        return _radio_off(error)
    if isinstance(error, errors.ScanInterfaceDown) and error.interface is not None:
        return t("error.scan_interface_down", interface=error.interface)
    if isinstance(error, errors.ScanDeviceBusy):
        return t("error.scan_device_busy")
    if isinstance(error, errors.ScanNotAuthorised):
        if error.refused_by == "polkit":
            return t("error.scan_not_authorised.polkit")
        return t("error.scan_not_authorised.iw_web")
    if isinstance(error, errors.IwFailed):
        # Any other iw failure - an errno nobody has measured. Honest and
        # vague; iw's own words are one line down, via diagnostic_for_web.
        return t("error.scan_failed_web")
    return describe(error)


def diagnostic_for_web(error: errors.ScannerError) -> str | None:
    """What the page shows UNDER the sentence, dim: the command that ran and
    what it said, exactly as `describe` would have opened with on a
    terminal. None for failures that have no command behind them (an
    interface problem, an unreadable fixture) - the page then shows nothing
    there."""
    return _diagnostic(error)


def describe_for_panel(error: errors.ScannerError, *, transient: bool) -> str:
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
        if isinstance(error, errors.ScanTimedOut):
            return t("autoscan_error.scan_timed_out")
        # ScanDeviceBusy, and anything else transient: one line, since there
        # is nothing more specific for a user to act on either way.
        return t("autoscan_error.scan_device_busy")
    if isinstance(error, errors.UnknownInterface):
        return t("autoscan_error.unknown_interface", requested=error.requested)
    if isinstance(error, errors.ScanNotAuthorised):
        if error.refused_by == "polkit":
            return t("autoscan_error.scan_not_authorised.polkit")
        return t("autoscan_error.scan_not_authorised.iw")
    if isinstance(error, errors.HelperNotFound):
        return t("autoscan_error.helper_not_found")
    if isinstance(error, errors.IwNotFound):
        return t("autoscan_error.iw_not_found")
    if isinstance(error, errors.NoWirelessHardware):
        return t("autoscan_error.no_wireless_hardware")
    if isinstance(error, errors.ScanRadioOff):
        # Structural like the card-down case below: the session is over, and
        # the remedy (turn WiFi on) is the user's.
        return _radio_off(error)
    if isinstance(error, errors.ScanInterfaceDown) and error.interface is not None:
        # The same sentence the Live page shows for ENETDOWN: it
        # names the card and points at the picker, which the panel's page
        # has in its header too. Structural: the session is over either way.
        return t("error.scan_interface_down", interface=error.interface)
    # A structural failure nobody wrote a specific sentence for (a generic
    # IwFailed, a mock-only fixture mismatch reached through auto-scan's own
    # --mock path, or a future ScannerError subclass). Honest and vague
    # rather than the raw exception - which is still in skipped_turns.
    return t("autoscan_error.structural_unknown")


def describe_authorize_failure(error: authorize.AuthorizeCommandFailed) -> str:
    """The sentence for a failed `grant` or `revoke` - used by both
    `glimta-scan-authorize` and `POST /api/authorize`, the same one-formatter
    rule `describe` above follows for scanning."""
    # A prompt left open past PKEXEC_TIMEOUT_S was not completed: the
    # "refused or cancelled" sentence, the nearest one there is.
    if error.timed_out:
        return t("cli.authorize.error.refused")
    if error.exit_code is None:
        return t("cli.authorize.error.helper_missing", path=authorize.HELPER_PATH)
    if error.exit_code in (126, 127):
        return t("cli.authorize.error.refused")
    if error.exit_code == authorize.EXIT_NO_PKEXEC_UID:
        return t("cli.authorize.error.no_pkexec_uid")
    if error.exit_code == authorize.EXIT_UNKNOWN_UID:
        return t("cli.authorize.error.unknown_uid")
    return t("cli.authorize.error.other", detail=error.detail or str(error.exit_code))
