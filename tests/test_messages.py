"""Every scanner error, and the sentence it becomes.

Eight of these error types were constructed by no test at all: the wording was
verified once, by hand, against the code it had just been moved out of. This
file is what stops it drifting - the messages are user-facing text, and the
only thing holding them still was that nobody had touched them yet.

Each expected string is written out in full rather than assembled from
`strings.py`. A test that formats the same template as the code cannot tell
whether the template is right; it can only tell that two copies of it agree.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta import messages
from glimta.core.scanner import errors
from glimta.core.models.interface import WirelessInterface


def iface(name, addr=None, ssid=None, channel=None):
    return WirelessInterface(name=name, addr=addr, ssid=ssid, channel=channel, type="managed")


# --- the interface choices --------------------------------------------------


def test_ambiguous_interface_lists_the_candidates():
    error = errors.AmbiguousInterface([
        iface("wlx025a563e91c4", "02:5a:56:3e:91:c4"),
        iface("wlp7s0", "74:e5:0b:6c:cd:a8", ssid="bvj", channel=6),
    ])
    assert messages.describe(error) == (
        "More than one wireless interface is present:\n"
        "  wlx025a563e91c4  02:5a:56:3e:91:c4  not connected\n"
        '  wlp7s0           74:e5:0b:6c:cd:a8  connected to "bvj" (channel 6)\n'
        "Use --interface to say which one to scan. The connected one is not "
        "necessarily the one that sees the most."
    )


def test_ambiguous_link_interface_names_both_connections():
    error = errors.AmbiguousLinkInterface([
        iface("wlx025a563e91c4", "02:5a:56:3e:91:c4", ssid="xajglgv", channel=36),
        iface("wlp7s0", "74:e5:0b:6c:cd:a8", ssid="bvj", channel=6),
    ])
    assert messages.describe(error) == (
        "More than one interface is connected:\n"
        '  wlx025a563e91c4  02:5a:56:3e:91:c4  connected to "xajglgv" (channel 36)\n'
        '  wlp7s0           74:e5:0b:6c:cd:a8  connected to "bvj" (channel 6)\n'
        "Use --link-interface to say which connection to show."
    )


def test_a_connected_interface_without_a_channel_says_only_what_it_knows():
    """The channel is optional in the listing, and its absence is silent rather
    than a dangling "(channel None)"."""
    error = errors.AmbiguousInterface([iface("wlan0", "aa:bb", ssid="bvj")])
    assert messages.describe(error) == (
        "More than one wireless interface is present:\n"
        '  wlan0  aa:bb  connected to "bvj"\n'
        "Use --interface to say which one to scan. The connected one is not "
        "necessarily the one that sees the most."
    )


def test_bare_names_produce_a_usable_message():
    """A caller holding only names claims nothing about connectedness.

    The wide gap is the empty MAC column: the separators around it collapse
    into one run of spaces rather than the column disappearing. Ugly enough to
    be worth pinning, and not worth special-casing - this path exists for
    callers that have names and nothing else.
    """
    error = errors.AmbiguousInterface(["wlan0", "wlan1"])
    assert messages.describe(error) == (
        "More than one wireless interface is present:\n"
        "  wlan0    not connected\n"
        "  wlan1    not connected\n"
        "Use --interface to say which one to scan. The connected one is not "
        "necessarily the one that sees the most."
    )


def test_unknown_interface():
    error = errors.UnknownInterface("wlan9", ["wlan0", "wlan1"])
    assert messages.describe(error) == (
        "No such interface: wlan9. Available interfaces: wlan0, wlan1"
    )


def test_unknown_interface_with_nothing_available():
    """"(none)" rather than an empty space, so the sentence still reads."""
    error = errors.UnknownInterface("wlan9", [])
    assert messages.describe(error) == (
        "No such interface: wlan9. Available interfaces: (none)"
    )


def test_no_interface_found():
    assert messages.describe(errors.NoInterfaceFound()) == (
        "No wireless interface found. To run against a recorded fixture "
        "instead: glimta-scan --mock --fixture <path>"
    )


def test_no_interface_found_names_the_option_that_fixes_it():
    """With no wireless interface, a recorded fixture is the way to run at
    all. The exact sentence will be rewritten and translated; that it names
    `--fixture` is the part that has to survive."""
    assert "--fixture" in messages.describe(errors.NoInterfaceFound())


def test_no_scan_interface_and_no_link_interface_differ():
    """Two different questions - which one to scan, which one to ask about a
    connection - and two different sentences."""
    assert messages.describe(errors.NoScanInterface()) == (
        "Could not determine which interface to scan. No wireless hardware is "
        "visible on this machine. To run against a recorded fixture instead: "
        "glimta-scan --mock --fixture <path>"
    )
    assert messages.describe(errors.NoLinkInterface()) == (
        "Could not determine which interface to query. No wireless hardware is "
        "visible on this machine. To run against a recorded fixture instead: "
        "glimta-scan --mock --fixture <path>"
    )


def test_no_wireless_hardware_quotes_iw_verbatim():
    """iw's own words are evidence about the machine; we add the way out."""
    assert messages.describe(errors.NoWirelessHardware("nl80211 not found.")) == (
        "nl80211 not found.\n"
        "No wireless hardware is visible on this machine. "
        "To run against a recorded fixture instead: glimta-scan --mock --fixture <path>"
    )


def test_fixture_interface_mismatch():
    error = errors.FixtureInterfaceMismatch("wlp7s0", "wlx025a563e91c4")
    assert messages.describe(error) == (
        "The fixture was recorded on wlx025a563e91c4, which does not match "
        "--interface wlp7s0. In mock mode the interface comes from the fixture; "
        "to use a different one, pass a fixture recorded on that interface with "
        "--fixture."
    )


# --- the command itself -----------------------------------------------------


def test_fixture_unreadable():
    # The path as the platform spells it: /no/such/file.txt on Linux.
    path = Path("/no/such/file.txt")
    error = errors.FixtureUnreadable(path, "No such file or directory")
    assert messages.describe(error) == (
        f"Could not read fixture: {path} (No such file or directory)."
    )


def test_fixture_unreadable_names_the_file_and_the_reason():
    """Beside the exact-text test above, and outliving it. An installed
    package carries the five default recordings
    (glimta/core/scanner/mock_fixtures/), so this error now comes only from a
    file the reader named with --fixture or --link-fixture: what must survive
    every rewrite is which file and why, not advice about installed packages."""
    path = Path("/srv/recordings/x.txt")
    text = messages.describe(errors.FixtureUnreadable(path, "No such file"))
    assert str(path) in text and "No such file" in text
    assert "installed package" not in text


def test_iw_not_found():
    assert messages.describe(errors.IwNotFound("iw")) == (
        "`iw` not found. iw must be installed (apt install iw)."
    )


def test_iw_failed_quotes_the_command_and_what_it_said():
    error = errors.IwFailed("iw dev", "command failed: No such device (-19)", 234)
    assert messages.describe(error) == (
        "`iw dev` failed: command failed: No such device (-19)"
    )


def test_a_silent_failure_falls_back_to_the_exit_code():
    """The branch that had never run: iw printed nothing, so the only fact left
    is the code it exited with. Saying "failed: " and stopping would be worse
    than saying which code."""
    error = errors.IwFailed("iw dev", detail=None, exit_code_from_iw=234)
    assert messages.describe(error) == "`iw dev` failed: exit code 234"


def test_a_refusal_from_iw_wraps_the_failure_it_came_from():
    error = errors.ScanNotAuthorised(
        "iw dev wlan0 scan", "command failed: Operation not permitted (-1)", 1
    )
    described = messages.describe(error)
    assert described.startswith(
        "`iw dev wlan0 scan` failed: command failed: Operation not permitted (-1)\n"
    )
    assert "without the privilege it needs" in described


def test_a_refusal_from_polkit_reads_differently():
    """The whole reason refused_by exists. Telling someone who just dismissed a
    prompt that iw lacks privilege would send them to the wrong place."""
    error = errors.ScanNotAuthorised(
        "pkexec glimta-scan-helper wlan0", refused_by="polkit"
    )
    described = messages.describe(error)
    assert "dismissed" in described
    assert "privilege it needs" not in described


def test_neither_refusal_recommends_sudo():
    """What the rename is for. Until v1.3 this message said
    "Scanning requires root: sudo glimta-scan" - advice that stopped being
    true the moment polkit became the way in."""
    for refused_by in ("iw", "polkit"):
        error = errors.ScanNotAuthorised("cmd", refused_by=refused_by)
        assert "sudo glimta-scan" not in messages.describe(error)


def test_a_refusal_is_a_scan_failure_not_an_interface_one():
    """Exit code 3 SURVIVED the rename: the meaning of the class changed, the
    CLI contract did not, and scripts read the number."""
    assert errors.ScanNotAuthorised("x").exit_code == 3
    assert isinstance(errors.ScanNotAuthorised("x"), errors.IwFailed)


def test_the_old_name_is_gone_rather_than_aliased():
    """No compatibility alias. Nothing outside this repository consumes these
    names, and an alias nobody uses is a claim that somebody does."""
    assert not hasattr(errors, "ScanNeedsRoot")


def test_a_timeout_says_how_long_it_waited_and_what_to_do():
    error = errors.ScanTimedOut("pkexec glimta-scan-helper wlan0", 120)
    described = messages.describe(error)
    assert "120s" in described
    # Not "120.0s": the number is read by a person.
    assert "120.0" not in described
    assert "prompt" in described


def test_a_missing_helper_names_the_path_it_looked_for():
    error = errors.HelperNotFound("/usr/libexec/glimta-scan-helper")
    assert "/usr/libexec/glimta-scan-helper" in messages.describe(error)


def test_a_busy_radio_says_the_next_attempt_may_work():
    """The one scan failure that is expected to fix itself, so the sentence says
    so. Same wrapping as the root message: iw's own words first, ours after."""
    error = errors.ScanDeviceBusy(
        "iw dev wlan0 scan", "command failed: Device or resource busy (-16)", 240
    )
    assert messages.describe(error) == (
        "`iw dev wlan0 scan` failed: command failed: Device or resource busy (-16)\n"
        "The radio was busy - another program may be scanning. "
        "Trying again usually works."
    )


def test_a_busy_radio_is_not_told_to_use_sudo():
    """The reason the two were split. The old message sent the user after root
    privileges for a failure that root does not fix."""
    error = errors.ScanDeviceBusy("iw dev wlan0 scan", "Device or resource busy", 240)
    assert "sudo" not in messages.describe(error)


# --- exit codes: the CLI contract ------------------------------------------


@pytest.mark.parametrize("error, code", [
    (errors.NoInterfaceFound(), 2),
    (errors.NoScanInterface(), 2),
    (errors.NoLinkInterface(), 2),
    (errors.NoWirelessHardware("x"), 2),
    (errors.AmbiguousInterface(["a", "b"]), 2),
    (errors.AmbiguousLinkInterface(["a", "b"]), 2),
    (errors.LinkInterfaceUnread(), 2),
    (errors.UnknownInterface("a", []), 2),
    (errors.FixtureInterfaceMismatch("a", "b"), 2),
    (errors.ScanFailed(), 3),
    (errors.FixtureUnreadable("p", "r"), 3),
    (errors.IwNotFound("iw"), 3),
    (errors.IwFailed("iw dev"), 3),
    (errors.ScanNotAuthorised("iw dev"), 3),
    (errors.HelperNotFound("/usr/libexec/glimta-scan-helper"), 3),
    # 4 is its own code because its remedy is "wait", not "get permission".
    (errors.ScanDeviceBusy("iw dev"), 4),
    # 5 because its remedy is neither: somebody has to answer a prompt.
    (errors.ScanTimedOut("iw dev", 120), 5),
])
def test_exit_codes(error, code):
    """2 is an interface problem, 3 is a scan problem, 4 is a scan problem that
    is expected to clear on its own, and 5 is one that is waiting for a person -
    documented in the README and relied on by the web layer, which passes
    exit_code through in its 503."""
    assert error.exit_code == code


# --- errors carry data, not prose ------------------------------------------


def test_errors_do_not_produce_user_facing_text():
    """str() is a developer's view. If a sentence appears here, wording has
    crept back into core and translation breaks again."""
    error = errors.AmbiguousInterface(["wlan0", "wlan1"])
    assert str(error) == "AmbiguousInterface(candidates=['wlan0', 'wlan1'])"

    unknown = errors.UnknownInterface("wlan9", ["wlan0"])
    assert str(unknown) == "UnknownInterface(requested='wlan9', available=['wlan0'])"


def test_an_error_type_with_no_sentence_still_says_something():
    """A new error nobody wrote wording for gets the general sentence, not
    the developer view and not an empty string."""
    class Novel(errors.ScannerError):
        fields = ("thing",)

        def __init__(self):
            self.thing = 42
            super().__init__()

    assert messages.describe(Novel()) == messages.describe_for_web(Novel()) == "WiFi could not be read. Try again."


# --- the auto-scan panel's own wording (describe_for_panel) ----------------
#
# Two registers: TRANSIENT
# says what happened and that the scheduler retries, no action implied;
# STRUCTURAL - these abort the session - says what the user must change.
# Neither may quote the raw scan command or an exit code the way `describe`
# does for the same exceptions; that stays in session-meta.json only.


def test_transient_panel_wording_never_quotes_the_command():
    busy = errors.ScanDeviceBusy(
        "pkexec /usr/libexec/glimta-scan-helper wlp2s0",
        "Device or resource busy", 4,
    )
    assert messages.describe_for_panel(busy, transient=True) == (
        "This turn was skipped because the radio was busy. The scheduler "
        "will try again at the next interval."
    )
    timeout = errors.ScanTimedOut("pkexec /usr/libexec/glimta-scan-helper wlp2s0", 90.0)
    assert messages.describe_for_panel(timeout, transient=True) == (
        "This turn was skipped because the previous attempt did not finish "
        "in time. The scheduler will try again at the next interval."
    )
    for error in (busy, timeout):
        panel = messages.describe_for_panel(error, transient=True)
        assert "pkexec" not in panel
        assert "-16" not in panel and "90" not in panel


def test_structural_panel_wording_says_what_to_change():
    vanished = errors.UnknownInterface("wlp2s0", [])
    assert messages.describe_for_panel(vanished, transient=False) == (
        "Auto-scan stopped: the interface wlp2s0 is no longer available. "
        "Pick one that exists and start auto-scan again."
    )

    polkit_refused = errors.ScanNotAuthorised(
        "pkexec /usr/libexec/glimta-scan-helper wlp2s0", "Not authorized", 126,
        refused_by="polkit",
    )
    assert messages.describe_for_panel(polkit_refused, transient=False) == (
        "Auto-scan stopped: the authorisation prompt was refused or "
        "dismissed. Start auto-scan again and approve it."
    )
    assert "pkexec" not in messages.describe_for_panel(polkit_refused, transient=False)

    iw_refused = errors.ScanNotAuthorised(
        "iw dev wlp2s0 scan", "Operation not permitted", 1, refused_by="iw",
    )
    assert messages.describe_for_panel(iw_refused, transient=False) == (
        "Auto-scan stopped: scanning was refused without the privilege it "
        "needs. Reinstall the scan helper, or start with direct access "
        "instead of polkit."
    )

    assert messages.describe_for_panel(
        errors.HelperNotFound("/usr/libexec/glimta-scan-helper"), transient=False
    ) == (
        "Auto-scan stopped: the privileged scan helper is not installed. "
        "Reinstall Glimta's packaging."
    )
    assert messages.describe_for_panel(errors.IwNotFound("/usr/sbin/iw"), transient=False) == (
        "Auto-scan stopped: iw is not installed. Install it, then start "
        "auto-scan again."
    )
    assert messages.describe_for_panel(
        errors.NoWirelessHardware("nl80211 not found"), transient=False
    ) == "Auto-scan stopped: no wireless hardware is visible on this machine."


def test_structural_panel_wording_names_the_card_that_is_down():
    """ENETDOWN in the auto-scan panel: the same sentence the Live
    page shows, not the vague structural fallback - and never the command."""
    down = errors.ScanInterfaceDown(
        "pkexec /usr/libexec/glimta-scan-helper wlp2s0",
        "command failed: Network is down (-100)", 3, interface="wlp2s0",
    )
    panel = messages.describe_for_panel(down, transient=False)
    assert panel == "wlp2s0 is down. Pick another card, or bring the adapter up and try again."
    for forbidden in ("IwFailed(", "command=", "pkexec", "Traceback"):
        assert forbidden not in panel
    # without a name there is nothing to point at: the honest fallback
    nameless = errors.ScanInterfaceDown("pkexec x", "Network is down", 3)
    assert messages.describe_for_panel(nameless, transient=False) == (
        messages.describe_for_panel(errors.IwFailed("pkexec x", "x", 3), transient=False)
    )


def test_structural_panel_wording_falls_back_for_an_uncovered_class():
    """A ScannerError describe_for_panel has no specific sentence for degrades
    to an honest, vague structural sentence - never the raw exception."""
    plain = errors.IwFailed("iw dev wlp2s0 scan", "something iw said", 1)
    panel = messages.describe_for_panel(plain, transient=False)
    assert panel == (
        "Auto-scan stopped because of a scanner problem it can't retry "
        "past. Check the connection and the hardware, then start it again."
    )
    assert "iw dev wlp2s0 scan" not in panel


# --- bitrates ---------------------------------------------------------------
#
# Reading `raw` alone looked equivalent while iw was the only scanner. It fails
# in both directions: a platform that returns numbers and no line would show a
# known rate as unknown, and an iw build whose wording we do not recognise would
# leave `raw` full and the fields empty.


def rate(**fields):
    from glimta.core.models.link import Bitrate

    return Bitrate(**fields)


def test_a_bitrate_is_built_from_what_was_parsed():
    assert messages.bitrate(rate(mbps=866.7, mcs=9, width_mhz=80, nss=2, short_gi=True)) == (
        "866.7 MBit/s MCS 9 80 MHz NSS 2 short GI"
    )


def test_a_rate_with_no_line_to_quote_is_still_shown():
    """The Windows case: numbers, no text. Previously this rendered as "-"."""
    assert messages.bitrate(rate(mbps=866.7)) == "866.7 MBit/s"


def test_missing_detail_is_simply_absent():
    assert messages.bitrate(rate(mbps=115.6, mcs=13, short_gi=True)) == (
        "115.6 MBit/s MCS 13 short GI"
    )
    assert messages.bitrate(rate(mbps=1.0)) == "1 MBit/s"


def test_short_gi_is_only_mentioned_when_it_is_known():
    """None means "iw did not say", not "long GI" - so nothing is said."""
    assert "GI" not in messages.bitrate(rate(mbps=54.0, mcs=4))


def test_an_unrecognised_line_falls_back_to_itself():
    """Nothing parsed but a line exists: show the line rather than a dash. A
    future iw wording would land here."""
    assert messages.bitrate(rate(raw="999 Gbit/s in some new notation")) == (
        "999 Gbit/s in some new notation"
    )


def test_nothing_known_is_nothing_claimed():
    assert messages.bitrate(rate()) is None
    assert messages.bitrate(None) is None


def test_the_cli_cell_matches_the_recording():
    """End to end on the real capture: composed, and equal to what iw printed."""
    from pathlib import Path

    from glimta import cli
    from glimta.core.scanner.link_parser import parse_link

    fixtures = Path(__file__).resolve().parents[1] / "fixtures"
    link = parse_link((fixtures / "intel-link-legacy-tx.txt").read_text(encoding="utf-8"))
    assert cli._bitrate_cell(link.rx) == "115.6 MBit/s MCS 13 short GI"
    assert link.rx.raw == "115.6 MBit/s MCS 13 short GI"


def test_the_page_composes_the_rate_and_keeps_the_line_as_a_tooltip():
    from glimta.web.app import INDEX_HTML

    script = INDEX_HTML.read_text(encoding="utf-8")
    assert "describeBitrate(link.rx), bitrateHint(link.rx)" in script and "return [rate.raw, " in script
    assert "[L.rxBitrate, link.rx.raw]" not in script


# --- the web's own voice: no CLI flag reaches a browser ---------------------


def test_the_web_wording_for_a_fixture_mismatch_names_no_flag():
    """The CLI's sentence says --interface and --fixture, which is right on
    a terminal. The page has a menu instead, so it gets its own wording -
    same facts (both card names), no flag - while `describe` is untouched."""
    error = errors.FixtureInterfaceMismatch("wlp7s0", "wlx025a563e91c4")
    web = messages.describe_for_web(error)
    assert "--" not in web
    assert "wlp7s0" in web and "wlx025a563e91c4" in web
    assert "--interface wlp7s0" in messages.describe(error)  # the CLI keeps its flag


def test_describe_for_web_falls_through_to_describe_for_everything_else():
    """The sentences with no command in them and no flag to replace: the
    web reads them exactly as the CLI does."""
    for error in (
        errors.AmbiguousInterface(["a", "b"]),
        errors.UnknownInterface("a", ["b"]),
        errors.IwNotFound("/usr/sbin/iw"),
        errors.HelperNotFound("/usr/libexec/glimta-scan-helper"),
    ):
        assert messages.describe_for_web(error) == messages.describe(error)


def test_no_interface_found_on_the_web_names_no_flag():
    """The CLI keeps telling a terminal user about --mock --fixture (the
    intent test above pins it); a browser has no place to type it."""
    error = errors.NoInterfaceFound()
    web = messages.describe_for_web(error)
    assert "--" not in web and "glimta-scan" not in web
    assert web == (
        "No wireless interface was found on this machine. Connect a wireless "
        "adapter, then scan again."
    )
    assert "--fixture" in messages.describe(error)  # the CLI keeps its flag


def test_a_refusal_from_iw_on_the_web_names_no_flag():
    """Same split for --scan-via=direct: the CLI sentence is untouched, the
    web says the same remedy in words a menu user can act on."""
    error = errors.ScanNotAuthorised(
        "iw dev wlan0 scan", "command failed: Operation not permitted (-1)", 1
    )
    web = messages.describe_for_web(error)
    assert "--" not in web
    assert "iw dev wlan0 scan" not in web
    assert "without the privilege it needs" in web
    assert "--scan-via=direct" in messages.describe(error)  # the CLI keeps its flag


# --- the web's own voice, second half: no command, no exit
# code as the PRIMARY text. Measured 2026-09-17 on the AX210 after a firmware
# crash: the page showed "`pkexec /usr/libexec/glimta-scan-helper wlp2s0`
# failed: command failed: Network is down (-100)" and "last scan exit code: 3",
# which says what ran and not what to do. The command still travels, as
# diagnostic_for_web, for the page's dim line under the sentence.

_COMMAND = "pkexec /usr/libexec/glimta-scan-helper wlp2s0"


def _command_bearing_failures():
    return [
        errors.IwFailed(_COMMAND, "command failed: No such device (-19)", 3),
        errors.IwFailed(_COMMAND, detail=None, exit_code_from_iw=3),
        errors.ScanDeviceBusy(_COMMAND, "command failed: Device or resource busy (-16)", 3),
        errors.ScanNotAuthorised(_COMMAND, "Operation not permitted", 3, refused_by="iw"),
        errors.ScanNotAuthorised(_COMMAND, "Not authorized", 126, refused_by="polkit"),
        errors.ScanTimedOut(_COMMAND, 120),
        errors.ScanInterfaceDown(_COMMAND, "command failed: Network is down (-100)", 3,
                                 interface="wlp2s0"),
    ]


@pytest.mark.parametrize(
    "error", _command_bearing_failures(), ids=lambda e: type(e).__name__ + str(getattr(e, "refused_by", "") or "")
)
def test_the_web_sentence_never_opens_with_the_command(error):
    web = messages.describe_for_web(error)
    assert _COMMAND not in web and "pkexec" not in web
    assert "exit code" not in web
    assert web.strip() == web and "\n" not in web  # one sentence, no quoted line above it
    # The command is not lost: it is the diagnostic, exactly as the CLI's
    # sentence opens.
    diagnostic = messages.diagnostic_for_web(error)
    assert diagnostic is not None and _COMMAND in diagnostic
    assert messages.describe(error).startswith(diagnostic)


def test_the_cli_sentences_are_unchanged_by_the_split():
    """The locale now holds the sentence without the command and `describe`
    joins the two - so the exact CLI text is pinned here, character for
    character, against the wording that predates the split."""
    busy = errors.ScanDeviceBusy(_COMMAND, "command failed: Device or resource busy (-16)", 3)
    assert messages.describe(busy) == (
        "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed: "
        "Device or resource busy (-16)\n"
        "The radio was busy - another program may be scanning. Trying again "
        "usually works."
    )
    refused = errors.ScanNotAuthorised(_COMMAND, "Not authorized", 126, refused_by="polkit")
    assert messages.describe(refused) == (
        "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: Not authorized\n"
        "Scanning was not authorised - the request was denied, or the prompt "
        "was dismissed. Try again and approve it."
    )
    timed_out = errors.ScanTimedOut(_COMMAND, 120)
    assert messages.describe(timed_out) == (
        "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` was still running after "
        "120s and was stopped. If an authorisation prompt is open, answer it and "
        "scan again."
    )


def test_a_timeout_on_the_web_keeps_the_hint_and_drops_the_command():
    web = messages.describe_for_web(errors.ScanTimedOut(_COMMAND, 120))
    assert web == (
        "The scan had not finished after 120s. If an "
        "authorisation prompt is open, answer it and scan again."
    )


def test_an_interface_that_is_down_is_named_and_pointed_at_the_picker():
    """ENETDOWN, the one errno measured (2026-09-17): the sentence names the
    card so a two-card user knows which one, and the remedy is the menu."""
    error = errors.ScanInterfaceDown(
        _COMMAND, "command failed: Network is down (-100)", 3, interface="wlp2s0"
    )
    assert messages.describe_for_web(error) == (
        "wlp2s0 is down. Pick another card, or bring the adapter up and "
        "try again."
    )
    # The CLI reads exactly what it read before the class existed.
    assert messages.describe(error) == (
        "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed: "
        "Network is down (-100)"
    )
    assert messages.diagnostic_for_web(error) == messages.describe(error)


def test_an_interface_down_error_without_a_name_reads_as_a_plain_failure():
    """No interface to name, nothing to point at: the generic web sentence,
    not a sentence with a hole in it."""
    error = errors.ScanInterfaceDown(_COMMAND, "command failed: Network is down (-100)", 3)
    web = messages.describe_for_web(error)
    assert web == messages.describe_for_web(errors.IwFailed(_COMMAND, "x", 3))
    assert "None" not in web


def test_an_unmeasured_iw_failure_gets_an_honest_generic_sentence():
    """Nothing is guessed from an errno nobody has seen: the sentence says
    the scan failed and points at the diagnostic line, no more."""
    error = errors.IwFailed(_COMMAND, "command failed: No such device (-19)", 3)
    web = messages.describe_for_web(error)
    assert web == (
        "The scan could not be completed. Try again. If it keeps failing, the "
        "details shown with this error say why."
    )
    assert "No such device" not in web  # iw's words are the diagnostic, not the sentence


def test_diagnostic_for_web_is_none_when_no_command_ran():
    for error in (
        errors.NoInterfaceFound(),
        errors.AmbiguousInterface(["a", "b"]),
        errors.UnknownInterface("a", ["b"]),
        errors.FixtureUnreadable("p", "r"),
        errors.HelperNotFound("/usr/libexec/glimta-scan-helper"),
    ):
        assert messages.diagnostic_for_web(error) is None


# Every ScannerError the web can show, with a representative instance. The
# rule: nothing SHOWN in a browser names a CLI flag. Two sets are taken out
# of the direct check, each for a stated reason:
# - _REPLACED_BY_THE_PAGE: the body still carries the CLI sentence, but the
#   page never renders it - the `ambiguous_interface` marker makes it show
#   its own "pick a card above" line (tests/test_scan_interface_single_source.py
#   pins that), and the CLI sentence itself must keep saying --interface.
# - _STILL_CLI_VOICED_ON_THE_WEB: what still reaches a browser with a flag
#   in it - recorded here as visible debt, not a silent exemption; rewording
#   one of them must shrink this set, or the guard test below fails.
_WEB_SHOWN_ERRORS = [
    errors.NoInterfaceFound(),
    errors.NoScanInterface(),
    errors.NoLinkInterface(),
    errors.NoWirelessHardware("x"),
    errors.AmbiguousInterface(["a", "b"]),
    errors.AmbiguousLinkInterface(["a", "b"]),
    errors.LinkInterfaceUnread(),
    errors.UnknownInterface("a", ["b"]),
    errors.FixtureInterfaceMismatch("a", "b"),
    errors.ScanFailed(),
    errors.FixtureUnreadable("p", "r"),
    errors.IwNotFound("iw"),
    errors.IwFailed("iw dev"),
    errors.ScanNotAuthorised("iw dev"),
    errors.ScanNotAuthorised("iw dev", refused_by="polkit"),
    errors.HelperNotFound("/usr/libexec/glimta-scan-helper"),
    errors.ScanDeviceBusy("iw dev"),
    errors.ScanTimedOut("iw dev", 120),
    errors.ScanInterfaceDown("iw dev", interface="wlan0"),
]

_REPLACED_BY_THE_PAGE = {errors.AmbiguousInterface, errors.AmbiguousLinkInterface}

# A later change took NoInterfaceFound and ScanNotAuthorised (the iw
# variant) off this list, and FixtureUnreadable left it when its "pass one
# with --fixture" went; what is left are the mock hints and one install-time
# remedy.
_STILL_CLI_VOICED_ON_THE_WEB = {
    errors.NoScanInterface,      # the mock hint: "glimta-scan --mock --fixture <path>"
    errors.NoLinkInterface,      # the mock hint, same words
    errors.NoWirelessHardware,   # the mock hint, same words
    errors.HelperNotFound,       # "--scan-via=direct"
}


def _mentions_a_flag(text: str) -> bool:
    return "--" in text


def _checked_directly(error) -> bool:
    return type(error) not in _REPLACED_BY_THE_PAGE | _STILL_CLI_VOICED_ON_THE_WEB


@pytest.mark.parametrize(
    "error",
    [e for e in _WEB_SHOWN_ERRORS if _checked_directly(e)],
    ids=lambda e: type(e).__name__ + str(getattr(e, "refused_by", "") or ""),
)
def test_no_sentence_the_web_shows_names_a_cli_flag(error):
    assert not _mentions_a_flag(messages.describe_for_web(error)), messages.describe_for_web(error)


def test_the_list_of_remaining_cli_wording_on_the_web_is_current():
    """If one of these is reworded for the web, it must leave the list -
    otherwise the list quietly stops meaning "these still need doing". The
    two the page replaces are not debt and are not in it."""
    still = {
        type(error) for error in _WEB_SHOWN_ERRORS
        if _mentions_a_flag(messages.describe_for_web(error))
    }
    assert still - _REPLACED_BY_THE_PAGE == _STILL_CLI_VOICED_ON_THE_WEB
    assert _REPLACED_BY_THE_PAGE <= still  # the CLI sentence still says --interface
