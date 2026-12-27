"""The sentences of the NetworkManager route (glimta.messages): why the
route cannot be used, and a timeout that waited for NM's scan rather than
for a prompt."""

from __future__ import annotations

import pytest

from glimta import messages
from glimta.core.scanner import errors
from glimta.i18n import t

REASONS = {
    "no_nm": ("error.scan_route_unavailable.no_nm", {}),
    "unmanaged": ("error.scan_route_unavailable.unmanaged", {"interface": "wlan0"}),
    "not_local": ("error.scan_route_unavailable.not_local", {}),
    "refused": ("error.scan_route_unavailable.refused", {}),
}
NM_WORDS = "Call failed: No device found for the requested iface."


@pytest.mark.parametrize("reason", sorted(REASONS))
def test_each_reason_has_its_sentence_on_the_web(reason):
    key, params = REASONS[reason]
    error = errors.ScanRouteUnavailable(reason, "wlan0", NM_WORDS)
    assert messages.describe_for_web(error) == t(key, **params)


def test_the_english_sentences():
    def web(reason):
        return messages.describe_for_web(errors.ScanRouteUnavailable(reason, "wlan0"))

    assert web("no_nm") == "NetworkManager is not running on this computer."
    assert web("unmanaged") == "NetworkManager does not manage wlan0."
    assert web("refused") == "NetworkManager refused the scan request."
    assert web("not_local").startswith("This is not a local desktop session")


def test_nms_words_are_the_diagnostic_not_part_of_the_sentence():
    error = errors.ScanRouteUnavailable("unmanaged", "wlan0", NM_WORDS)
    assert NM_WORDS not in messages.describe_for_web(error)
    assert messages.diagnostic_for_web(error) == NM_WORDS


def test_no_words_no_diagnostic():
    error = errors.ScanRouteUnavailable("no_nm", "wlan0", "")
    assert messages.diagnostic_for_web(error) is None
    assert messages.describe(error) == t("error.scan_route_unavailable.no_nm")


def test_the_cli_puts_nms_words_first_and_the_sentence_after():
    """The ScanDeviceBusy shape: evidence on its own line, then ours."""
    error = errors.ScanRouteUnavailable("refused", "wlan0", "Call failed: x “y”")
    assert messages.describe(error) == "Call failed: x “y”\n" + t("error.scan_route_unavailable.refused")


def test_the_auto_scan_panel_uses_the_structural_sentence():
    error = errors.ScanRouteUnavailable("refused", "wlan0", NM_WORDS)
    assert messages.describe_for_panel(error, transient=False) == t("autoscan_error.structural_unknown")


# --- a timeout waiting for NM's scan has no prompt to answer ---------------------

COMMAND = "busctl --system call org.freedesktop.NetworkManager /x RequestScan a{sv} 0"
DUMP = "iw dev wlan0 scan dump"


def test_a_timeout_waiting_for_the_scan_has_no_prompt_hint():
    """NetworkManager accepted the request and its scan did not finish: no
    command was still running (command empty), so the sentence says what
    did not finish, with no prompt hint and no diagnostic line."""
    error = errors.ScanTimedOut("", 30.0, waited_for="scan")
    hint = t("error.scan_timed_out_hint")
    assert hint not in messages.describe(error)
    assert messages.describe(error) == t("error.scan_timed_out_nm", timeout="30")
    assert hint not in messages.describe_for_web(error)
    assert messages.describe_for_web(error) == t("error.scan_timed_out_nm", timeout="30")
    assert messages.diagnostic_for_web(error) is None


def test_the_english_sentence_for_an_unfinished_networkmanager_scan():
    error = errors.ScanTimedOut("", 30.0, waited_for="scan")
    assert messages.describe(error) == (
        "NetworkManager accepted the scan request, but the scan had not finished after 30s.")


def test_a_dump_that_did_not_return_keeps_the_command_sentences():
    """The other wait for the scan: `iw ... scan dump` did not return. A
    command was running, and the sentences are the ones a timeout had."""
    error = errors.ScanTimedOut(DUMP, 15.0, waited_for="scan")
    assert messages.describe(error) == t("error.scan_timed_out", command=DUMP, timeout="15")
    assert messages.describe_for_web(error) == t("error.scan_timed_out_web", timeout="15")
    assert messages.diagnostic_for_web(error) == t("error.scan_timed_out", command=DUMP, timeout="15")
    assert t("error.scan_timed_out_hint") not in messages.describe(error)


@pytest.mark.parametrize("reason", sorted(REASONS))
def test_the_route_reason_is_the_same_sentence_as_the_error(reason):
    error = errors.ScanRouteUnavailable(reason, "wlan0")
    assert messages.route_reason(reason, "wlan0") == messages.describe_for_web(error)


def test_a_timeout_waiting_for_a_prompt_keeps_the_hint():
    error = errors.ScanTimedOut("pkexec /usr/libexec/glimta-scan-helper wlan0", 120.0)
    hint = t("error.scan_timed_out_hint")
    assert messages.describe(error).endswith(hint)
    assert messages.describe_for_web(error).endswith(hint)


def test_the_panel_sentence_for_a_timeout_is_the_same_either_way():
    scan = errors.ScanTimedOut(COMMAND, 30.0, waited_for="scan")
    prompt = errors.ScanTimedOut(COMMAND, 120.0)
    assert (messages.describe_for_panel(scan, transient=True)
            == messages.describe_for_panel(prompt, transient=True)
            == t("autoscan_error.scan_timed_out"))
