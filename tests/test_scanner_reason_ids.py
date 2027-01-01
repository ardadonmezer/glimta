"""The reason a scanner error names: `reason_id` and `reason_params`.

Every class in glimta/core/scanner/errors.py answers with one of the ids the
module exports, the bases included, and the id is
decided by the class and, for five of them, by one field. The presentation
layer words the id; it never asks which class the error is.

Neither name is a field: str() - and every log line built from it - and the
instance's own attributes are the same whether or not they were read. The
parameters are built when they are asked for, so a field completed or
replaced after the raise is the one the sentence gets.

The instances are synthetic: made-up interface names and texts.
"""

from __future__ import annotations

import inspect
import re

import pytest

from glimta.core.scanner import errors

#: (class name, row label, builder, the id it names). Written out per row;
#: the five classes whose id depends on a field have one row per value.
ROWS = [
    ("ScannerError", "bare", lambda: errors.ScannerError(), "scanner_failed"),
    ("InterfaceError", "bare", lambda: errors.InterfaceError(), "no_card_chosen"),
    ("ScanFailed", "bare", lambda: errors.ScanFailed(), "scan_failed"),
    ("ScanBusy", "bare", lambda: errors.ScanBusy(), "radio_busy"),
    ("ScanRefused", "default", lambda: errors.ScanRefused(), "scan_refused"),
    ("ScanRefused", "by user", lambda: errors.ScanRefused(by_user=True), "scan_refused_by_user"),
    ("ScanRefused", "location off", lambda: errors.ScanRefused(reason="location_off"), "location_off"),
    ("ScanRefused", "another reason", lambda: errors.ScanRefused(reason="synth"), "scan_refused"),
    ("ScanRefused", "not a string", lambda: errors.ScanRefused(reason=["synth"]), "scan_refused"),
    ("RadioOff", "soft", lambda: errors.RadioOff(), "radio_off_soft"),
    ("RadioOff", "hard", lambda: errors.RadioOff(switch="hard"), "radio_off_hard"),
    ("InterfaceGone", "bare", lambda: errors.InterfaceGone(), "interface_gone"),
    ("ScanUnanswered", "bare", lambda: errors.ScanUnanswered(), "scan_unanswered"),
    ("_Candidates", "names", lambda: errors._Candidates(["synth0", "synth1"]), "no_card_chosen"),
    ("NoScannerForPlatform", "-", lambda: errors.NoScannerForPlatform("synth-platform"), "no_scanner_for_platform"),
    ("NoInterfaceFound", "-", lambda: errors.NoInterfaceFound(), "no_interface_found"),
    ("NoScanInterface", "-", lambda: errors.NoScanInterface(), "no_scan_interface"),
    ("NoLinkInterface", "-", lambda: errors.NoLinkInterface(), "no_link_interface"),
    ("NoWirelessHardware", "-", lambda: errors.NoWirelessHardware("synth-detail"), "no_wireless_hardware"),
    ("AmbiguousInterface", "-", lambda: errors.AmbiguousInterface(["synth0", "synth1"]), "ambiguous_interface"),
    ("AmbiguousLinkInterface", "-", lambda: errors.AmbiguousLinkInterface(["synth0", "synth1"]),
     "ambiguous_link_interface"),
    ("LinkInterfaceUnread", "-", lambda: errors.LinkInterfaceUnread(), "link_interface_unread"),
    ("UnknownInterface", "-", lambda: errors.UnknownInterface("synth9", ["synth0"]), "unknown_interface"),
    ("FixtureInterfaceMismatch", "-", lambda: errors.FixtureInterfaceMismatch("synth0", "synth1"),
     "fixture_interface_mismatch"),
    ("FixtureUnreadable", "-", lambda: errors.FixtureUnreadable("synth/p.txt", "synth-reason"), "fixture_unreadable"),
    ("IwNotFound", "-", lambda: errors.IwNotFound("synth-iw"), "iw_not_found"),
    ("HelperNotFound", "-", lambda: errors.HelperNotFound("synth-helper"), "helper_not_found"),
    ("IwFailed", "-", lambda: errors.IwFailed("synth-cmd", "synth-detail", 1), "command_failed"),
    ("IwOutputUnreadable", "-", lambda: errors.IwOutputUnreadable("synth-src", "SynthError: words"),
     "command_failed"),
    ("ScanDeviceBusy", "-", lambda: errors.ScanDeviceBusy("synth-cmd", "synth-detail", 240), "radio_busy"),
    ("ScanResultsChanged", "-", lambda: errors.ScanResultsChanged("synth-cmd", "synth-detail"),
     "scan_results_changed"),
    ("ScanResultsUnread", "-", lambda: errors.ScanResultsUnread("synth-cmd", "synth-detail"), "scan_results_unread"),
    ("ScanInterfaceGone", "-", lambda: errors.ScanInterfaceGone("synth-cmd", "synth-detail", 237),
     "interface_gone"),
    # refused_by
    ("ScanNotAuthorised", "polkit", lambda: errors.ScanNotAuthorised("synth-cmd", None, 126, refused_by="polkit"),
     "scan_refused_by_user"),
    ("ScanNotAuthorised", "kernel", lambda: errors.ScanNotAuthorised("synth-cmd", "synth-detail", refused_by="kernel"),
     "scan_refused"),
    ("ScanNotAuthorised", "iw", lambda: errors.ScanNotAuthorised("synth-cmd", "synth-detail", 1, refused_by="iw"),
     "scan_refused_unprivileged"),
    ("ScanNotAuthorised", "sudo", lambda: errors.ScanNotAuthorised("synth-cmd", None, 1, refused_by="sudo"),
     "scan_refused_unprivileged"),
    ("ScanNotAuthorised", "another", lambda: errors.ScanNotAuthorised("synth-cmd", refused_by="synth"),
     "scan_refused_unprivileged"),
    # interface None or not
    ("ScanInterfaceDown", "interface", lambda: errors.ScanInterfaceDown("synth-cmd", "synth-detail", 1,
                                                                         interface="synth0"), "interface_down"),
    ("ScanInterfaceDown", "no interface", lambda: errors.ScanInterfaceDown("synth-cmd", "synth-detail", 1),
     "command_failed"),
    # switch
    ("ScanRadioOff", "hard", lambda: errors.ScanRadioOff("synth-cmd", None, 1, interface="synth0", switch="hard"),
     "radio_off_hard"),
    ("ScanRadioOff", "soft", lambda: errors.ScanRadioOff("synth-cmd", None, 1, interface="synth0", switch="soft"),
     "radio_off_soft"),
    ("ScanRadioOff", "another", lambda: errors.ScanRadioOff("synth-cmd", None, 1, interface="synth0",
                                                            switch="synth"), "radio_off_soft"),
    ("ScanRadioOff", "hard, no interface", lambda: errors.ScanRadioOff("synth-cmd", None, 1, switch="hard"),
     "radio_off_hard"),
    # waited_for, and the command
    ("ScanTimedOut", "scan with command", lambda: errors.ScanTimedOut("synth-cmd", 7.0, waited_for="scan"),
     "scan_timed_out"),
    ("ScanTimedOut", "scan without command", lambda: errors.ScanTimedOut("", 7.0, waited_for="scan"),
     "nm_scan_unfinished"),
    ("ScanTimedOut", "results", lambda: errors.ScanTimedOut("synth-cmd", 7.0, waited_for="results"),
     "scan_results_unread"),
    ("ScanTimedOut", "prompt", lambda: errors.ScanTimedOut("synth-cmd", 120.0), "scan_timed_out_prompt"),
    ("ScanTimedOut", "prompt without command", lambda: errors.ScanTimedOut("", 120.0, waited_for="prompt"),
     "scan_timed_out_prompt"),
    ("ScanTimedOut", "another", lambda: errors.ScanTimedOut("synth-cmd", 2.5, waited_for="synth"),
     "scan_timed_out_prompt"),
    # the route reason
    ("ScanRouteUnavailable", "no_nm", lambda: errors.ScanRouteUnavailable("no_nm", "synth0"), "nm_not_running"),
    ("ScanRouteUnavailable", "unmanaged", lambda: errors.ScanRouteUnavailable("unmanaged", "synth0", "synth-diag"),
     "nm_unmanaged"),
    ("ScanRouteUnavailable", "not_local", lambda: errors.ScanRouteUnavailable("not_local", "synth0"), "nm_not_local"),
    ("ScanRouteUnavailable", "refused", lambda: errors.ScanRouteUnavailable("refused", "synth0"), "nm_refused"),
    ("ScanRouteUnavailable", "None", lambda: errors.ScanRouteUnavailable(None, "synth0"), "nm_refused"),
    ("ScanRouteUnavailable", "empty", lambda: errors.ScanRouteUnavailable("", "synth0"), "scan_route_unavailable"),
    ("ScanRouteUnavailable", "unknown code", lambda: errors.ScanRouteUnavailable("synth", None),
     "scan_route_unavailable"),
    ("ScanRouteUnavailable", "not a string", lambda: errors.ScanRouteUnavailable(["synth"], "synth0"),
     "scan_route_unavailable"),
]

#: Words that name one platform's component.
PLATFORM_WORDS = {"iw", "nm", "networkmanager", "polkit", "pkexec", "sudo", "helper", "windows", "wlan"}


def _classes():
    """Every class defined in errors.py, found by walking the module."""
    return {name: cls for name, cls in inspect.getmembers(errors, inspect.isclass)
            if cls.__module__ == errors.__name__}


def _row_id(row):
    return f"{row[0]}-{row[1]}"


# --- every class, every deciding value -----------------------------------------

def test_every_class_of_the_module_has_its_rows():
    assert {row[0] for row in ROWS} == set(_classes())


@pytest.mark.parametrize("row", ROWS, ids=_row_id)
def test_a_class_names_its_reason(row):
    name, _label, build, expected = row
    error = build()
    assert type(error).__name__ == name
    assert error.reason_id == expected
    assert error.reason_id in errors.REASON_IDS


def test_every_exported_id_is_named_by_some_row():
    assert {row[3] for row in ROWS} == errors.REASON_IDS


def test_a_subclass_from_elsewhere_names_its_parents_reason():
    class SynthFailed(errors.IwFailed):
        pass

    class SynthTimedOut(errors.ScanTimedOut):
        pass

    class SynthRefusal(errors.ScanNotAuthorised):
        pass

    assert SynthFailed("synth-cmd").reason_id == "command_failed"
    assert SynthTimedOut("", 7.0, waited_for="scan").reason_id == "nm_scan_unfinished"
    assert SynthRefusal("synth-cmd", refused_by="polkit").reason_id == "scan_refused_by_user"


def test_a_direct_scanner_error_subclass_names_the_general_reason():
    class SynthError(errors.ScannerError):
        fields = ("what",)

        def __init__(self, what):
            self.what = what
            super().__init__()

    error = SynthError("synth")
    assert error.reason_id == "scanner_failed"
    assert error.reason_params == {}


def test_a_route_reason_is_never_hashed():
    class Unhashable:
        def __hash__(self):
            raise AssertionError("hashed")

    assert errors.ScanRouteUnavailable(Unhashable(), "synth0").reason_id == "scan_route_unavailable"
    assert errors.ScanRouteUnavailable({"synth": 1}, "synth0").reason_id == "scan_route_unavailable"


@pytest.mark.parametrize(("build", "field", "value"), [
    (lambda: errors.ScanNotAuthorised("synth-cmd"), "refused_by", "polkit"),
    (lambda: errors.ScanInterfaceDown("synth-cmd"), "interface", "synth0"),
    (lambda: errors.ScanRadioOff("synth-cmd", switch="soft"), "switch", "hard"),
    (lambda: errors.ScanTimedOut("synth-cmd", 1.0), "waited_for", "scan"),
    (lambda: errors.ScanRouteUnavailable("no_nm", "synth0"), "reason", "not_local"),
], ids=["refused_by", "interface", "switch", "waited_for", "reason"])
def test_a_reason_decided_by_a_field_follows_the_field_and_cannot_be_set(build, field, value):
    error = build()
    before = error.reason_id
    setattr(error, field, value)
    assert error.reason_id != before
    with pytest.raises(AttributeError):
        error.reason_id = "synth"


# --- the id list ------------------------------------------------------------------

def test_the_route_codes_map_to_four_different_platform_ids():
    assert set(errors.ROUTE_REASON_IDS) == {"no_nm", "unmanaged", "not_local", "refused"}
    ids = list(errors.ROUTE_REASON_IDS.values())
    assert len(set(ids)) == 4
    assert set(ids) <= errors.PLATFORM_REASON_IDS


def test_the_id_sets():
    assert not errors.NEUTRAL_REASON_IDS & errors.PLATFORM_REASON_IDS
    assert errors.REASON_IDS == errors.NEUTRAL_REASON_IDS | errors.PLATFORM_REASON_IDS
    for ids in (errors.NEUTRAL_REASON_IDS, errors.PLATFORM_REASON_IDS, errors.REASON_IDS):
        assert isinstance(ids, frozenset)


@pytest.mark.parametrize("reason_id", sorted(errors.REASON_IDS))
def test_an_id_is_lower_snake_case(reason_id):
    assert re.fullmatch(r"[a-z][a-z0-9_]*", reason_id)


@pytest.mark.parametrize("reason_id", sorted(errors.REASON_IDS))
def test_a_platform_word_is_only_in_a_platform_id(reason_id):
    words = set(reason_id.split("_"))
    if words & PLATFORM_WORDS:
        assert reason_id in errors.PLATFORM_REASON_IDS


def test_the_platform_word_check_sees_a_platform_word():
    """Negative control of the check above: each word is found in an id made of it."""
    for word in PLATFORM_WORDS:
        assert set(f"synth_{word}_unavailable".split("_")) & PLATFORM_WORDS == {word}


# --- not a field, not stored, read when asked ---------------------------------------

@pytest.mark.parametrize("name", sorted(_classes()))
def test_neither_name_is_a_field(name):
    cls = _classes()[name]
    assert "reason_id" not in cls.fields
    assert "reason_params" not in cls.fields


@pytest.mark.parametrize("row", ROWS, ids=_row_id)
def test_reading_the_reason_changes_neither_the_developer_view_nor_the_instance(row):
    error = row[2]()
    shown, held = str(error), dict(vars(error))
    error.reason_id
    error.reason_params
    assert str(error) == shown
    assert vars(error) == held
    assert "reason_id" not in vars(error) and "reason_params" not in vars(error)


@pytest.mark.parametrize("row", ROWS, ids=_row_id)
def test_the_parameters_are_a_new_dict_each_time(row):
    error = row[2]()
    first = error.reason_params
    second = error.reason_params
    assert isinstance(first, dict)
    assert first == second and first is not second
    first["synth"] = 1
    assert "synth" not in error.reason_params


def test_the_parameters_are_read_when_asked():
    error = errors.AmbiguousInterface(["synth0", "synth1"])
    replaced = ["synth2", "synth3"]
    error.interfaces = replaced
    assert error.reason_params["interfaces"] is replaced

    unknown = errors.UnknownInterface("synth9", [])
    available = ["synth0"]
    unknown.available = available
    assert unknown.reason_params["available"] is available

    timed_out = errors.ScanTimedOut("synth-cmd", 1.0)
    timed_out.timeout_s = 9.5
    assert timed_out.reason_params["timeout_s"] == 9.5
