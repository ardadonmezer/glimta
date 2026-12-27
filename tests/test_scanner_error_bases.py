"""The platform-neutral bases a scanner raises for "busy", "refused" and
"the card is gone", and how the iw classes sit under them.

ScanBusy: the radio was busy and will most likely be free again soon (exit
code 4). ScanRefused: the scan was refused for lack of authorisation (exit
code 3), with `by_user` saying whether a person was asked and said no.
InterfaceGone: the card the scanner was working with is no longer there
(exit code 3, no fields). The layers above the
scanner name these, never the iw classes, so a scanner for another
platform raises the base itself, or its own class under it.

The iw classes keep everything they had (tests/test_scanner_error_classes.py
holds that); here: that they are under the bases, IwFailed first, and what
`by_user` answers for each way iw's scan can be refused.
"""

from __future__ import annotations

import inspect

import pytest

from glimta.core.scanner import errors
from glimta.core.scanner.errors import (
    InterfaceGone,
    IwFailed,
    RadioOff,
    ScanBusy,
    ScanDeviceBusy,
    ScanFailed,
    ScanInterfaceDown,
    ScanInterfaceGone,
    ScanNotAuthorised,
    ScannerError,
    ScanRadioOff,
    ScanRefused,
    ScanUnanswered,
)
from glimta.web import app as web_app
from glimta.web import snapshot_runner

from test_scanner_error_classes import PINNED


def _classes():
    return {name: cls for name, cls in inspect.getmembers(errors, inspect.isclass)
            if cls.__module__ == errors.__name__}


# --- the bases alone, as another platform's scanner would raise them ---------

def test_a_busy_radio_alone_is_a_scan_failure_with_exit_code_4():
    error = ScanBusy()
    assert isinstance(error, ScanFailed) and isinstance(error, ScannerError)
    assert ScanBusy.exit_code == 4 and error.exit_code == 4
    assert error.fields == ()
    assert str(error) == "ScanBusy()"


def test_a_refusal_alone_is_a_scan_failure_with_exit_code_3():
    error = ScanRefused()
    assert isinstance(error, ScanFailed) and isinstance(error, ScannerError)
    assert ScanRefused.exit_code == 3 and error.exit_code == 3
    assert error.fields == ()
    assert str(error) == "ScanRefused()"


def test_a_refusal_alone_was_not_by_the_user_unless_it_says_so():
    assert ScanRefused().by_user is False
    assert ScanRefused(by_user=False).by_user is False
    assert ScanRefused(by_user=True).by_user is True


def test_who_refused_is_not_in_the_developer_view():
    """by_user is not a field: str() and every log line built from it stay
    the class and its fields."""
    assert "by_user" not in ScanRefused.fields
    assert str(ScanRefused(by_user=True)) == "ScanRefused()"
    assert str(ScanRefused(by_user=False)) == "ScanRefused()"


def test_who_refused_is_read_only():
    error = ScanRefused(by_user=True)
    with pytest.raises(AttributeError):
        error.by_user = False
    assert error.by_user is True


def test_the_refusal_flag_is_a_keyword():
    with pytest.raises(TypeError):
        ScanRefused(True)


# --- the iw classes under them -----------------------------------------------

def test_a_busy_iw_radio_is_a_busy_radio_with_iw_first():
    assert ScanDeviceBusy.__bases__ == (IwFailed, ScanBusy)
    error = ScanDeviceBusy("synth-cmd", "synth-detail", 1)
    assert isinstance(error, ScanBusy) and isinstance(error, IwFailed)
    assert error.exit_code == 4


def test_an_iw_refusal_is_a_refusal_with_iw_first():
    assert ScanNotAuthorised.__bases__ == (IwFailed, ScanRefused)
    error = ScanNotAuthorised("synth-cmd", "synth-detail", 1)
    assert isinstance(error, ScanRefused) and isinstance(error, IwFailed)
    assert error.exit_code == 3


@pytest.mark.parametrize(("refused_by", "by_user"), [
    ("polkit", True),
    ("iw", False),
    ("sudo", False),
    ("kernel", False),
])
def test_only_a_polkit_refusal_was_the_users(refused_by, by_user):
    error = ScanNotAuthorised("synth-cmd", "synth-detail", 126, refused_by=refused_by)
    assert error.by_user is by_user


def test_an_iw_refusal_by_default_was_not_the_users():
    assert ScanNotAuthorised("synth-cmd").by_user is False


def test_an_iw_refusal_answers_from_who_refused_not_from_the_bases_default():
    error = ScanNotAuthorised("synth-cmd", refused_by="polkit")
    assert error.by_user is True
    assert "by_user" not in error.fields


@pytest.mark.parametrize("refused_by", ["polkit", "iw", "sudo", "synth"])
def test_an_iw_refusal_holds_no_flag_of_the_base(refused_by):
    """The iw class answers by_user from who refused; the base's own flag
    is not stored on it at all."""
    error = ScanNotAuthorised("synth-cmd", "synth-detail", 1, refused_by=refused_by)
    assert "_by_user" not in vars(error)
    assert sorted(vars(error)) == ["command", "detail", "exit_code_from_iw", "refused_by"]
    assert error.by_user is (refused_by == "polkit")
    assert str(error) == (
        f"ScanNotAuthorised(command='synth-cmd', detail='synth-detail', exit_code_from_iw=1, "
        f"refused_by={refused_by!r})")


def test_a_refusal_alone_stores_the_flag_only_when_the_user_said_no():
    assert "_by_user" not in vars(ScanRefused())
    assert "_by_user" not in vars(ScanRefused(by_user=False))
    assert vars(ScanRefused(by_user=True)) == {"_by_user": True}
    assert ScanRefused._by_user is False


@pytest.mark.parametrize("build", [
    lambda: ScanRefused(),
    lambda: ScanRefused(by_user=False),
    lambda: ScanRefused(by_user=True),
], ids=["default", "false", "true"])
def test_where_the_flag_lives_changes_no_field_and_no_developer_view(build):
    error = build()
    assert error.fields == ()
    assert str(error) == "ScanRefused()"


def test_no_other_class_is_under_either_base():
    classes = _classes()
    busy = {name for name, cls in classes.items() if issubclass(cls, ScanBusy)}
    refused = {name for name, cls in classes.items() if issubclass(cls, ScanRefused)}
    assert busy == {"ScanBusy", "ScanDeviceBusy", "ScanResultsChanged"}
    assert refused == {"ScanRefused", "ScanNotAuthorised"}


def test_every_class_of_the_module_is_pinned_the_bases_too():
    assert set(_classes()) == set(PINNED)
    assert {"ScanBusy", "ScanRefused", "InterfaceGone"} <= set(PINNED)


# --- a card that is gone -------------------------------------------------------

def test_a_card_that_is_gone_alone_is_a_scan_failure_with_exit_code_3():
    error = InterfaceGone()
    assert isinstance(error, ScanFailed) and isinstance(error, ScannerError)
    assert not isinstance(error, IwFailed)
    assert InterfaceGone.exit_code == 3 and error.exit_code == 3
    assert error.fields == ()
    assert error.reason_id == "interface_gone"
    assert error.reason_params == {}
    assert str(error) == "InterfaceGone()"


def test_an_iw_card_that_is_gone_is_a_card_that_is_gone_with_iw_first():
    assert ScanInterfaceGone.__bases__ == (IwFailed, InterfaceGone)
    assert [c.__name__ for c in ScanInterfaceGone.__mro__[:5]] == [
        "ScanInterfaceGone", "IwFailed", "InterfaceGone", "ScanFailed", "ScannerError"]
    error = ScanInterfaceGone("synth-cmd", "synth-detail", 1)
    assert isinstance(error, InterfaceGone) and isinstance(error, IwFailed)
    assert error.exit_code == 3
    assert error.fields == IwFailed.fields
    assert error.reason_id == "interface_gone"


def test_no_other_class_is_under_the_card_that_is_gone():
    gone = {name for name, cls in _classes().items() if issubclass(cls, InterfaceGone)}
    assert gone == {"InterfaceGone", "ScanInterfaceGone"}


# --- a radio that is off -----------------------------------------------------------

@pytest.mark.parametrize("switch", ["soft", "hard"])
def test_a_radio_that_is_off_alone_is_a_scan_failure_with_exit_code_3(switch):
    error = RadioOff(switch=switch)
    assert isinstance(error, ScanFailed) and not isinstance(error, IwFailed)
    assert error.exit_code == 3 and error.switch == switch
    assert (error.reason_id, error.reason_params) == (f"radio_off_{switch}", {})


@pytest.mark.parametrize("switch", ["soft", "hard"])
def test_an_iw_radio_that_is_off_is_one_with_iws_facts_first(switch):
    assert ScanRadioOff.__bases__ == (ScanInterfaceDown, RadioOff)
    error = ScanRadioOff("synth-cmd", "synth-detail", 1, "synth0", switch)
    assert isinstance(error, RadioOff) and isinstance(error, IwFailed)
    assert (error.switch, error.interface, error.command) == (switch, "synth0", "synth-cmd")
    assert error.reason_id == f"radio_off_{switch}"
    assert {name for name, cls in _classes().items() if issubclass(cls, RadioOff)} == {"RadioOff", "ScanRadioOff"}


# --- a card that never answered ------------------------------------------------

def test_a_card_that_never_answered_is_a_scan_failure_that_only_a_snapshot_retries():
    error = ScanUnanswered()
    assert ScanUnanswered.__bases__ == (ScanFailed,)
    assert (error.exit_code, error.fields, str(error)) == (3, (), "ScanUnanswered()")
    assert (error.reason_id, error.reason_params) == ("scan_unanswered", {})
    assert isinstance(error, snapshot_runner.TRANSIENT_SCAN_ERRORS)
    assert not isinstance(error, web_app.AUTOSCAN_RETRY_ERRORS)


def test_no_class_of_this_module_is_under_the_card_that_never_answered():
    assert {name for name, cls in _classes().items() if issubclass(cls, ScanUnanswered)} == {"ScanUnanswered"}
