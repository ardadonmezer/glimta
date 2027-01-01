"""Every class in glimta/core/scanner/errors.py, held where the layers above
the scanner can see it: which of these classes it is (its place among them in
its MRO), its exit code, its fields, and str() of an instance.

str() is the developer view that every log line about a failed scan is built
from (the snapshot, walk-test and capability warnings), and exit_code is the
CLI contract and the HTTP body's "exit_code". A new base class may be put
under any of these, but none of the four may move: a class keeps its place
among the ones listed here, its exit code, its fields and its str(). The
table holds every class of the module, the platform-neutral bases too
(test_every_class_of_the_module_is_pinned): a new base is listed here, and
so is its place in the MRO of each class under it.

The instances are synthetic: made-up interface names and texts.
"""

from __future__ import annotations

import pytest

from glimta.core.scanner import errors

#: name -> (the listed classes in its MRO, in order; exit_code; fields;
#: a builder of a synthetic instance; str() of that instance).
PINNED = {
    "ScannerError": (
        ("ScannerError",), 1, (),
        lambda: errors.ScannerError(), "ScannerError()"),
    "NoScannerForPlatform": (
        ("NoScannerForPlatform", "ScannerError"), 2, ("platform",),
        lambda: errors.NoScannerForPlatform("synth-platform"), "NoScannerForPlatform(platform='synth-platform')"),
    "InterfaceError": (
        ("InterfaceError", "ScannerError"), 2, (),
        lambda: errors.InterfaceError(), "InterfaceError()"),
    "NoInterfaceFound": (
        ("NoInterfaceFound", "InterfaceError", "ScannerError"), 2, (),
        lambda: errors.NoInterfaceFound(), "NoInterfaceFound()"),
    "NoScanInterface": (
        ("NoScanInterface", "InterfaceError", "ScannerError"), 2, (),
        lambda: errors.NoScanInterface(), "NoScanInterface()"),
    "NoLinkInterface": (
        ("NoLinkInterface", "InterfaceError", "ScannerError"), 2, (),
        lambda: errors.NoLinkInterface(), "NoLinkInterface()"),
    "NoWirelessHardware": (
        ("NoWirelessHardware", "InterfaceError", "ScannerError"), 2, ("detail",),
        lambda: errors.NoWirelessHardware("synth-detail"), "NoWirelessHardware(detail='synth-detail')"),
    "_Candidates": (
        ("_Candidates", "InterfaceError", "ScannerError"), 2, ("candidates",),
        lambda: errors._Candidates(["synth0", "synth1"]), "_Candidates(candidates=['synth0', 'synth1'])"),
    "AmbiguousInterface": (
        ("AmbiguousInterface", "_Candidates", "InterfaceError", "ScannerError"), 2, ("candidates",),
        lambda: errors.AmbiguousInterface(["synth0", "synth1"]),
        "AmbiguousInterface(candidates=['synth0', 'synth1'])"),
    "AmbiguousLinkInterface": (
        ("AmbiguousLinkInterface", "_Candidates", "InterfaceError", "ScannerError"), 2, ("candidates",),
        lambda: errors.AmbiguousLinkInterface(["synth0", "synth1"]),
        "AmbiguousLinkInterface(candidates=['synth0', 'synth1'])"),
    "LinkInterfaceUnread": (
        ("LinkInterfaceUnread", "InterfaceError", "ScannerError"), 2, (),
        lambda: errors.LinkInterfaceUnread(), "LinkInterfaceUnread()"),
    "UnknownInterface": (
        ("UnknownInterface", "InterfaceError", "ScannerError"), 2, ("requested", "available"),
        lambda: errors.UnknownInterface("synth9", ["synth0"]),
        "UnknownInterface(requested='synth9', available=['synth0'])"),
    "FixtureInterfaceMismatch": (
        ("FixtureInterfaceMismatch", "InterfaceError", "ScannerError"), 2, ("requested", "recorded"),
        lambda: errors.FixtureInterfaceMismatch("synth9", "synth0"),
        "FixtureInterfaceMismatch(requested='synth9', recorded='synth0')"),
    "ScanFailed": (
        ("ScanFailed", "ScannerError"), 3, (),
        lambda: errors.ScanFailed(), "ScanFailed()"),
    "ScanBusy": (
        ("ScanBusy", "ScanFailed", "ScannerError"), 4, (),
        lambda: errors.ScanBusy(), "ScanBusy()"),
    "ScanRefused": (
        ("ScanRefused", "ScanFailed", "ScannerError"), 3, (),
        lambda: errors.ScanRefused(), "ScanRefused()"),
    "RadioOff": (
        ("RadioOff", "ScanFailed", "ScannerError"), 3, ("switch",),
        lambda: errors.RadioOff(), "RadioOff(switch='soft')"),
    "InterfaceGone": (
        ("InterfaceGone", "ScanFailed", "ScannerError"), 3, (),
        lambda: errors.InterfaceGone(), "InterfaceGone()"),
    "ScanUnanswered": (
        ("ScanUnanswered", "ScanFailed", "ScannerError"), 3, (),
        lambda: errors.ScanUnanswered(), "ScanUnanswered()"),
    "FixtureUnreadable": (
        ("FixtureUnreadable", "ScanFailed", "ScannerError"), 3, ("path", "reason"),
        lambda: errors.FixtureUnreadable("synth/path.txt", "synth-reason"),
        "FixtureUnreadable(path='synth/path.txt', reason='synth-reason')"),
    "IwNotFound": (
        ("IwNotFound", "ScanFailed", "ScannerError"), 3, ("iw_path",),
        lambda: errors.IwNotFound("synth-tool"), "IwNotFound(iw_path='synth-tool')"),
    "IwFailed": (
        ("IwFailed", "ScanFailed", "ScannerError"), 3, ("command", "detail", "exit_code_from_iw"),
        lambda: errors.IwFailed("synth-cmd", "synth-detail", 1),
        "IwFailed(command='synth-cmd', detail='synth-detail', exit_code_from_iw=1)"),
    "IwOutputUnreadable": (
        ("IwOutputUnreadable", "IwFailed", "ScanFailed", "ScannerError"), 3,
        ("command", "detail", "exit_code_from_iw"),
        lambda: errors.IwOutputUnreadable("synth:src", "ValueError: synth"),
        "IwOutputUnreadable(command='synth:src', detail='ValueError: synth', exit_code_from_iw=None)"),
    "ScanNotAuthorised": (
        ("ScanNotAuthorised", "IwFailed", "ScanRefused", "ScanFailed", "ScannerError"), 3,
        ("command", "detail", "exit_code_from_iw", "refused_by"),
        lambda: errors.ScanNotAuthorised("synth-cmd", "synth-detail", 1, refused_by="polkit"),
        "ScanNotAuthorised(command='synth-cmd', detail='synth-detail', exit_code_from_iw=1, refused_by='polkit')"),
    "ScanInterfaceDown": (
        ("ScanInterfaceDown", "IwFailed", "ScanFailed", "ScannerError"), 3,
        ("command", "detail", "exit_code_from_iw", "interface"),
        lambda: errors.ScanInterfaceDown("synth-cmd", "synth-detail", 1, interface="synth0"),
        "ScanInterfaceDown(command='synth-cmd', detail='synth-detail', exit_code_from_iw=1, interface='synth0')"),
    "ScanRadioOff": (
        ("ScanRadioOff", "ScanInterfaceDown", "IwFailed", "RadioOff", "ScanFailed", "ScannerError"), 3,
        ("command", "detail", "exit_code_from_iw", "interface", "switch"),
        lambda: errors.ScanRadioOff("synth-cmd", "synth-detail", 1, interface="synth0", switch="hard"),
        "ScanRadioOff(command='synth-cmd', detail='synth-detail', exit_code_from_iw=1, interface='synth0',"
        " switch='hard')"),
    "ScanInterfaceGone": (
        ("ScanInterfaceGone", "IwFailed", "InterfaceGone", "ScanFailed", "ScannerError"), 3,
        ("command", "detail", "exit_code_from_iw"),
        lambda: errors.ScanInterfaceGone("synth-cmd", "synth-detail", 1),
        "ScanInterfaceGone(command='synth-cmd', detail='synth-detail', exit_code_from_iw=1)"),
    "ScanTimedOut": (
        ("ScanTimedOut", "ScanFailed", "ScannerError"), 5, ("command", "timeout_s", "waited_for"),
        lambda: errors.ScanTimedOut("synth-cmd", 30.0, waited_for="scan"),
        "ScanTimedOut(command='synth-cmd', timeout_s=30.0, waited_for='scan')"),
    "ScanRouteUnavailable": (
        ("ScanRouteUnavailable", "ScanFailed", "ScannerError"), 3, ("reason", "interface", "diagnostic"),
        lambda: errors.ScanRouteUnavailable("synth-reason", "synth0", "synth-diag"),
        "ScanRouteUnavailable(reason='synth-reason', interface='synth0', diagnostic='synth-diag')"),
    "HelperNotFound": (
        ("HelperNotFound", "ScanFailed", "ScannerError"), 3, ("helper_path",),
        lambda: errors.HelperNotFound("synth/helper"), "HelperNotFound(helper_path='synth/helper')"),
    "ScanDeviceBusy": (
        ("ScanDeviceBusy", "IwFailed", "ScanBusy", "ScanFailed", "ScannerError"), 4,
        ("command", "detail", "exit_code_from_iw"),
        lambda: errors.ScanDeviceBusy("synth-cmd", "synth-detail", 1),
        "ScanDeviceBusy(command='synth-cmd', detail='synth-detail', exit_code_from_iw=1)"),
    "ScanResultsChanged": (
        ("ScanResultsChanged", "IwFailed", "ScanBusy", "ScanFailed", "ScannerError"), 4,
        ("command", "detail", "exit_code_from_iw"),
        lambda: errors.ScanResultsChanged("synth-cmd", "synth-detail"),
        "ScanResultsChanged(command='synth-cmd', detail='synth-detail', exit_code_from_iw=None)"),
    "ScanResultsUnread": (
        ("ScanResultsUnread", "IwFailed", "ScanFailed", "ScannerError"), 3,
        ("command", "detail", "exit_code_from_iw"),
        lambda: errors.ScanResultsUnread("synth-cmd", "synth-detail"),
        "ScanResultsUnread(command='synth-cmd', detail='synth-detail', exit_code_from_iw=None)"),
}


@pytest.mark.parametrize("name", sorted(PINNED))
def test_a_scanner_error_keeps_its_place_among_the_listed_classes(name):
    listed, _exit_code, _fields, _build, _text = PINNED[name]
    cls = getattr(errors, name)
    among = tuple(c.__name__ for c in cls.__mro__ if c.__module__ == errors.__name__ and c.__name__ in PINNED)
    assert among == listed
    assert cls.__mro__[-3:] == (Exception, BaseException, object)


@pytest.mark.parametrize("name", sorted(PINNED))
def test_a_scanner_error_keeps_its_exit_code_and_fields(name):
    _listed, exit_code, fields, build, _text = PINNED[name]
    cls = getattr(errors, name)
    assert cls.exit_code == exit_code
    assert cls.fields == fields
    error = build()
    assert type(error) is cls
    assert error.exit_code == exit_code
    assert error.fields == fields


@pytest.mark.parametrize("name", sorted(PINNED))
def test_a_scanner_error_keeps_its_developer_view(name):
    _listed, _exit_code, _fields, build, text = PINNED[name]
    assert str(build()) == text


def test_the_table_names_classes_that_exist():
    assert len(PINNED) == 33
    for name in PINNED:
        cls = getattr(errors, name)
        assert isinstance(cls, type) and issubclass(cls, errors.ScannerError)
        assert cls.__module__ == errors.__name__


def test_every_class_of_the_module_is_pinned():
    """Found by walking the module, not by the table: a class added to
    errors.py and not to the table fails here."""
    defined = {name for name, value in vars(errors).items()
               if isinstance(value, type) and value.__module__ == errors.__name__}
    assert defined == set(PINNED)
