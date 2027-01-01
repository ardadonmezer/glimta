"""glimta.messages words a scanner error from its reason id alone.

Each surface - the CLI sentence, the web sentence, the web's diagnostic
line, the auto-scan panel's transient and structural lines - has a table
from reason id to sentence; an id a surface has no row for gets that
surface's fallback, exactly as an error nobody wrote a sentence for always
did. Here: which ids each surface words and which fall back (written out
one by one), what an unknown id or no id gives, what a row that reads a
parameter the error does not give does, and that the module asks no error
which class it is.

The sentences themselves are pinned in tests/test_messages.py and the
other message tests; here they are read through the public functions only.
The instances are synthetic: made-up interface names and texts.
"""

from __future__ import annotations

import ast
import logging
from pathlib import Path

import pytest

from glimta import i18n, messages
from glimta.core.scanner import errors
from glimta.i18n import t

from test_scanner_reason_ids import ROWS

MESSAGES = Path(messages.__file__)
ERRORS = Path(errors.__file__)
LOGGER = "glimta.messages"
SURFACES = ("cli", "web", "diagnostic", "panel_transient", "panel_structural")

#: Per surface other than the CLI: the ids it has NO row for, each one a
#: deliberate fallback (the CLI sentence on the web, None as the diagnostic,
#: the busy line on the transient panel, the structural_unknown line on the
#: structural panel).
FALLS_BACK = {
    "web": {
        # The bases with no command: one sentence for both surfaces.
        "scanner_failed",
        "no_card_chosen",
        "scan_failed",
        "ambiguous_interface",
        "ambiguous_link_interface",
        "link_interface_unread",
        "unknown_interface",
        "no_wireless_hardware",
        "no_scan_interface",
        "no_link_interface",
        "fixture_unreadable",
        "iw_not_found",
        "helper_not_found",
    },
    "diagnostic": {
        "scanner_failed",
        "no_card_chosen",
        "scan_failed",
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
        "iw_not_found",
        "helper_not_found",
        # No scanner for the platform: nothing ran, so there is no command
        # to show under the sentence.
        "no_scanner_for_platform",
    },
    "panel_transient": {
        "location_off",
        "scanner_failed",
        "no_card_chosen",
        "scan_failed",
        "scan_refused",
        "interface_gone",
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
        "scan_route_unavailable",
        "iw_not_found",
        "helper_not_found",
        "nm_not_running",
        "nm_unmanaged",
        "nm_not_local",
        "nm_refused",
        # No scanner for the platform is never transient: no later turn can
        # find one.
        "no_scanner_for_platform",
    },
    "panel_structural": {
        "scan_results_changed",
        # A card that did not answer costs the turn, never the session.
        "scan_unanswered",
        "scanner_failed",
        "no_card_chosen",
        "scan_failed",
        "ambiguous_interface",
        "ambiguous_link_interface",
        "link_interface_unread",
        "fixture_interface_mismatch",
        "no_scan_interface",
        "no_link_interface",
        "no_interface_found",
        "fixture_unreadable",
        "command_failed",
        "radio_busy",
        "scan_timed_out",
        "scan_timed_out_prompt",
        "scan_route_unavailable",
        "nm_scan_unfinished",
        "nm_not_running",
        "nm_unmanaged",
        "nm_not_local",
        "nm_refused",
    },
}


def _surfaces(error):
    """Every surface's text for `error`, through the public functions."""
    return {
        "cli": messages.describe(error),
        "web": messages.describe_for_web(error),
        "diagnostic": messages.diagnostic_for_web(error),
        "panel_transient": messages.describe_for_panel(error, transient=True),
        "panel_structural": messages.describe_for_panel(error, transient=False),
    }


def _fallbacks(error):
    """What each surface gives an error nobody wrote a sentence for."""
    return {
        "cli": t("error.scanner_failed"),
        "web": t("error.scanner_failed"),
        "diagnostic": None,
        "panel_transient": t("autoscan_error.scan_device_busy"),
        "panel_structural": t("autoscan_error.structural_unknown"),
    }


def _records(caplog):
    return [r for r in caplog.records if r.name == LOGGER]


@pytest.fixture
def language(monkeypatch):
    """Switch the language for one test; the previous one comes back after."""
    monkeypatch.setattr(i18n, "_current", i18n.current())
    return i18n.use


# --- which ids each surface words ------------------------------------------------

def test_every_reason_id_has_a_cli_sentence():
    assert messages.reason_ids_worded("cli") == errors.REASON_IDS


@pytest.mark.parametrize("surface", sorted(FALLS_BACK))
def test_the_ids_a_surface_falls_back_for_are_the_listed_ones(surface):
    worded = messages.reason_ids_worded(surface)
    assert errors.REASON_IDS - worded == FALLS_BACK[surface]


@pytest.mark.parametrize("surface", SURFACES)
def test_no_table_has_an_id_the_errors_do_not_export(surface):
    assert messages.reason_ids_worded(surface) <= errors.REASON_IDS


def test_the_helper_knows_only_the_five_surfaces():
    with pytest.raises(KeyError):
        messages.reason_ids_worded("synth")


# --- an unknown id, no id -----------------------------------------------------------

class _UnknownReason(errors.ScanFailed):
    reason_id = "synth_unknown_reason"


class _NotAString(errors.ScanFailed):
    reason_id = 7


class _NoReason(errors.ScanFailed):
    fields = ("what",)
    reason_id = None

    def __init__(self, what):
        self.what = what
        super().__init__()


@pytest.mark.parametrize("build", [
    lambda: _UnknownReason(),
    lambda: _NotAString(),
    lambda: _NoReason("synth"),
], ids=["unknown id", "id not a string", "no id"])
def test_an_error_with_no_known_id_gets_every_surfaces_fallback(build, caplog):
    """The general sentence; the class, which no reader is shown, is in the log."""
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    error = build()
    assert _surfaces(error) == _fallbacks(error)
    records = _records(caplog)
    assert records and all(r.levelno == logging.WARNING for r in records)
    assert all(type(error).__name__ in r.getMessage() and "synth-" not in r.getMessage() for r in records)


@pytest.mark.parametrize("build, page, panel", [
    (lambda: errors.ScanBusy(), "error.scan_device_busy", "autoscan_error.scan_device_busy"),
    (lambda: errors.ScanRefused(by_user=True), "error.scan_not_authorised.polkit",
     "autoscan_error.scan_not_authorised.polkit"),
], ids=["bare busy", "bare refusal by the user"])
def test_a_base_with_no_command_has_the_sentence_of_the_class_that_has_one(build, page, panel, caplog):
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    error = build()
    transient = isinstance(error, errors.ScanBusy)
    assert messages.describe(error) == messages.describe_for_web(error) == t(page)
    assert messages.diagnostic_for_web(error) is None
    assert messages.describe_for_panel(error, transient=transient) == t(panel)
    assert _records(caplog) == []


# --- a row that reads a parameter the error does not give ----------------------------

class _NoAvailable(errors.InterfaceError):
    """unknown_interface without the list of available cards."""
    reason_id = "unknown_interface"

    @property
    def reason_params(self):
        return {"requested": "synth-secret-requested"}


class _NoInterface(errors.ScanFailed):
    """interface_down without the card: the CLI and diagnostic rows have all
    they read, the web and structural rows do not."""
    reason_id = "interface_down"

    @property
    def reason_params(self):
        return {"command": "synth-secret-cmd", "detail": "synth-secret-detail", "exit_code": 1}


class _NoCommand(errors.ScanFailed):
    """command_failed without the command."""
    reason_id = "command_failed"

    @property
    def reason_params(self):
        return {"detail": "synth-secret-detail", "exit_code": 1}


@pytest.mark.parametrize(("surface", "build", "missing", "fallback"), [
    ("cli", _NoAvailable, "available", lambda e: t("error.scanner_failed")),
    ("web", _NoInterface, "interface", lambda e: messages.describe(e)),
    ("diagnostic", _NoCommand, "command", lambda e: None),
    ("panel_structural", _NoInterface, "interface", lambda e: t("autoscan_error.structural_unknown")),
], ids=["cli", "web", "diagnostic", "panel_structural"])
def test_a_missing_parameter_falls_back_and_says_so_once(surface, build, missing, fallback, caplog):
    error = build()
    expected = fallback(error)
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    caplog.clear()
    assert _surface(surface, error) == expected
    records = _records(caplog)
    assert len(records) == 1
    record = records[0]
    assert record.levelno == logging.WARNING
    text = record.getMessage()
    words = text.split()
    assert error.reason_id in words and missing in words
    assert "\n" not in text
    assert "synth-secret" not in text
    assert record.exc_info is None and record.exc_text is None


def _surface(surface, error):
    if surface == "cli":
        return messages.describe(error)
    if surface == "web":
        return messages.describe_for_web(error)
    if surface == "diagnostic":
        return messages.diagnostic_for_web(error)
    return messages.describe_for_panel(error, transient=surface == "panel_transient")


@pytest.mark.parametrize("reason_id", sorted(messages.reason_ids_worded("panel_transient")))
def test_the_transient_panel_rows_read_no_parameter(reason_id, caplog):
    """No transient row reads a parameter, so none can miss one: with no
    parameters at all each still gives its sentence, and nothing is logged."""
    class Bare(errors.ScanFailed):
        pass

    Bare.reason_id = reason_id
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    sentence = {"scan_results_changed": "autoscan_error.scan_results_changed",
                "scan_results_unread": "autoscan_error.scan_results_timed_out",
                "scan_unanswered": "autoscan_error.scan_unanswered",
                }.get(reason_id, "autoscan_error.scan_timed_out")
    assert messages.describe_for_panel(Bare(), transient=True) == t(sentence)
    assert _records(caplog) == []


@pytest.mark.parametrize("language_code", sorted(i18n.available()))
@pytest.mark.parametrize("row", ROWS, ids=lambda row: f"{row[0]}-{row[1]}")
def test_no_class_of_the_errors_module_misses_a_parameter(row, language_code, language, caplog):
    language(language_code)
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    texts = _surfaces(row[2]())
    assert all(isinstance(text, str) for name, text in texts.items() if name != "diagnostic")
    assert _records(caplog) == []


def test_every_language_is_among_those_checked():
    assert len(i18n.available()) >= 4


# --- anything else a row raises propagates -----------------------------------------

class _NotAList(errors.InterfaceError):
    reason_id = "unknown_interface"

    @property
    def reason_params(self):
        return {"requested": "synth9", "available": 5}


class _ParamsFail(errors.ScanFailed):
    reason_id = "command_failed"

    @property
    def reason_params(self):
        raise KeyError("synth")


def test_a_failure_inside_a_row_that_is_not_a_missing_parameter_propagates(caplog):
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    with pytest.raises(TypeError):
        messages.describe(_NotAList())
    with pytest.raises(KeyError):
        messages.describe(_ParamsFail())
    with pytest.raises(KeyError):
        messages.diagnostic_for_web(_ParamsFail())
    assert _records(caplog) == []


# --- the module asks no error which class it is ------------------------------------

def _error_class_names():
    tree = ast.parse(ERRORS.read_text(encoding="utf-8"))
    return {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}


def _annotation_nodes(tree):
    inside = set()
    for node in ast.walk(tree):
        annotations = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            annotations.append(node.returns)
        if isinstance(node, ast.arg):
            annotations.append(node.annotation)
        if isinstance(node, ast.AnnAssign):
            annotations.append(node.annotation)
        for annotation in annotations:
            if annotation is not None:
                inside.update(id(sub) for sub in ast.walk(annotation))
    return inside


def _class_names_used(source):
    """(outside annotations, inside annotations): the errors-module class
    names the source uses as a name or an attribute."""
    tree = ast.parse(source)
    classes = _error_class_names()
    in_annotation = _annotation_nodes(tree)
    outside, inside = set(), set()
    for node in ast.walk(tree):
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
        if name in classes:
            (inside if id(node) in in_annotation else outside).add(name)
    return outside, inside


def test_the_module_names_no_error_class():
    """Only the base, and only as a type annotation."""
    outside, inside = _class_names_used(MESSAGES.read_text(encoding="utf-8"))
    assert outside == set()
    assert inside <= {"ScannerError"}


def test_the_class_name_check_sees_a_class_name():
    """Negative control: an isinstance on a class, and an annotation with one."""
    outside, inside = _class_names_used(
        "def f(error: errors.IwFailed) -> None:\n    return isinstance(error, errors.ScanTimedOut)\n")
    assert outside == {"ScanTimedOut"}
    assert inside == {"IwFailed"}


def _scanner_imports(source):
    """(imported name, under TYPE_CHECKING) for every import from the scanner package."""
    tree = ast.parse(source)
    guarded = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
            for sub in node.body:
                guarded.update(id(n) for n in ast.walk(sub))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("glimta.core.scanner"):
            found += [(f"{node.module}:{alias.name}", id(node) in guarded) for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module == "glimta.core":
            found += [(f"glimta.core:{alias.name}", id(node) in guarded)
                      for alias in node.names if alias.name == "scanner"]
        elif isinstance(node, ast.Import):
            found += [(alias.name, id(node) in guarded)
                      for alias in node.names if alias.name.startswith("glimta.core.scanner")]
    return found


def test_the_module_imports_only_the_base_and_only_for_type_checking():
    assert _scanner_imports(MESSAGES.read_text(encoding="utf-8")) == [
        ("glimta.core.scanner.errors:ScannerError", True)]


def test_the_import_check_sees_an_import():
    """Negative control: the three forms an import of the package can take."""
    found = _scanner_imports(
        "from glimta.core.scanner import errors\n"
        "import glimta.core.scanner.real\n"
        "from glimta.core import scanner\n")
    assert found == [("glimta.core.scanner:errors", False), ("glimta.core.scanner.real", False),
                     ("glimta.core:scanner", False)]
