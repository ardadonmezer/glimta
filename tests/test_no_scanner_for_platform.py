"""NoScannerForPlatform: no scanner is registered for the platform this
process runs on, and the one sentence that says so.

The class sits directly under ScannerError - nothing was tried, so it is
neither a card problem (InterfaceError) nor a failed scan (ScanFailed) -
and sets its exit code, 2, itself. Its reason id names no component, so
it is one of the platform-neutral ids. The platform value is a field: str()
and a log line show it, the sentence does not.

The sentence is one locale key, the same on every surface that words the
reason: the CLI, the web page and the auto-scan panel's structural line.
The web's diagnostic line has nothing to show (no command ran), and the
transient panel gives its own fallback (the error is never transient).

The platform values are synthetic.
"""

from __future__ import annotations

import hashlib
import json
import logging

import pytest

from glimta import i18n, messages
from glimta.core.scanner import errors
from glimta.core.scanner.errors import NoScannerForPlatform, ScannerError
from glimta.i18n import t

KEY = "error.no_scanner_for_platform"
REASON = "no_scanner_for_platform"
LOGGER = "glimta.messages"
SYNTH = "synth-platform"

#: language -> (SHA-256 of the sentence in UTF-8, its length). The digest is
#: written in parts so that no line holds a long token.
SENTENCE_DIGESTS = {
    "en": ("".join(("e9aef5a1623e09b0", "9b64ea3064d0c483", "4a8753b3fa1865b6", "8b97f4e3e0c75d77")), 53),
    "tr": ("".join(("5b143d3af3932bad", "6178b80c9f277bde", "88b9065040417e98", "f9fe7d186526f550")), 55),
    "sv": ("".join(("1c6a97f22d6ad1e3", "c63da1abb52c2665", "7294ec2cbe535976", "45e08554945298ad")), 59),
    "de": ("".join(("388437e7183b3190", "1ce97c4cf4fe30ee", "ba70fb96c1648bff", "e3f6d893363865a7")), 57),
}


def _file_value(language_code: str) -> str:
    path = i18n.LOCALES_DIR / f"{language_code}.json"
    return json.loads(path.read_text(encoding="utf-8"))[KEY]


@pytest.fixture
def language(monkeypatch):
    """Switch the language for one test; the previous one comes back after."""
    monkeypatch.setattr(i18n, "_current", i18n.current())
    return i18n.use


# --- the class ------------------------------------------------------------------

def test_the_class_is_directly_under_the_scanner_error():
    assert NoScannerForPlatform.__bases__ == (ScannerError,)
    assert not issubclass(NoScannerForPlatform, errors.InterfaceError)
    assert not issubclass(NoScannerForPlatform, errors.ScanFailed)


def test_the_exit_code_is_2_and_set_on_the_class_itself():
    assert "exit_code" in vars(NoScannerForPlatform)
    assert NoScannerForPlatform.exit_code == 2
    assert NoScannerForPlatform(SYNTH).exit_code == 2


def test_the_platform_is_its_one_field_and_str_shows_it():
    error = NoScannerForPlatform(platform=SYNTH)
    assert NoScannerForPlatform.fields == ("platform",)
    assert error.platform == SYNTH
    assert str(error) == "NoScannerForPlatform(platform='synth-platform')"
    assert vars(error) == {"platform": SYNTH}


def test_the_reason_and_its_parameters():
    error = NoScannerForPlatform(SYNTH)
    assert error.reason_id == REASON
    assert error.reason_params == {"platform": SYNTH}
    assert error.reason_params is not error.reason_params


def test_the_reason_is_a_platform_neutral_id():
    assert REASON in errors.NEUTRAL_REASON_IDS
    assert REASON not in errors.PLATFORM_REASON_IDS
    assert REASON in errors.REASON_IDS


# --- the sentence -------------------------------------------------------------------

@pytest.mark.parametrize("language_code", sorted(SENTENCE_DIGESTS))
def test_each_language_has_the_approved_sentence(language_code):
    value = _file_value(language_code)
    digest, length = SENTENCE_DIGESTS[language_code]
    assert hashlib.sha256(value.encode("utf-8")).hexdigest() == digest
    assert len(value) == length
    assert "{" not in value


def test_every_shipped_language_is_among_those_checked():
    assert set(i18n.available()) == set(SENTENCE_DIGESTS)


@pytest.mark.parametrize("language_code", sorted(SENTENCE_DIGESTS))
def test_the_surfaces_give_that_languages_sentence(language_code, language, caplog):
    language(language_code)
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    error = NoScannerForPlatform(SYNTH)
    sentence = _file_value(language_code)
    assert t(KEY) == sentence
    assert messages.describe(error) == sentence
    assert messages.describe_for_web(error) == sentence
    assert messages.describe_for_panel(error, transient=False) == sentence
    # No command ran: nothing to show under the sentence.
    assert messages.diagnostic_for_web(error) is None
    # Never transient: the transient panel's own fallback, not this sentence.
    assert messages.describe_for_panel(error, transient=True) == t("autoscan_error.scan_device_busy")
    assert SYNTH not in sentence
    assert [r for r in caplog.records if r.name == LOGGER] == []


def test_the_surfaces_that_word_the_reason():
    worded = {surface for surface in ("cli", "web", "diagnostic", "panel_transient", "panel_structural")
              if REASON in messages.reason_ids_worded(surface)}
    assert worded == {"cli", "web", "panel_structural"}
