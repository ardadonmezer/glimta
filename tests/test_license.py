"""The tier seam.

There is nothing to unlock yet - the analysis feature is versions away - so what
these tests protect is not a paywall but a shape: one place answers the tier
question, the free build answers tier 1, and the page shows the answer without
working it out for itself.

The last two tests are the ones that matter later. One pins that this module
still has no key, no validation and no network in it, so the "no mechanism yet"
decision cannot erode quietly. The other pins that the page's note follows the
server's answer in both directions - a note that is always shown would pass a
test that only ever checks the free build.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core.license import (
    DEFAULT_EDITION,
    EDITIONS,
    TIER_AI,
    TIER_COMMUNITY,
    TIER_PROFESSIONAL,
    FreeLicense,
    HedyLicense,
    LicenseChecker,
    license_for,
)
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import INDEX_HTML, create_app

from test_web_api import _function_body

MODULE = Path(__file__).resolve().parents[1] / "glimta" / "core" / "license.py"


def _code_only(path: Path) -> str:
    """The module with every comment and string literal removed."""
    import tokenize

    kept = []
    with path.open("rb") as handle:
        for token in tokenize.tokenize(handle.readline):
            if token.type in (tokenize.COMMENT, tokenize.STRING):
                continue
            kept.append(token.string)
    return " ".join(kept)


class _Paid(LicenseChecker):
    """An arbitrary checker the seam has to accept, used as the other side of
    the "and not in the wrong condition" tests below. HedyLicense is the
    shipped tier-2 one; this stays a separate stand-in so those tests keep
    checking the seam rather than that one implementation."""

    def tier(self) -> int:
        return TIER_AI


# --- the free build ---------------------------------------------------------


def test_the_free_build_is_always_tier_1():
    licence = FreeLicense()
    assert licence.tier() == TIER_COMMUNITY == 1
    # Asked twice, in case an implementation ever starts caching something.
    assert licence.tier() == TIER_COMMUNITY


def test_tier_1_includes_tier_1_and_nothing_above_it():
    licence = FreeLicense()
    assert licence.allows(TIER_COMMUNITY) is True
    assert licence.allows(TIER_AI) is False
    assert licence.allows(TIER_PROFESSIONAL) is False


def test_the_dict_says_the_tier_and_whether_ai_is_included():
    """`ai` is derived here rather than in the page: the page's job is to show
    the answer, not to know what tier 2 means."""
    assert FreeLicense().to_dict() == {"tier": 1, "ai": False}


def test_a_higher_tier_answers_consistently():
    """`allows` and `to_dict` are derived from `tier()` alone, so no
    implementation can answer the two inconsistently."""
    licence = _Paid()
    assert licence.allows(TIER_COMMUNITY) and licence.allows(TIER_AI)
    assert licence.allows(TIER_PROFESSIONAL) is False
    assert licence.to_dict() == {"tier": 2, "ai": True}


def test_the_interface_cannot_be_used_without_answering_the_question():
    with pytest.raises(TypeError):
        LicenseChecker()


# --- the hedy edition -----------------------------------------------------


def test_the_hedy_edition_is_tier_2():
    licence = HedyLicense()
    assert licence.tier() == TIER_AI == 2
    assert licence.allows(TIER_COMMUNITY) and licence.allows(TIER_AI)
    assert licence.allows(TIER_PROFESSIONAL) is False
    assert licence.to_dict() == {"tier": 2, "ai": True}


def test_license_for_maps_edition_names_to_checkers():
    assert set(EDITIONS) == {"community", "hedy"}
    assert DEFAULT_EDITION == "community"
    assert isinstance(license_for("community"), FreeLicense)
    assert isinstance(license_for("hedy"), HedyLicense)
    # to_dict is the whole contract the caller sees:
    assert license_for("community").to_dict() == {"tier": 1, "ai": False}
    assert license_for("hedy").to_dict() == {"tier": 2, "ai": True}


# --- what is deliberately absent -------------------------------------------


def test_the_module_has_no_key_no_validation_and_no_network():
    """v1.2 reserves the seam and nothing else; keys and their checking
    belong elsewhere. Written as a test because "we will not do that yet" is a
    decision that erodes silently - one import at a time.
    """
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported == {"__future__", "abc"}, f"unexpected imports: {imported}"

    # Comments and docstrings are stripped first: the module SAYS "no key
    # format, no validation, no call to a licence server", and searching the
    # prose for the words it uses to say so would fail on the explanation
    # rather than on the thing explained.
    code = _code_only(MODULE)
    for forbidden in ("http", "requests", "urlopen", "socket", "open(", "key"):
        assert forbidden not in code, f"{forbidden!r} appeared in license.py code"


def test_the_tiers_are_not_described_here():
    """What the tiers contain and cost is published on glimta.app. This module
    reports which one is in force and points there; a second description
    would be the one that goes out of date."""
    source = MODULE.read_text(encoding="utf-8")
    for elsewhere in ("Community", "Professional"):
        # Named once, in the sentence that points at the published tiers -
        # not re-explained here with prices and features.
        assert source.count(elsewhere) == 1


# --- what the API reports ---------------------------------------------------


@pytest.fixture(scope="module")
def client():
    with TestClient(create_app(MockScanner())) as c:
        yield c


def test_api_interfaces_carries_the_licence_beside_the_server_report(client):
    body = client.get("/api/interfaces").json()
    assert set(body) == {"interfaces", "scan_interface", "server", "license", "version", "scan_via",
                         "scan_route"}
    assert body["license"] == {"tier": 1, "ai": False}
    # The neighbours are still there and still their own thing.
    assert "stale" in body["server"]
    # Mock mode authorises nothing, so there is no door to name.
    assert body["scan_via"] is None
    # The footer's version comes from here, from the one source (version.py).
    from glimta.version import version

    assert body["version"] == version()


def test_the_endpoint_reports_whatever_checker_it_was_given():
    """The other direction: if the route hard-coded tier 1, the test above would
    pass forever and the page could never be shown a paid build."""
    with TestClient(create_app(MockScanner(), license=_Paid())) as c:
        assert c.get("/api/interfaces").json()["license"] == {"tier": 2, "ai": True}


def test_the_default_application_ships_tier_1():
    """An application built without a licence argument gets the free answer
    without being asked."""
    assert create_app(MockScanner()).state.license.to_dict() == {"tier": 1, "ai": False}


# --- what the page does with it ---------------------------------------------


@pytest.fixture(scope="module")
def script():
    return INDEX_HTML.read_text(encoding="utf-8")


def test_the_page_has_a_place_for_the_note(script):
    assert 'id="license-note"' in script
    assert 't("web.tier_ai_off")' in script
    assert 't("web.tier_ai_on")' in script


def test_the_note_is_two_state_and_hidden_only_when_the_licence_is_missing(script):
    """The note now always shows once the server has answered - the off text
    when ai is false, the on text when true - and is hidden only when there is
    no `license` field at all (an older build). Getting the hidden condition
    wrong is what matters: the wrong text is a cosmetic bug, but a note that is
    hidden whenever ai is true would silently drop the tier-2 confirmation."""
    body = _function_body(script, "renderLicense")
    assert "note.hidden = !license" in body  # NOT `|| license.ai ...`
    assert 'license.ai ? t("web.tier_ai_on") : t("web.tier_ai_off")' in body


def test_the_two_states_are_the_bare_edition_names():
    """An earlier change was meant to turn the note INTO the edition name; it
    left the old "Tier N - AI analysis is/isn't part of this build" wording by
    mistake.
    The visible text is the edition name and nothing else: no tier number, no
    clause about what the build does or does not include."""
    import json

    en = json.loads(
        (Path(__file__).resolve().parents[1] / "glimta" / "locales" / "en.json")
        .read_text(encoding="utf-8")
    )
    off, on = en["web.tier_ai_off"], en["web.tier_ai_on"]
    assert off == "Community Edition"
    assert on == "AI Edition (Hedy)"
    for text in (off, on):
        assert "Tier " not in text and "tier " not in text
        assert "analysis" not in text and "build" not in text


def test_a_server_that_reports_no_tier_says_nothing(script):
    """An older build has no `license` field. The note stays hidden rather than
    claiming a tier the page cannot confirm - and the element is hidden in the
    markup, so nothing is shown before the first response arrives either."""
    assert '<span class="edition" id="license-note" lang="en" hidden></span>' in script
    body = _function_body(script, "loadInterfaces")
    assert "license = body.license || null;" in body
    assert "renderLicense(license);" in body


def test_the_page_does_not_decide_what_a_tier_means(script):
    """No tier arithmetic in JavaScript: the page reads the boolean the server
    derived. A `>= 2` here would be a second place that knows what tier 2 is."""
    assert "TIER_" not in script
    assert "tier >=" not in script and "tier >" not in script
