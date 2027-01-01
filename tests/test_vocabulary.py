"""The closed vocabularies, pinned to their values.

The codes a model field may hold live in glimta/core/models/vocabulary.py.
The parsers that write them (iw_parser, generation, radio) import them from
there. This file spells every value out as a literal, so that changing one is
a visible, deliberate edit here too and never a side effect of a refactor,
and it checks that the parser modules still hand out the very same objects
under the same names.
"""

from __future__ import annotations

import pytest

from glimta.core.models import vocabulary
from glimta.core.scanner import generation, iw_parser, radio

#: Every name the vocabulary module holds, the parser module it used to be
#: defined in, and its value spelled out.
PINNED = {
    # Network.channel_source
    "CHANNEL_SOURCE_DS": (iw_parser, "ds"),
    "CHANNEL_SOURCE_HT": (iw_parser, "ht"),
    "CHANNEL_SOURCE_FREQ": (iw_parser, "freq"),
    "CHANNEL_SOURCES": (iw_parser, ("ds", "ht", "freq")),
    # Network.center_source
    "CENTER_SOURCE_HT": (iw_parser, "ht"),
    "CENTER_SOURCE_VHT": (iw_parser, "vht"),
    "CENTER_SOURCE_PRIMARY": (iw_parser, "primary"),
    "CENTER_SOURCE_HE_6GHZ": (iw_parser, "he-6ghz"),
    "CENTER_SOURCE_HE_6GHZ_INFERRED": (iw_parser, "he-6ghz-inferred"),
    "CENTER_SOURCE_EHT_6GHZ": (iw_parser, "eht-6ghz"),
    "CENTER_SOURCES": (iw_parser, ("ht", "vht", "primary", "he-6ghz", "he-6ghz-inferred", "eht-6ghz")),
    # Network.security
    "SECURITY_OPEN": (iw_parser, "Open"),
    "SECURITY_WPA": (iw_parser, "WPA"),
    "RSN_LABELS": (iw_parser, ("WPA2/WPA3", "WPA3", "OWE", "WPA2-Enterprise", "WPA2")),
    "SECURITY_WPA2_WPA3": (iw_parser, "WPA2/WPA3"),
    "SECURITY_WPA3": (iw_parser, "WPA3"),
    "SECURITY_OWE": (iw_parser, "OWE"),
    "SECURITY_WPA2_ENTERPRISE": (iw_parser, "WPA2-Enterprise"),
    "SECURITY_WPA2": (iw_parser, "WPA2"),
    "SECURITY_LABELS": (iw_parser, frozenset({
        "Open", "WPA",
        "WPA2/WPA3", "WPA3", "OWE", "WPA2-Enterprise", "WPA2",
        "WPA/WPA2/WPA3", "WPA/WPA3", "WPA/OWE", "WPA/WPA2-Enterprise", "WPA/WPA2",
    })),
    # Network.mfp
    "NO_RSN": (iw_parser, "no_rsn"),
    "MFP_REQUIRED": (iw_parser, "required"),
    "MFP_CAPABLE": (iw_parser, "capable"),
    "MFP_NONE": (iw_parser, "none"),
    "MFP_VALUES": (iw_parser, ("required", "capable", "none", "no_rsn")),
    # Network.generation
    "GENERATIONS": (generation, (4, 5, 6, 7)),
    # Network.generation_basis
    "VHT_ON_2_4": (generation, "vht-on-2.4"),
    "VHT_BAND_UNKNOWN": (generation, "vht-band-unknown"),
    "NO_GENERATION_IE": (generation, "no-generation-ie"),
    "LEGACY_RATES": (generation, "legacy-rates"),
    "IE_EHT": (generation, "eht"),
    "IE_HE": (generation, "he"),
    "IE_VHT": (generation, "vht"),
    "IE_HT": (generation, "ht"),
    "GENERATION_IES": (generation, ("eht", "he", "vht", "ht", "legacy-rates", "no-generation-ie")),
    "GENERATION_IGNORED": (generation, ("vht-on-2.4", "vht-band-unknown")),
    # A card's radio state
    "RADIO_ON": (radio, "on"),
    "RADIO_OFF_SOFT": (radio, "off_soft"),
    "RADIO_OFF_HARD": (radio, "off_hard"),
    "RADIO_UNKNOWN": (radio, "unknown"),
    "RADIO_STATES": (radio, ("on", "off_soft", "off_hard", "unknown")),
}


#: name -> value: what the reader of a scan file accepts, one word more than
#: the scanner writes; and the words only the scanner of another platform gives.
#: No parser hands these out.
READ_ONLY = {
    "READ_CENTER_SOURCES": ("ht", "vht", "primary", "he-6ghz", "he-6ghz-inferred", "eht-6ghz", "android-framework"),
    "READ_GENERATION_IES": ("eht", "he", "vht", "ht", "legacy-rates", "no-generation-ie", "android-framework"),
    "RETRY_COUNTER_CARD_PHY_TOTAL": "card_phy_total",
    "RETRY_COUNTER_BASES": ("card_phy_total",),
    "RATE_APPROXIMATE": "approximate",
    "RATE_MARKS": ("measured", "calculated", "approximate"),
    # What an analysis is told of where a scan came from (anonymise.source_kind).
    "SOURCE_KIND_IW": "iw",
    "SOURCE_KIND_MOCK": "mock",
    "SOURCE_KIND_WLAN": "wlanapi",
    "SOURCE_KIND_ANDROID": "wifimanager",
    "SOURCE_KINDS": ("iw", "mock", "wlanapi", "wifimanager"),
    # What an analysis is told of a scan's age (scan_age.freshness).
    "HEARD_TIME_KINDS": ("iw", "mock", "wlanapi"),
    "SCAN_FRESH": "fresh",
    "SCAN_STALE": "stale",
    "SCAN_FRESHNESS_UNKNOWN": "unknown",
    "SCAN_FRESHNESS": ("fresh", "stale", "unknown"),
}


def _public_names(module) -> set[str]:
    return {name for name in vars(module) if name.isupper() and not name.startswith("_")}


def test_every_name_of_the_vocabulary_is_pinned():
    """A name added to the module without a pin here, or a pin for a name the
    module no longer has, fails: the table above is the whole vocabulary."""
    assert _public_names(vocabulary) == set(PINNED) | set(READ_ONLY)


@pytest.mark.parametrize("name", sorted(READ_ONLY))
def test_a_reader_list_is_the_pinned_one_and_no_parsers(name):
    assert getattr(vocabulary, name) == READ_ONLY[name]
    assert not any(hasattr(parser, name) for parser in (iw_parser, generation))


@pytest.mark.parametrize("name", sorted(PINNED))
def test_the_value_is_the_pinned_one(name):
    _, value = PINNED[name]
    got = getattr(vocabulary, name)
    assert got == value
    assert type(got) is type(value)


@pytest.mark.parametrize("name", sorted(PINNED))
def test_the_parser_module_hands_out_the_same_object(name):
    parser, _ = PINNED[name]
    assert getattr(parser, name) is getattr(vocabulary, name)

