"""Closed vocabularies: the codes a model field may hold.

Each set below is closed - a value outside it is not one the scanner writes -
and the layers above the scanner read them: the AI-analysis payload
(glimta.core.hedy_payload) checks a payload against them, the rules and the
capability object compare with them. They are data, so they live with the
models. The parsers that write them import them from here
(glimta.core.scanner.iw_parser, generation, radio).
"""

from __future__ import annotations

# --- Network.channel_source and Network.center_source (iw_parser) -----------

#: Where a channel number came from: the closed set of channel_source values.
CHANNEL_SOURCE_DS = "ds"
CHANNEL_SOURCE_HT = "ht"
CHANNEL_SOURCE_FREQ = "freq"
CHANNEL_SOURCES = (CHANNEL_SOURCE_DS, CHANNEL_SOURCE_HT, CHANNEL_SOURCE_FREQ)

#: Where a centre frequency came from; CENTER_SOURCES below is the closed set.
CENTER_SOURCE_HT = "ht"
CENTER_SOURCE_VHT = "vht"
CENTER_SOURCE_PRIMARY = "primary"
CENTER_SOURCE_HE_6GHZ = "he-6ghz"
CENTER_SOURCE_HE_6GHZ_INFERRED = "he-6ghz-inferred"
CENTER_SOURCE_EHT_6GHZ = "eht-6ghz"
CENTER_SOURCES = (CENTER_SOURCE_HT, CENTER_SOURCE_VHT, CENTER_SOURCE_PRIMARY, CENTER_SOURCE_HE_6GHZ,
                  CENTER_SOURCE_HE_6GHZ_INFERRED, CENTER_SOURCE_EHT_6GHZ)
#: The center_source values a scan FILE may carry, what the reader accepts: one
#: word more, for an answer that is the Android framework's own. Nothing here
#: writes it.
READ_CENTER_SOURCES = (*CENTER_SOURCES, "android-framework")

# --- Network.security (iw_parser) -------------------------------------------

#: The security labels, the closed set a Network.security value comes from:
#: open, WPA-only, the five RSN labels, and WPA with each RSN label (mixed
#: mode). The labels are what the parser writes and what the leak gate in
#: glimta.core.hedy_payload treats as no name.
SECURITY_OPEN = "Open"
SECURITY_WPA = "WPA"
RSN_LABELS = ("WPA2/WPA3", "WPA3", "OWE", "WPA2-Enterprise", "WPA2")
SECURITY_WPA2_WPA3, SECURITY_WPA3, SECURITY_OWE, SECURITY_WPA2_ENTERPRISE, SECURITY_WPA2 = RSN_LABELS
SECURITY_LABELS = frozenset(
    {SECURITY_OPEN, SECURITY_WPA, *RSN_LABELS, *(f"{SECURITY_WPA}/{label}" for label in RSN_LABELS)}
)

# --- Network.mfp (iw_parser) ------------------------------------------------

#: Management frame protection: what the RSN element asks for, and NO_RSN when
#: there is no RSN element (Network.group_cipher uses that word too). The
#: closed set of mfp values.
NO_RSN = "no_rsn"
MFP_REQUIRED = "required"
MFP_CAPABLE = "capable"
MFP_NONE = "none"
MFP_VALUES = (MFP_REQUIRED, MFP_CAPABLE, MFP_NONE, NO_RSN)

# --- Network.generation (generation) ----------------------------------------

#: The closed set of generation values: the number in "WiFi 4" to "WiFi 7".
GENERATIONS = (4, 5, 6, 7)

# --- Network.generation_basis (generation) ----------------------------------

# Values of basis["ie"]: the element the answer rests on, NO_GENERATION_IE when
# none of them was there at all, or None when one of them was read and then
# disbelieved (in which case basis["ignored"] holds the reason). Values of
# basis["ignored"]: an element that was present and deliberately not believed,
# or None.
#
# Codes rather than sentences, like everything else in core: the wording is the
# presentation layer's, and a fixed English string here would travel into the
# JSON and CSV exports as prose no consumer can read programmatically.
VHT_ON_2_4 = "vht-on-2.4"
VHT_BAND_UNKNOWN = "vht-band-unknown"
NO_GENERATION_IE = "no-generation-ie"
# None of the four, but legacy Supported rates were advertised: an 802.11a/b/g
# BSS. The generation stays None - there is no WiFi number to give it - but the
# basis now says which of the two empty shapes this is.
LEGACY_RATES = "legacy-rates"
#: The elements an answer can rest on, and the closed sets of basis["ie"] and
#: basis["ignored"] values (None aside).
IE_EHT = "eht"
IE_HE = "he"
IE_VHT = "vht"
IE_HT = "ht"
GENERATION_IES = (IE_EHT, IE_HE, IE_VHT, IE_HT, LEGACY_RATES, NO_GENERATION_IE)
#: The basis["ie"] values a scan FILE may carry, with the same word more.
READ_GENERATION_IES = (*GENERATION_IES, "android-framework")
GENERATION_IGNORED = (VHT_ON_2_4, VHT_BAND_UNKNOWN)

# --- What a retry counter counts (Link.retry_counter_basis) -------------------

#: The counter is the card's own total for everything it sends on the band it
#: is on - frames that needed a retry, of any connection, since a moment
#: nobody states. It is not Station.tx_retries, which is one connection's.
RETRY_COUNTER_CARD_PHY_TOTAL = "card_phy_total"
RETRY_COUNTER_BASES = (RETRY_COUNTER_CARD_PHY_TOTAL,)

# --- How firm a rate's MCS, streams and width are (Bitrate.mark) --------------

#: The marks of glimta.core.rates.MARKS. That module stands alone, so the
#: words are here too; a test holds the two lists together. "approximate": the
#: system did not report the value, it was worked out from the rate.
RATE_APPROXIMATE = "approximate"
RATE_MARKS = ("measured", "calculated", RATE_APPROXIMATE)

# --- A card's radio state (radio) -------------------------------------------

#: What glimta.core.scanner.radio.radio_state answers: on, switched off in
#: software or by a hardware switch, or unknown.
RADIO_ON = "on"
RADIO_OFF_SOFT = "off_soft"
RADIO_OFF_HARD = "off_hard"
RADIO_UNKNOWN = "unknown"
RADIO_STATES = (RADIO_ON, RADIO_OFF_SOFT, RADIO_OFF_HARD, RADIO_UNKNOWN)

# --- The kind of scanner a scan came from (the first word of its source) -----

#: The word before the first colon of ScanResult.source: this package's own
#: scanner on Linux and its mock one, the Windows package's, and the Android
#: app's in a scan file. A scanner of another package that wants its kind to
#: be sent adds its word here; one that is not listed is sent as not known.
SOURCE_KIND_IW = "iw"
SOURCE_KIND_MOCK = "mock"
SOURCE_KIND_WLAN = "wlanapi"
SOURCE_KIND_ANDROID = "wifimanager"
SOURCE_KINDS = (SOURCE_KIND_IW, SOURCE_KIND_MOCK, SOURCE_KIND_WLAN, SOURCE_KIND_ANDROID)
#: The kinds whose "last heard" is the moment the system took the network's
#: entry from the air. The Android framework's is the moment it handed the
#: result over: a small age of its says nothing.
HEARD_TIME_KINDS = (SOURCE_KIND_IW, SOURCE_KIND_MOCK, SOURCE_KIND_WLAN)

# --- How old a scan is as a whole (glimta.core.scan_age.freshness) ------------

#: "stale": most of its networks were last heard long before it was read, what
#: the page warns of. "unknown": too few ages are known, or they are not of
#: the hearing. "fresh": neither.
SCAN_FRESH = "fresh"
SCAN_STALE = "stale"
SCAN_FRESHNESS_UNKNOWN = "unknown"
SCAN_FRESHNESS = (SCAN_FRESH, SCAN_STALE, SCAN_FRESHNESS_UNKNOWN)
