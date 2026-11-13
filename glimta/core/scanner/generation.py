"""802.11 generation (WiFi 4/5/6/7) inference.

The rule: band and IEs are evaluated TOGETHER, never IEs alone.

Two traps, both confirmed against the fixtures (iw 5.19):

1. VHT advertised on 2.4 GHz. 802.11ac is a 5 GHz standard, yet the "bvj" BSSes
   in the fixture emit VHT capabilities and VHT operation at 2437 MHz (a vendor
   256-QAM extension). VHT therefore only counts as WiFi 5 on 5/6 GHz; on 2.4
   GHz it is ignored and the inference falls back to HT.

2. Missing HE operation. iw 5.19 does not print the HE operation IE; the WiFi 6
   APs at 5500 MHz only show HE capabilities. HE inference therefore does NOT
   depend on HE operation - capabilities alone are sufficient.

There is no third trap, and the asymmetry is the point rather than an oversight.
It was left open as a question for a while - VHT is checked against
the band, HE and EHT are not - and reading it back with real 6 GHz data in hand,
the answer is that a matching trap would be wrong. VHT is disbelieved on 2.4 GHz
because 802.11ac is a 5 GHz standard and the fixtures show vendors advertising
it there anyway. 802.11ax and 802.11be are not 5/6 GHz standards: HE and EHT on
2.4 GHz are ordinary and correct, and the WiFi 7 AP broadcasts exactly that at
2412 MHz. Distrusting them there would misclassify working networks in order to
satisfy a symmetry no standard asks for.

The `band is None` branch follows from the same reasoning. VHT with an unknown
band cannot be confirmed, because whether it counts depends on the band; HE and
EHT need no such confirmation, because they count on every band. A trap for them
would have nothing to catch.

That leaves the rule as it always was - band and IEs are evaluated together -
and the band simply has nothing to say about two of the four elements. What was
missing was this paragraph, not a check.

A generation that cannot be derived stays None; no "at least 802.11g" guessing.
Every result carries the basis the inference rested on - as data, not as a
sentence: which IE decided it, and which one was disregarded.

When nothing decided it, the basis says why rather than going blank. It used to
return {"ie": None, "ignored": None} - a basis carrying no information at all,
which on real hardware was indistinguishable from a parser that had failed. Two
BSSes on the two-card machine landed there: one advertising nothing but legacy
Supported rates, one carrying no IEs at all. The first now says LEGACY_RATES
(an 802.11a/b/g BSS: the rule engine can call it legacy), the second
NO_GENERATION_IE. They were once one code; the rates element
is what tells them apart.
Branches where an element WAS read and disbelieved keep ie=None, because
`ignored` already carries their reason - claiming "no generation IE" there would
contradict the VHT that was just read. The wording lives
in the presentation layer, for the same reason the error messages do. A fixed
English string in the data model cannot be translated, and it would travel into
the JSON and CSV exports as prose that no consumer can read programmatically.
"""

from __future__ import annotations

from glimta.core.models.frequency import BAND_2_4

# 6 GHz + HE is not labelled "WiFi 6E": 6E is a band label, not a generation.
# The band is already carried in Network.band.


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
GENERATION_IGNORED = (VHT_ON_2_4, VHT_BAND_UNKNOWN)


def _basis(ie: str | None, ignored: str | None = None) -> dict:
    return {"ie": ie, "ignored": ignored}


def infer_generation(
    band: str | None, flags: dict[str, bool]
) -> tuple[int | None, dict]:
    """Return (generation, basis). `flags` is the output of iw_parser.ie_flags()."""
    if flags.get("eht"):
        return 7, _basis(IE_EHT)
    if flags.get("he"):
        # iw 5.19 does not print HE operation, so capabilities are the signal.
        return 6, _basis(IE_HE)

    if flags.get("vht"):
        if band == BAND_2_4:
            if flags.get("ht"):
                return 4, _basis(IE_HT, VHT_ON_2_4)
            return None, _basis(None, VHT_ON_2_4)
        if band is None:
            if flags.get("ht"):
                return 4, _basis(IE_HT, VHT_BAND_UNKNOWN)
            return None, _basis(None, VHT_BAND_UNKNOWN)
        return 5, _basis(IE_VHT)

    if flags.get("ht"):
        return 4, _basis(IE_HT)

    if flags.get("rates"):
        return None, _basis(LEGACY_RATES)

    # Nothing was found, and saying so is the answer: all four elements were
    # looked for and none of them was advertised.
    return None, _basis(NO_GENERATION_IE)
