"""Which tier of Glimta is running, asked in one place.

Glimta has three tiers - Community, AI, Professional. What each one contains,
what it costs and how it is licensed is published on glimta.app. This module
does not restate that; it answers one question about it: which tier is in
force right now.

One question, one place. The alternative is `if user_has_paid` growing at every
call site, each with its own idea of what "paid" means, and none of them
findable when the answer has to change.

**What is deliberately not here.** No key format, no validation, no call to a
licence server, no feature being switched off. None of that exists yet - there
is no analysis feature to unlock, since it is versions away - and writing key
handling today would be guessing at a design nobody has made.

What exists is the seam and two implementations of it: `FreeLicense` (tier 1)
and `HedyLicense` (tier 2). The server picks between them at startup from
`--edition` / `GLIMTA_EDITION` (see `glimta.web.serve`); `license_for` maps the
name to the object. There is still no key - the flag chooses which checker
runs, and a real key check, when it arrives, becomes a third implementation
without touching the call sites.

The seam was written before there was code pressing against it, for the same
reason `anonymise.py` was: a boundary drawn early stays where it was put.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

#: The tiers, as numbers, so "higher tier includes the lower one" is expressible
#: as a comparison. The names of the tiers and what they contain are
#: published on glimta.app; these are only the identities.
TIER_COMMUNITY = 1
TIER_AI = 2
TIER_PROFESSIONAL = 3


class LicenseChecker(ABC):
    """The tier question, and the only shape an answer may take.

    Subclasses implement `tier()` and nothing else. Everything else here is
    derived from it, so a future implementation cannot answer `allows()` and
    `tier()` inconsistently - which is exactly the bug that would let a feature
    appear for someone whose tier does not include it, or the reverse.
    """

    @abstractmethod
    def tier(self) -> int:
        """The tier in force: one of the TIER_* constants."""

    def allows(self, tier: int) -> bool:
        """Whether the tier in force includes `tier`.

        Callers ask this rather than comparing numbers themselves, so the
        comparison exists once. Tiers 1 and 2 are the same application, which is
        what makes a comparison the right shape here.
        """
        return self.tier() >= tier

    def to_dict(self) -> dict:
        """What a presentation layer needs to say which tier this is.

        `ai` is derived here rather than in the page or the CLI: the page's job
        is to show the answer, not to work out what tier 2 means. Same rule as
        the chart geometry, and for the same reason - a derivation that lives in
        JavaScript cannot be checked on this machine.
        """
        return {"tier": self.tier(), "ai": self.allows(TIER_AI)}


class FreeLicense(LicenseChecker):
    """Always tier 1 - the "community" edition.

    Still no key to read and nothing to ask. What changed is that the server
    now selects between this and `HedyLicense` at startup, from `--edition` /
    `GLIMTA_EDITION`, so this is one of two real shipped answers rather than
    the only one. Key validation is still a later concern; the edition flag
    only chooses which checker is in force.
    """

    def tier(self) -> int:
        return TIER_COMMUNITY


class HedyLicense(LicenseChecker):
    """Tier 2 - the AI edition, sold as Hedy.

    Also keyless for now: selecting it with `--edition hedy` / `GLIMTA_EDITION`
    is what puts tier 2 in force. When a real key check lands it will gate
    this, not replace it.
    """

    def tier(self) -> int:
        return TIER_AI


#: The editions the server can start as, and the default. Same shape as
#: `SCAN_VIA` / `DEFAULT_SCAN_VIA` in the scanner: the choices live with the
#: thing they configure, and `glimta.web.serve` turns the flag into an object
#: through `license_for`.
EDITIONS = ("community", "hedy")
DEFAULT_EDITION = "community"


def license_for(edition: str) -> LicenseChecker:
    """The checker for an edition name. `edition` is one of `EDITIONS`;
    anything else falls to the free answer, but the caller is expected to have
    validated it first."""
    return HedyLicense() if edition == "hedy" else FreeLicense()
