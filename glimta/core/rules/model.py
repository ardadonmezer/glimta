"""The rule engine's output: one Result per rule, gathered into Findings.

Every rule in the catalogue is always present in the results, in one of three
states, so a reader can tell "not computed" from "computed, and the answer is
no".

Values are RAW here - real SSIDs and BSSIDs, because recognising the user's own
network needs them. Tokenising them into network_<n> / ap_<n> happens when the
findings go into the payload (glimta.core.hedy_payload), not here. BSSIDs
inside a value are always under an "ap" key (a list of them, or a dict of such
lists, under "aps") so that step has one thing to look for.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.network_name import HIDDEN, UNNAMED

RULES_VERSION = 6

# Status values (section 1a). Closed list.
COMPUTED = "computed"
UNKNOWN = "unknown"
NOT_APPLICABLE = "not_applicable"
STATUSES = (COMPUTED, UNKNOWN, NOT_APPLICABLE)

# Reason codes (section 1b). Closed list: a rule that cannot compute says which
# of these stopped it, and nothing else.
NO_CONNECTED_BSS = "no_connected_bss"
CONNECTED_LINK_UNKNOWN = "connected_link_unknown"
NO_OWN_NETWORK = "no_own_network"
OWN_NETWORK_HIDDEN = "own_network_hidden"
OWN_NETWORK_UNNAMED = "own_network_unnamed"
SIGNAL_UNKNOWN = "signal_unknown"
WIDTH_UNKNOWN = "width_unknown"
WIDTH_APPROXIMATE = "width_approximate"
GENERATION_UNKNOWN = "generation_unknown"
NO_BSS_LOAD = "no_bss_load"
FIELD_NOT_RECORDED = "field_not_recorded"
NO_REGULATORY_DATA = "no_regulatory_data"
SINGLE_SCAN = "single_scan"
NO_WALKTEST = "no_walktest"
WRONG_BAND = "wrong_band"
REASONS = (
    NO_CONNECTED_BSS,
    CONNECTED_LINK_UNKNOWN,
    NO_OWN_NETWORK,
    OWN_NETWORK_HIDDEN,
    OWN_NETWORK_UNNAMED,
    SIGNAL_UNKNOWN,
    WIDTH_UNKNOWN,
    WIDTH_APPROXIMATE,
    GENERATION_UNKNOWN,
    NO_BSS_LOAD,
    FIELD_NOT_RECORDED,
    NO_REGULATORY_DATA,
    SINGLE_SCAN,
    NO_WALKTEST,
    WRONG_BAND,
)

# subject.own_basis: how the user's own network was identified.
OWN_BASIS_LINK = "link"
OWN_BASIS_USER_PICK = "user_pick"
OWN_BASIS_NONE = "none"
OWN_BASES = (OWN_BASIS_LINK, OWN_BASIS_USER_PICK, OWN_BASIS_NONE)

# What a channel verdict rests on when the card's own flags decided it
# (channel.candidates and channel.dfs share the code).
BASIS_ADAPTER = "adapter_flags"

# Every class name a rule can answer with (Result.cls, and the per-item
# "class" / "subject_class" / "classes_present" values inside a value) and
# every flag: closed lists, like STATUSES and REASONS, checked when a Result
# is made. The rule catalogue documents them per rule; the leak gate
# (glimta.core.hedy_payload) treats a value in them as no name.
CLASSES = (
    # signal.connected, walk.areas (signal_class)
    "adequate", "usable", "weak", "very_weak",
    # signal.drop_prone
    "drop_prone", "ok",
    # width.*, band.*, own.*, link.* (single)
    "equal", "narrower", "available", "none", "applies", "no", "narrow",
    "stronger_available", "note", "edge_of_coverage",
    # generation.connected
    "legacy", "limited", "current",
    # load.connected
    "low", "busy", "heavy",
    # overlap / plan
    "yes", "1_6_11", "1_5_9_13", "mixed", "dense", "not_dense", "on_plan", "off_plan",
    # security.consistency and security.own's per-BSS classes
    "consistent", "expected_6ghz", "inconsistent",
    "open", "wpa_legacy", "wpa2", "transition", "wpa3", "owe", "enterprise", "undetermined", "wpa_mixed",
    # series
    "stable", "unstable",
    # walk
    "ping_pong", "sticky",
)
FLAGS = (
    "near_edge", "dfs", "late", "all_own_absent_together", "back_and_forth",
    # security.own's per-BSS flags
    "tkip", "mfp_required", "mfp_capable", "wps", "sae_ext_key",
)


@dataclass(frozen=True)
class Result:
    """One rule's answer. `cls` is the class name ("class" in the output -
    a Python keyword, hence the spelling); only classed rules set it."""

    status: str
    value: dict | None = None
    cls: str | None = None
    flags: tuple[str, ...] = ()
    reason: str | None = None

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"unknown status: {self.status!r}")
        if self.reason is not None and self.reason not in REASONS:
            raise ValueError(f"unknown reason code: {self.reason!r}")
        if self.cls is not None and self.cls not in CLASSES:
            raise ValueError(f"unknown class: {self.cls!r}")
        for flag in self.flags:
            if flag not in FLAGS:
                raise ValueError(f"unknown flag: {flag!r}")
        if (self.status == COMPUTED) != (self.reason is None):
            raise ValueError("a reason goes with unknown / not_applicable, and only there")

    def to_dict(self) -> dict:
        data: dict = {"status": self.status}
        if self.value is not None:
            data["value"] = self.value
        if self.cls is not None:
            data["class"] = self.cls
        if self.flags:
            data["flags"] = list(self.flags)
        if self.reason is not None:
            data["reason"] = self.reason
        return data


def computed(value: dict, cls: str | None = None, flags=()) -> Result:
    return Result(COMPUTED, value=value, cls=cls, flags=tuple(flags))


def unknown(reason: str) -> Result:
    return Result(UNKNOWN, reason=reason)


def not_applicable(reason: str) -> Result:
    return Result(NOT_APPLICABLE, reason=reason)


def nameless_reason(state: str | None) -> str | None:
    """Why a rule that needs the own network's name cannot compute, from the
    name's state (glimta.core.network_name); None when it has one, or when
    there is no own network."""
    return {HIDDEN: OWN_NETWORK_HIDDEN, UNNAMED: OWN_NETWORK_UNNAMED}.get(state)


@dataclass
class Subject:
    """Whose network the rules are about.

    `bss` is the connected BSS as the SCAN saw it, or None - when nothing is
    connected, when the link names a BSS the scan did not list, or when a
    multi-link connection does not say which of its links is the one. `link` is
    the connection itself, or None. `members` is every scanned BSS the
    connection uses: `bss`, or the links of a multi-link one. `own` is every
    BSS counted as the user's network. `own_ssid` is None for an own network
    without a name (and then `own` is `members` alone) as well as when there
    is no own network; `own_nameless` is then why: OWN_NETWORK_HIDDEN or
    OWN_NETWORK_UNNAMED. `record_unclear`: the scan lists the connected BSSID
    more than once and marks none (glimta.core.connections.record_unclear).
    """

    bss: Network | None = None
    link: Link | None = None
    members: list[Network] = field(default_factory=list)
    own: list[Network] = field(default_factory=list)
    own_ssid: str | None = None
    own_basis: str = OWN_BASIS_NONE
    own_nameless: str | None = None
    record_unclear: bool = False

    @property
    def connected(self) -> bool:
        return self.link is not None and self.link.connected

    @property
    def alternatives(self) -> list[Network]:
        """The own BSSs the device could change to: `own` without the connected
        one and without the other links of the same multi-link connection -
        those are in use already. They stay in `own`: they are the user's."""
        whole = {self.bss.mld_address if self.bss is not None else None,
                 self.link.mld_address if self.link is not None else None} - {None}
        return [n for n in self.own if n.mld_address not in whole and not any(n is m for m in self.members)]

    @property
    def link_unknown(self) -> bool:
        """Connected, and which access point - which link, or which of several
        records with the same BSSID - is in use is not known."""
        return self.connected and (self.link.link_unknown or self.record_unclear)

    @property
    def no_bss_reason(self) -> str:
        """Why a rule that needs the connected BSS, or its band, cannot
        compute: there is a connection and only its link is not known, or
        nothing is known to be connected."""
        if self.link_unknown:
            return CONNECTED_LINK_UNKNOWN
        return NO_CONNECTED_BSS

    @property
    def bssid(self) -> str | None:
        if self.bss is not None:
            return self.bss.bssid
        return self.link.bssid if self.connected and not self.link_unknown else None

    @property
    def band(self) -> str | None:
        if self.bss is not None and self.bss.band is not None:
            return self.bss.band
        return self.link.band if self.connected and not self.link_unknown else None

    def to_dict(self) -> dict:
        # The catalogue's keys; the values become tokens in the payload.
        return {
            "own_token": self.own_ssid,
            "own_basis": self.own_basis,
            "connected_ap": self.bssid,
            "connected_band": self.band,
        }


@dataclass
class OwnNetwork:
    """The subject of the series and walk-test rules: only the user's
    own network. Those findings describe a stretch of time, not one
    connection, so there is no single connected AP or band here - the
    connection over time is a rule of its own (series.connection,
    walk.roams). `bssids` are the connected BSSIDs of an own network without a
    name, `nameless` why it has none: OWN_NETWORK_HIDDEN or
    OWN_NETWORK_UNNAMED."""

    ssid: str | None = None
    basis: str = OWN_BASIS_NONE
    nameless: str | None = None
    bssids: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "own_token": self.ssid,
            "own_basis": self.basis,
            "connected_ap": None,
            "connected_band": None,
        }


@dataclass
class Findings:
    subject: Subject | OwnNetwork
    results: dict[str, Result] = field(default_factory=dict)
    rules_version: int = RULES_VERSION

    def to_dict(self) -> dict:
        return {
            "rules_version": self.rules_version,
            "subject": self.subject.to_dict(),
            "results": {rule_id: r.to_dict() for rule_id, r in self.results.items()},
        }
