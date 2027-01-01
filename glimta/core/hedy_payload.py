"""The payloads for Hedy: the anonymised scan plus the rule engine's
findings, tokenised with the same map - and, for an auto-scan session, a
snapshot or a walk-test, their summary blocks, tokenised with that one map
too.

Order matters. The rules run first, on RAW data - recognising the user's own
network needs the real SSID and BSSID. The scan is anonymised next, so the
AP tokens follow the order of the networks list. Only then are the findings
tokenised, with that same map, so an ap_<n> in the findings is the ap_<n> of
the network entry it talks about.

anonymise() stays a function of its own: the .anon.json recording uses it
without findings (a share format, not Hedy input).
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, tzinfo

from glimta.core import scan_age
from glimta.core.anonymise import (
    AREA_PREFIX,
    PAYLOAD_VERSION,
    Mapping,
    anonymise,
    connected_aps,
    source_kind,
)
from glimta.core.connections import CONNECTION_STATES, members_of, naming_bssid
from glimta.core.detection_rate import UNCOMPUTABLE_REASONS, Uncomputable
from glimta.core.models.frequency import BANDS
from glimta.core.network_name import unnamed_key
from glimta.core.rules.candidates import CANDIDATE_BASES
from glimta.core.rules.model import CLASSES, FLAGS, OWN_BASES, REASONS, STATUSES
from glimta.core.rules.security import FLAG_FIELDS
from glimta.core.rules.single import DFS_BASES, DFS_PARTS, SIGNAL_SOURCES
from glimta.core.models.vocabulary import (
    RATE_MARKS,
    CENTER_SOURCES,
    CHANNEL_SOURCES,
    GENERATION_IES,
    GENERATION_IGNORED,
    RETRY_COUNTER_BASES,
    SCAN_FRESHNESS,
    SCAN_STALE,
    SECURITY_LABELS,
    SOURCE_KINDS,
)
from glimta.core.vendor import VENDOR_BASES
from glimta.core.walktest_report import EVENT_KINDS
from glimta.core.models import Network, ScanResult
from glimta.core.models.link import Link, LinkPart
from glimta.core.rules import evaluate_scan, evaluate_series, evaluate_walktest
from glimta.core.rules.model import Findings, OwnNetwork
from glimta.core.models.phy import PhyBands
from glimta.core.snapshot_report import merged_networks
from glimta.core.session_summary import (
    CONNECTION_BASIS,
    MISSING_KINDS,
    MISSING_SKIPPED_TURN,
    RECORD_CODES,
    SEEN_BASES,
    SessionSummary,
    snapshot_summary,
    summarize_session,
    walktest_summary,
)

log = logging.getLogger(__name__)

#: Every key under which a rule puts a BSSID - a string, a list of them, or a
#: dict of such lists (overlap.connected's "aps"). The tokeniser works by these
#: names, never by what a string looks like; a MAC-shaped value anywhere else
#: is a rule bug, and the payload sweep tests exist to catch it. The "_ap"
#: names are the series and walk-test rules'.
BSSID_KEYS = frozenset({
    "ap", "aps", "connected_ap",
    "from_ap", "to_ap", "alternative_ap", "better_ap",
    "from_aps", "to_aps",
})


#: The capability object's token of one card.
_CARD_TOKEN = re.compile(r"card_\d+", re.ASCII)

#: A hardware address as a value: six hex pairs with colons or dashes, in
#: either case, standing alone. The bare twelve-hex form is not looked for -
#: a twelve-hex string is also a prompt version, and the stores never write
#: that form.
MAC_SHAPED = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])")

#: Keys whose value is compared to no name: the manufacturer travels by
#: design (anonymise, "the manufacturer is sent"), and an SSID that is a
#: manufacturer's name ("TP-Link") would otherwise refuse every payload
#: that lists such a router.
NAME_EXEMPT_KEYS = frozenset({"vendor"})

#: A snapshot's "findings_basis": what its findings and its "networks" are
#: of. "all_scans": the access points of "aps", one entry each. "last_scan":
#: the last scan alone, where "aps" could not be computed.
FINDINGS_BASIS_ALL_SCANS = "all_scans"
FINDINGS_BASIS_LAST_SCAN = "last_scan"

#: The closed-value rule: a stored name that equals a value is
#: no leak when the value sits under a key whose values come from a closed
#: set in the code AND is a member of that set - an area named "Open" or
#: "2.4" must not refuse every payload that lists an open network or a 2.4
#: GHz one. Key name -> its closed set, every set imported from the module
#: that produces the value. Not here, deliberately: anything copied from the
#: air or typed. The tokens and the times are looked at by _generated. A value
#: under a key not listed, or outside its key's set, is compared as before.
_BAND_SET = frozenset(BANDS)
CLOSED_VALUES: dict[str, frozenset[str]] = {
    "band": _BAND_SET, "connected_band": _BAND_SET, "better_band": _BAND_SET,
    "from_bands": _BAND_SET, "to_bands": _BAND_SET,
    "bands_seen": _BAND_SET, "bands_heard": _BAND_SET, "bands_not_heard": _BAND_SET,
    "source_kind": frozenset(SOURCE_KINDS), "scan_freshness": frozenset(SCAN_FRESHNESS),
    "security": SECURITY_LABELS, "label": SECURITY_LABELS, "common_label": SECURITY_LABELS,
    # security.consistency's value.per_band: the labels are listed under the
    # band itself as the key.
    **{band: SECURITY_LABELS for band in BANDS},
    "status": frozenset(STATUSES), "reason": frozenset(REASONS), "own_basis": frozenset(OWN_BASES),
    "class": frozenset(CLASSES), "subject_class": frozenset(CLASSES), "classes_present": frozenset(CLASSES),
    "flags": frozenset(FLAGS),
    "source": frozenset(SIGNAL_SOURCES), "dfs_part": frozenset(DFS_PARTS),
    "basis": frozenset(DFS_BASES) | frozenset(CANDIDATE_BASES),
    "seen_basis": frozenset(SEEN_BASES), "connection_basis": frozenset({CONNECTION_BASIS}),
    "connection": frozenset(CONNECTION_STATES),
    "vendor_basis": frozenset(VENDOR_BASES),
    # "android-framework": a scan file of the Android app says it of an answer
    # that is the framework's own; no scan made here does.
    "ie": frozenset(GENERATION_IES) | {"android-framework"}, "ignored": frozenset(GENERATION_IGNORED),
    "channel_source": frozenset(CHANNEL_SOURCES),
    "center_source": frozenset(CENTER_SOURCES) | {"android-framework"},
    "retry_counter_basis": frozenset(RETRY_COUNTER_BASES),
    "rx_mark": frozenset(RATE_MARKS), "tx_mark": frozenset(RATE_MARKS),
    "kind": frozenset(EVENT_KINDS) | frozenset(MISSING_KINDS), "code": frozenset(RECORD_CODES),
    "findings_basis": frozenset({FINDINGS_BASIS_ALL_SCANS, FINDINGS_BASIS_LAST_SCAN}),
    "uncomputable": frozenset(UNCOMPUTABLE_REASONS), "not_recorded": frozenset(FLAG_FIELDS),
}


def _closed(key: str | None, value: str) -> bool:
    """The closed-value rule's two conditions together: the key's values are a closed set in
    the code, and this value is one of them."""
    return key in CLOSED_VALUES and value in CLOSED_VALUES[key]


#: The keys this module and anonymise() put a network's, an access point's, an
#: area's or a card's token under. For an access point these are the
#: tokeniser's own keys, and everything below one of them (_tokenise).
NETWORK_TOKEN_KEYS = frozenset({"token", "own_token", "tokens_seen"})
AP_TOKEN_KEYS = BSSID_KEYS | {"connected_aps"}
#: And the keys of the times it writes, with the form they are written in
#: (local_time, the session summary's local_hhmm).
_MINUTE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d[+-]\d\d:\d\d(?::\d\d)?", re.ASCII)
_HHMM = re.compile(r"\d\d:\d\d", re.ASCII)
TIME_FORMS = {"started_at": _MINUTE, "ended_at": _MINUTE, "scanned_at": _MINUTE,
              "local_hhmm": _HHMM, "from_hhmm": _HHMM, "to_hhmm": _HHMM}


def _generated(key: str | None, value: str, under_ap: bool, mapping: Mapping) -> bool:
    """Whether this program made the value itself: a token under a key that
    holds tokens of that kind AND given out by this very map, or a time under
    a time's key in the form times are written in. A network may be called
    "network_1", "ap_2" or "10:05"; the token of that word is still a token.

    Both halves are needed. The same word under any other key, and a word of
    the right shape that the map never gave out, are compared like every
    value."""
    if key in NETWORK_TOKEN_KEYS:
        return value in mapping.ssids
    if under_ap:
        return value in mapping.aps
    if key == "area":
        # An area without a name has a number and no entry in the map.
        number = re.fullmatch(rf"{AREA_PREFIX}([1-9]\d*)", value, re.ASCII)
        return number is not None and int(number.group(1)) <= mapping.area_counter
    if key == "card":
        return _CARD_TOKEN.fullmatch(value) is not None
    form = TIME_FORMS.get(key)
    return form is not None and form.fullmatch(value) is not None


#: Every key this program writes into a payload, for a path that may be logged
#: (_step). A key missing here costs the path one word and nothing else.
_PAYLOAD_KEYS = CLOSED_VALUES.keys() | NAME_EXEMPT_KEYS | NETWORK_TOKEN_KEYS | AP_TOKEN_KEYS | TIME_FORMS.keys() | set("""
    above_floor absences adjacent_24_foreign after_s age_s all_own_absent alternative_ap alternative_dbm ap aps
    area areas back_and_forth_count band band.better_option band.weak_high_band_tradeoff bands_heard
    bands_not_heard bands_seen basis beacon_int_tu below_floor best best_2_4 better_band block bss bss_width_mhz
    bssid candidates card center_freq2_mhz center_freq_mhz center_source change_worthwhile changes channel
    channel.candidates channel.dfs channel_changes channel_source channel_utilisation_pct channels channels_seen
    class classes_present co_channel_foreign code common_label connected connected_ap connected_aps
    connected_band connected_channel connected_in connected_ratio connection connection_basis connection_end
    connection_start connection_unknown connection_unknown_in count current delta_db density.band dfs
    dfs_candidates dfs_part disconnected_s distinct_networks drops dtim_period duration_s encrypted ended_at eu
    events excluded_unknown_signal excluded_unknown_width findings findings_basis first_seen_t_s flag flags
    foreign_above_floor freq_mhz fresh freshness from_ap from_aps from_bands from_bssid from_channel from_dbm
    from_dbm_unknown from_t_s gaps generation generation.connected generation_basis heard heard_count hidden
    hidden_in_some ie ignored index interval_s_median kind label last_seen_t_s late late_count legacy link
    link.width_vs_advertised load.connected local_hhmm locally_administered max_dbm max_signal_dbm mean_dbm
    mean_signal_dbm min_dbm min_signal_dbm missed missing n narrower_width_option networks no_signal
    not_connected not_recorded note on_1_5_9_13 on_1_6_11 options outages overlap.connected overlap.width_24_40
    own.all_weak own.stronger_other_band own.stronger_same_band own.summary own_basis own_token payload_version
    per_ap per_band per_scan per_snapshot plan.channel_24 primary_foreign primary_foreign_strong primary_own psc
    range_db ratio reason results retry_counter_basis returns roam_count roams rssi rules_version rx_mark
    rx_mbps rx_mcs rx_nss rx_width_mhz same_channel same_channel_count same_channel_pairs samples scan_count
    scan_freshness scanned_at scans scans_by_freshness score secondary_only_foreign security
    security.consistency security.own seen seen_basis series.connection series.interval series.own_absent
    series.own_channel_change series.own_signal_range series_subject session share_1_6_11 signal
    signal.connected signal.drop_prone signal_avg_dbm signal_dbm signal_max_dbm signal_mean_dbm signal_min_dbm
    snapshot source source_kind ssid stale stale_after_s started_at station_count status strongest_dbm subject
    subject_channel subject_class surroundings switches t_s to_ap to_aps to_bands to_bssid to_channel to_dbm
    to_t_s token tokens_seen total turn tx_mark tx_mbps tx_mcs tx_nss tx_width_mhz uncomputable undecided
    unknown unknown_count unnamed us value vendor vendor_basis visible walk.areas walk.drop_instead_of_roam
    walk.ping_pong walk.roams walk.sticky walktest width width.narrow_high_band width_mhz width_unknown
    window_seconds
""".split())
#: A channel or a count as a key.
_NUMBER_KEY = re.compile(r"\d{1,3}", re.ASCII)


def _step(key: object) -> str:
    """A key as a path names it: the key when this program writes it, else a
    fixed word. A block read back from a stored conversation can hold any."""
    known = isinstance(key, str) and (key in _PAYLOAD_KEYS or _NUMBER_KEY.fullmatch(key))
    return key if known else "(key left out)"


class PayloadLeak(ValueError):
    """A payload about to leave the machine still carries a real name or
    address. ``path`` names WHERE (the keys and indexes down to the value, a
    key that is not this program's own left out - _step);
    the value itself is deliberately not kept - it is the thing that must
    not be logged or shown."""

    def __init__(self, path: str, what: str) -> None:
        self.path, self.what = path, what
        super().__init__(f"{what} at {path}")


def check_payload(payload, mapping: Mapping, names=()) -> None:
    """The last look at a payload before it is sent (fail closed): raises
    PayloadLeak if any string value anywhere in it is hardware-address-shaped,
    or is exactly a real network name, area name (the map's) or one of
    ``names`` (the interface names of this machine).

    The findings and walk-test blocks are tokenised by KEY NAME - a key that
    is not in BSSID_KEYS is copied as it is - and anonymise() builds its
    fields one by one; this check is what holds when a future rule or digest
    field carries a name under a key nobody listed. Whole-value equality,
    not substring: a short network name ("home") is a word that can occur
    inside a sentence legitimately; a value that IS the name is not. A value that is a member of its key's
    closed set (CLOSED_VALUES) is a code, not a name, whatever the user
    called an area; a token or a time this program put there itself
    (_generated) is none either.
    """
    real = {ssid for ssid in mapping.ssids.values() if ssid} | set(mapping.areas.values()) | {
        name for name in names if name}

    def walk(value, path: str, key: str | None, under_ap: bool = False) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, f"{path}.{_step(k)}" if path else _step(k), k, under_ap or k in AP_TOKEN_KEYS)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                walk(v, f"{path}[{i}]", key, under_ap)
        elif isinstance(value, str):
            if MAC_SHAPED.search(value):
                raise PayloadLeak(path, "an address")
            if (value in real and key not in NAME_EXEMPT_KEYS and not _closed(key, value)
                    and not _generated(key, value, under_ap, mapping)):
                raise PayloadLeak(path, "a name")

    walk(payload, "", None)


def _tokenise(value, mapping: Mapping, bssid: bool = False):
    if isinstance(value, dict):
        return {k: _tokenise(v, mapping, bssid or k in BSSID_KEYS) for k, v in value.items()}
    if isinstance(value, list):
        return [_tokenise(v, mapping, bssid) for v in value]
    if bssid and isinstance(value, str):
        return mapping.token_for_bssid(value)
    return value


def tokenise_findings(findings: Findings, mapping: Mapping) -> dict:
    """findings.to_dict() with every BSSID under a BSSID_KEYS key replaced
    by its AP token, and the subject's own network by its network token
    (_subject). No rule result carries an SSID; check_payload is what holds
    if one ever does.

    The own network's SSID becomes its network token by anonymise's rules: a
    named network by name, one without a name by the connected BSSID's own
    token (it has no name to share a token by), of a multi-link connection
    the one link's that names it (connections.naming_bssid)."""
    data = findings.to_dict()
    data["subject"] = _subject(findings.subject, data["subject"], mapping)
    data["results"] = _tokenise(data["results"], mapping)
    return data


def _subject(subject, raw: dict, mapping: Mapping) -> dict:
    """A scan's Subject, or the OwnNetwork of the series / walk-test rules."""
    if isinstance(subject, OwnNetwork):
        ssid, nameless = subject.ssid, subject.nameless
        bssid = subject.bssids[0] if subject.bssids else None
        connected = None
    else:
        ssid, nameless = subject.own_ssid, subject.own_nameless
        connected = subject.bssid
        bssid = connected or (naming_bssid(subject.link, subject.members) if subject.link is not None else None)
    own_token = None
    if ssid is not None:
        own_token = mapping.token_for_ssid(ssid)
    elif nameless and bssid:
        own_token = mapping.hidden_token(bssid)
    return {
        **raw,
        "own_token": own_token,
        "connected_ap": mapping.token_for_bssid(connected) if connected else None,
    }


def _network_token(mapping: Mapping, bssid: str | None, ssid: str | None, hidden: bool) -> str | None:
    """The network token anonymise would give this BSS: by name, or - hidden
    or nameless - the BSSID's own hidden token."""
    if hidden or ssid is None:
        return mapping.hidden_token(bssid) if bssid else None
    return mapping.token_for_ssid(ssid)


def _unflagged_token(mapping: Mapping, bssid: str | None, ssid: str | None, hidden: bool | None) -> str | None:
    """_network_token for a snapshot's connection, sent without a "hidden"
    key, and for the networks around a walk test: what the record says of a
    network without a name is kept in the map, on this machine, for the
    page's words."""
    token = _network_token(mapping, bssid, ssid, ssid is None)
    if ssid is None:
        mapping.note_nameless(token, hidden)
    return token


def _mark_unnamed(payload: dict, networks) -> None:
    """"unnamed": true on the entries of anonymise()'s "networks" (the same
    networks in the same order) whose name is not known. Not in anonymise():
    the anonymised files keep their shape."""
    for entry, network in zip(payload["networks"], networks, strict=True):
        entry.update(unnamed_key(network.ssid, network.hidden))


def _put_ages(payload: dict, networks: list, source: str | None) -> None:
    """How old one scan's "networks" (the same networks in the same order)
    are: "age_s" on each whose age is known, in whole seconds, rounded down as
    the page writes it; and the product's own verdict on the scan,
    "scan_freshness", with "stale_after_s", the age its warning names, when
    that is "stale". Not in anonymise(), like _mark_unnamed."""
    for entry, network in zip(payload["networks"], networks, strict=True):
        if network.age_s is not None:
            entry["age_s"] = int(network.age_s)
    payload["scan_freshness"] = scan_age.freshness(networks, source_kind(source))
    if payload["scan_freshness"] == SCAN_STALE:
        payload["stale_after_s"] = scan_age.OLD_AFTER_S


def scans_by_freshness(verdicts) -> dict[str, int]:
    """How many of several scans got each verdict: what a block built from
    more than one says of their age."""
    verdicts = list(verdicts)
    return {word: verdicts.count(word) for word in SCAN_FRESHNESS}


def _ap(mapping: Mapping, bssid: str | None) -> str | None:
    return mapping.token_for_bssid(bssid) if bssid else None


#: "The caller does not say which card": the block gets no "card" key at all.
NO_CARD = object()


def _put_card(payload: dict, card) -> None:
    """``payload["card"]``: the capability object's token (card_<n>) of the
    adapter that took the record, or None when the record does not say or
    names a card this machine's capability object does not have. Hedy reads
    it against the capability object of the same request - which card heard
    this, and so which bands could have been heard at all.

    A token or None, nothing else: an interface name here would be exactly
    what the capability object's tokens exist to keep out (ValueError)."""
    if card is NO_CARD:
        return
    if card is not None and not (isinstance(card, str) and _CARD_TOKEN.fullmatch(card)):
        raise ValueError("card is a capability token (card_<n>) or None, never an interface name")
    payload["card"] = card


def local_time(value, tz: tzinfo | None = None) -> str | None:
    """A recorded time as local ISO 8601 with its offset, to the MINUTE
    ("2026-09-25T14:09+02:00") - in `tz`, the machine's own zone by default.
    The seconds are dropped, not rounded: a minute is enough to tell
    two records apart and to compare them, and it is all that is sent. A
    time recorded without a zone is the machine's wall clock. None for no
    time, or for something that is not one: a date is said or left out,
    never guessed."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value.astimezone(tz).replace(second=0, microsecond=0).isoformat(timespec="minutes")


def build_scan_payload(
    networks,
    link=None,
    rssi=None,
    source: str | None = None,
    phy: PhyBands | None = None,
    picked_ssid: str | None = None,
    mapping: Mapping | None = None,
    scanned_at=None,
    tz: tzinfo | None = None,
    card=NO_CARD,
) -> tuple[dict, Mapping]:
    """anonymise()'s payload with "findings" added, and the map.

    `card`: see _put_card - the token of the adapter that took the scan.

    `scanned_at` (the ScanResult's) goes out as "scanned_at", a local time
    with its offset: when a record was taken is what lets two of them be
    told apart and compared ("the scan of the 18th"), and it names nobody."""
    networks = list(networks)
    findings = evaluate_scan(networks, link, phy=phy, picked_ssid=picked_ssid)
    payload, mapping = anonymise(networks, link=link, rssi=rssi, source=source, mapping=mapping)
    _mark_unnamed(payload, networks)
    _put_ages(payload, networks, source)
    when = local_time(scanned_at, tz)
    if when is not None:
        payload["scanned_at"] = when
    _put_card(payload, card)
    payload["findings"] = tokenise_findings(findings, mapping)
    return payload, mapping


def scan_card_phy(scanner, interface: str | None) -> PhyBands | None:
    """The scanning card's bands and channel flags: its entry of
    scanner.card_bands(). None when there is none - or when reading them
    fails: the card's flags only refine channel.dfs and
    channel.candidates, and must never cost the preview."""
    try:
        if interface is None:
            return None
        return scanner.card_bands().get(interface)
    except Exception:  # noqa: BLE001 - see the docstring
        log.debug("no card flags for %s", interface, exc_info=True)
        return None


# --- multi-scan and walk-test payloads ------------------------------------------
#
# Same order in each: rules on raw data, then the networks anonymised (so AP
# tokens follow the order of the "networks" list), then everything else
# tokenised with that one map. Within a record times travel as t_s (seconds
# from the first scan) and local_hhmm; the record itself says when it was
# taken - started_at / ended_at, local time with its offset, to the minute
# (Hedy has to be able to say which of two records is which). Still no
# session or snapshot id and no interface.


def _session_block(summary: SessionSummary, mapping: Mapping, started_at=None, ended_at=None) -> dict:
    def missing(entry: dict) -> dict:
        # The loader's ref is "local:<session id>/<n>" - the id is a date and
        # time - and a skipped turn's reason can hold a raw command line.
        # Only the kind and the number travel.
        if entry.get("kind") == MISSING_SKIPPED_TURN:
            return {"kind": MISSING_SKIPPED_TURN, "turn": entry.get("turn")}
        index = str(entry.get("ref", "")).rpartition("/")[2]
        return {"kind": entry.get("kind"), "index": int(index) if index.isdigit() else None,
                "code": entry.get("code")}

    return {
        "started_at": started_at,
        "ended_at": ended_at,
        "seen_basis": summary.seen_basis,
        "connection_basis": summary.connection_basis,
        "scan_count": summary.scan_count,
        "duration_s": summary.duration_s,
        "interval_s_median": summary.interval_s_median,
        "scans_by_freshness": scans_by_freshness(s.freshness for s in summary.scans),
        "scans": [
            {"index": s.index, "t_s": s.t_s, "local_hhmm": s.local_hhmm,
             "connection": s.connection,
             # The one connection's AP (null for none, two or unknown), then
             # every AP marked as connected: the links of a multi-link one.
             "connected_ap": _ap(mapping, s.connected_bssid),
             "connected_aps": [_ap(mapping, b) for b in s.connected_bssids],
             "count": s.count}
            for s in summary.scans
        ],
        "aps": [
            {
                "ap": _ap(mapping, ap.bssid),
                "token": _network_token(mapping, ap.bssid, ap.ssid, ap.hidden),
                "hidden": ap.hidden,
                **unnamed_key(ap.ssid, ap.hidden),
                "bands_seen": list(ap.bands_seen),
                "channels_seen": list(ap.channels_seen),
                "seen": ap.seen,
                "scans": ap.scans,
                "first_seen_t_s": ap.first_seen_t_s,
                "last_seen_t_s": ap.last_seen_t_s,
                "absences": [a.to_dict() for a in ap.absences],
                "channel_changes": [
                    {"t_s": ch.t_s, "from_channel": ch.from_channel, "to_channel": ch.to_channel}
                    for ch in ap.channel_changes
                ],
                "signal_min_dbm": ap.signal_min_dbm,
                "signal_max_dbm": ap.signal_max_dbm,
                "signal_mean_dbm": ap.signal_mean_dbm,
                "connected_in": ap.connected_in,
                "connection_unknown_in": ap.connection_unknown_in,
            }
            for ap in summary.aps
        ],
        "missing": [missing(m) for m in summary.missing],
    }


def build_session_payload(
    summary,
    last_scan: ScanResult | None = None,
    last_link=None,
    picked_ssid: str | None = None,
    phy: PhyBands | None = None,
    tz=None,
    mapping: Mapping | None = None,
    started_at=None,
    ended_at=None,
    card=NO_CARD,
) -> tuple[dict, Mapping]:
    """An auto-scan session: the last scan as networks/link, the session
    summary as "session", single-scan and series findings in one results dict.

    `started_at` / `ended_at` are the session's own (its meta's); without
    them the first and the last scan's times stand in when the scans are
    given. Sent in "session" as local times with their offset, null when
    not known.

    `summary` is the session's scans in order (then the session summary is
    built here, local_hhmm in `tz` - the machine's zone by default - and the
    last scan defaults to the last of them) or an already built SessionSummary
    (whose local_hhmm was computed when it was built; `tz` is then unused).
    findings.subject is the last scan's; the series rules' own network is
    findings.series_subject.
    """
    if not isinstance(summary, SessionSummary):
        scans = list(summary)
        summary = summarize_session(scans, tz)
        if last_scan is None:
            last_scan = scans[-1]
        if started_at is None:
            started_at = scans[0].scanned_at
        if ended_at is None:
            ended_at = scans[-1].scanned_at
    networks = list(last_scan.networks)
    scan_findings = evaluate_scan(networks, last_link, phy=phy, picked_ssid=picked_ssid)
    series_findings = evaluate_series(summary, picked_ssid=picked_ssid)

    payload, mapping = anonymise(networks, link=last_link, source=last_scan.source, mapping=mapping)
    _mark_unnamed(payload, networks)
    _put_ages(payload, networks, last_scan.source)
    findings = tokenise_findings(scan_findings, mapping)
    series = tokenise_findings(series_findings, mapping)
    findings["results"].update(series["results"])
    findings["series_subject"] = series["subject"]
    _put_card(payload, card)
    payload["session"] = _session_block(summary, mapping, local_time(started_at, tz), local_time(ended_at, tz))
    payload["findings"] = findings
    return payload, mapping


def _connection(connection, mapping: Mapping, networks: list) -> dict | None:
    """`networks`: what the snapshot's scans heard, one record per BSSID, among
    which the links of a multi-link connection are looked for."""
    if connection is None:
        return None
    data = connection if isinstance(connection, dict) else connection.to_dict()
    link = _link_from(connection)
    members = members_of(networks, link)
    bssid, ssid = data.get("bssid") or naming_bssid(link, members), data.get("ssid")
    return {
        "connected": data.get("connected"),
        "ap": _ap(mapping, data.get("bssid")),
        **connected_aps(link, members, mapping),
        "token": _unflagged_token(mapping, bssid, ssid, data.get("hidden")) if bssid else None,
        "band": data.get("band"),
        "channel": data.get("channel"),
    }


def _link_from(connection) -> Link | None:
    """A snapshot's recorded connection as a Link for the single-scan rules:
    only what was recorded (no signal, no rates - those stay unknown). One
    without a name is hidden only where the record says so."""
    if connection is None:
        return None
    data = connection if isinstance(connection, dict) else connection.to_dict()
    if not data.get("connected"):
        return Link(connected=False)
    return Link(connected=True, bssid=data.get("bssid"), ssid=data.get("ssid"),
                hidden=data.get("hidden") is True, band=data.get("band"), channel=data.get("channel"),
                mld_address=data.get("mld_address"),
                links=tuple(LinkPart(bssid) for bssid in data.get("link_bssids") or ()))


def build_snapshot_payload(
    snapshot_scans: list[ScanResult],
    snapshot_id: str,
    picked_ssid: str | None = None,
    phy: PhyBands | None = None,
    connection_start=None,
    connection_end=None,
    mapping: Mapping | None = None,
    started_at=None,
    ended_at=None,
    tz: tzinfo | None = None,
    card=NO_CARD,
) -> tuple[dict, Mapping]:
    """A snapshot: one set of access points. "snapshot" has the ApSummary
    table (seen_basis "fresh"); "networks" is the same access points in the
    same order (snapshot_report.merged_networks), and the findings are computed
    from those - connected per the snapshot's closing connection record (its
    opening one if there is no closing one). "findings_basis" in the block is
    then "all_scans". Where the table is uncomputable, "networks" and the
    findings are the last scan's and it is "last_scan".

    The snapshot id is not sent; when it was taken is: "started_at" (the
    meta's, else the first scan's time) and "ended_at" (the meta's, null when
    not known), local times with their offset."""
    scans = list(snapshot_scans)
    if started_at is None:
        started_at = scans[0].scanned_at
    last = scans[-1]
    link = _link_from(connection_end if connection_end is not None else connection_start)
    summary = snapshot_summary(scans, snapshot_id, connection_start, connection_end)
    if isinstance(summary, Uncomputable):
        networks, basis = list(last.networks), FINDINGS_BASIS_LAST_SCAN
    else:
        networks, basis = merged_networks(scans, summary.aps), FINDINGS_BASIS_ALL_SCANS
    findings = evaluate_scan(networks, link, phy=phy, picked_ssid=picked_ssid)

    payload, mapping = anonymise(networks, source=last.source, mapping=mapping)
    _mark_unnamed(payload, networks)
    # One record per BSSID, a marked one where a scan has it: the same access
    # point in several scans is not one listed more than once.
    heard: dict[str, Network] = {}
    for n in (net for scan in reversed(scans) for net in scan.networks):
        if heard.setdefault(n.bssid, n).associated is not True and n.associated is True:
            heard[n.bssid] = n
    block = {"started_at": local_time(started_at, tz), "ended_at": local_time(ended_at, tz),
             "seen_basis": "fresh", "findings_basis": basis, "n": None, "aps": [], "uncomputable": None,
             # Of the scans "n" counts: the first is the reference frame.
             "scans_by_freshness": scans_by_freshness(
                 scan_age.freshness(scan.networks, source_kind(scan.source)) for scan in scans[1:]),
             "connection_start": _connection(connection_start, mapping, list(heard.values())),
             "connection_end": _connection(connection_end, mapping, list(heard.values()))}
    if isinstance(summary, Uncomputable):
        block["uncomputable"] = summary.reason
    else:
        block["n"] = summary.n
        block["aps"] = [
            {
                "ap": _ap(mapping, ap.bssid),
                "token": _network_token(mapping, ap.bssid, ap.ssid, ap.hidden),
                "hidden": ap.hidden,
                **unnamed_key(ap.ssid, ap.hidden),
                "hidden_in_some": ap.hidden_in_some,
                "band": ap.band,
                "channel": ap.channel,
                "tokens_seen": [mapping.token_for_ssid(s) for s in ap.ssids_seen],
                "bands_seen": list(ap.bands_seen),
                "channels_seen": list(ap.channels_seen),
                "heard": ap.heard,
                "scans": ap.scans,
                "mean_signal_dbm": ap.mean_signal_dbm,
                "min_signal_dbm": ap.min_signal_dbm,
                "max_signal_dbm": ap.max_signal_dbm,
                # Per included snapshot: heard / scans; the snapshot id is dropped.
                "per_snapshot": [{"heard": times, "scans": scans_made} for _, times, scans_made in ap.per_snapshot],
            }
            for ap in summary.aps
        ]
    _put_card(payload, card)
    payload["snapshot"] = block
    payload["findings"] = tokenise_findings(findings, mapping)
    return payload, mapping


_EVENT_KEYS = {"from_bssid": "from_ap", "to_bssid": "to_ap", "bssid": "ap"}
#: An event about a multi-link connection: its links are access points, the
#: address of the whole is none and is not sent.
_EVENT_LIST_KEYS = {"from_link_bssids": "from_aps", "to_link_bssids": "to_aps"}
_EVENT_NOT_SENT = frozenset({"from_mld_address", "to_mld_address", "mld_address", "link_bssids"})


def _walk_area(digest: dict, mapping: Mapping) -> dict:
    events = []
    for e in digest["events"]:
        event = {_EVENT_KEYS.get(k, k): (_ap(mapping, v) if k in _EVENT_KEYS else v)
                 for k, v in e.items() if k not in _EVENT_NOT_SENT and k not in _EVENT_LIST_KEYS}
        event.update({name: [_ap(mapping, bssid) for bssid in e[key]]
                      for key, name in _EVENT_LIST_KEYS.items() if key in e})
        # A reconnect names one access point. Over several links it is not
        # known which: null, and beside it the list.
        if event.get("ap", "") is None and e.get("mld_address"):
            event["aps"] = [_ap(mapping, bssid) for bssid in e.get("link_bssids") or []]
        events.append(event)
    surroundings = digest.get("surroundings")
    if surroundings is not None:
        surroundings = {
            **{k: v for k, v in surroundings.items() if k != "networks"},
            "networks": [
                {"token": _unflagged_token(mapping, n.get("bssid"), n.get("ssid"), n.get("hidden")),
                 "ap": _ap(mapping, n.get("bssid")),
                 # The report's row says it only of a network without a name.
                 "hidden": n.get("hidden") is True,
                 **unnamed_key(n.get("ssid"), n.get("hidden")),
                 "band": n.get("band"), "channel": n.get("channel"),
                 "signal_dbm": n.get("signal_dbm"), "heard_count": n.get("heard_count"),
                 "same_channel": n.get("same_channel")}
                for n in surroundings.get("networks", [])
            ],
        }
    return {"connection": digest["connection"], "signal": digest["signal"],
            "events": events, "surroundings": surroundings}


def build_walktest_payload(
    areas: dict, picked_ssid: str | None = None, mapping: Mapping | None = None,
    area_names: dict | None = None, started_at=None, tz: tzinfo | None = None, card=NO_CARD,
) -> tuple[dict, Mapping]:
    """A walk-test: per area the walk-test digest, tokenised, and the walk-test
    rules.

    `areas`: area id -> walktest_report.area_report, in walking order.
    `area_names`: area id -> the name the user gave it. Area names are NOT
    sent - a room name can be a person's name ("Ayse's room") - each area
    takes the map's next area token (area_1, area_2 ... and on from there
    for a second walk-test in the same conversation) before the rules run,
    so the findings never see a name either. The name goes into the map,
    which is how an answer gets it back (deanonymise).

    `started_at` is the run's (its meta's): "walktest.started_at", a local
    time with its offset, null when not given."""
    mapping = mapping if mapping is not None else Mapping()
    names = area_names or {}
    renamed = {mapping.new_area_token(names.get(area_id)): walked for area_id, walked in areas.items()}
    findings = evaluate_walktest(renamed, picked_ssid=picked_ssid)
    block = {"started_at": local_time(started_at, tz),
             "areas": [{"area": name, **_walk_area(walktest_summary(walked), mapping)}
                       for name, walked in renamed.items()]}
    payload = {"payload_version": PAYLOAD_VERSION}
    _put_card(payload, card)
    payload.update({"walktest": block, "findings": tokenise_findings(findings, mapping)})
    # Every network the walk was connected to, by name, into the map - not
    # only the own one and the closing scan's: a typed question naming one
    # is tokenised (tokenise_text). Last, so the block above is what it
    # was and a new name takes the next number.
    for report in areas.values():
        for network in (report.get("connection") or {}).get("networks") or []:
            if network.get("ssid"):
                mapping.token_for_ssid(network["ssid"])
    return payload, mapping
