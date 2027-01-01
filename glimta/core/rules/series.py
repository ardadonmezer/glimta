"""Series rules over an auto-scan session summary. The input is
glimta.core.session_summary.SessionSummary, read only.

"Seen" there means LISTED in a scan, and the connected AP stays listed for as
long as it is connected - so its presence then is no evidence.

Identifiers sit under key names the payload tokeniser knows: a BSSID
under "ap" or a key ending in "_ap", a channel under a key ending in
"_channel". Its ABSENCE
is: an AP can only go missing while it is not the connected one, so
series.own_absent covers every own AP, the connected one included.
"""

from __future__ import annotations

from collections import Counter

from glimta.core.connections import NOT_CONNECTED, UNKNOWN
from glimta.core.network_name import name_state
from glimta.core.rules import constants as c
from glimta.core.rules.model import (
    NO_OWN_NETWORK,
    OWN_BASIS_LINK,
    OWN_BASIS_NONE,
    OWN_BASIS_USER_PICK,
    SIGNAL_UNKNOWN,
    SINGLE_SCAN,
    Findings,
    OwnNetwork,
    Result,
    computed,
    nameless_reason,
    unknown,
)

CATALOG_SERIES = (
    "series.interval",
    "series.own_channel_change",
    "series.own_absent",
    "series.own_signal_range",
    "series.connection",
)

#: A pattern A -> B -> A seen at least this often is back_and_forth.
BACK_AND_FORTH_MIN = 2


def own_network(summary, picked_ssid: str | None = None) -> OwnNetwork:
    """The SSID of the AP the scans were connected to, most often (ties: the
    first one connected). A connected network without a name is known by its
    BSSIDs, like the single-scan rules' own network without one; whether it is
    hidden is what its first BSSID's entry says, the one its token stands for. A scan with
    two connections to different networks chooses none (connections.own). No
    connection that chooses one: the network the user picked, if any."""
    by_bssid = {ap.bssid: ap for ap in summary.aps}

    def name(bssid):
        ap = by_bssid.get(bssid)
        return ap.ssid if ap is not None and not ap.hidden else None

    connected = [s.own_bssids for s in summary.scans if s.own_bssids]
    if connected:
        names = Counter(next((n for n in map(name, bssids) if n is not None), None) for bssids in connected)
        ssid = names.most_common(1)[0][0]
        if ssid is None:
            nameless = tuple(dict.fromkeys(b for bssids in connected for b in bssids if name(b) is None))
            first = by_bssid.get(nameless[0])
            state = name_state(None, first.hidden if first is not None else None)
            return OwnNetwork(basis=OWN_BASIS_LINK, nameless=nameless_reason(state), bssids=nameless)
        return OwnNetwork(ssid=ssid, basis=OWN_BASIS_LINK)
    if picked_ssid is not None:
        return OwnNetwork(ssid=picked_ssid, basis=OWN_BASIS_USER_PICK)
    return OwnNetwork(basis=OWN_BASIS_NONE)


def _own_aps(summary, own: OwnNetwork):
    return [ap for ap in summary.aps if own.ssid is not None and ap.ssid == own.ssid and not ap.hidden]


def _own_reason(summary, own: OwnNetwork) -> str | None:
    if own.nameless:
        return own.nameless
    if not _own_aps(summary, own):
        return NO_OWN_NETWORK
    return None


def _clock(summary) -> dict[float, str]:
    return {s.t_s: s.local_hhmm for s in summary.scans}


def series_interval(summary) -> Result:
    if summary.scan_count < 2:
        return unknown(SINGLE_SCAN)
    return computed({
        "interval_s_median": summary.interval_s_median,
        "scan_count": summary.scan_count,
        "duration_s": summary.duration_s,
        "seen_basis": summary.seen_basis,
    })


def series_own_channel_change(summary, own: OwnNetwork) -> Result:
    if summary.scan_count < 2:
        return unknown(SINGLE_SCAN)
    reason = _own_reason(summary, own)
    if reason:
        return unknown(reason)
    clock = _clock(summary)
    changes = [
        {"ap": ap.bssid, "t_s": ch.t_s, "local_hhmm": clock.get(ch.t_s),
         "from_channel": ch.from_channel, "to_channel": ch.to_channel}
        for ap in _own_aps(summary, own)
        for ch in ap.channel_changes
    ]
    changes.sort(key=lambda row: row["t_s"])
    return computed({"changes": changes})


def series_own_absent(summary, own: OwnNetwork) -> Result:
    """Absences of every own AP. An absence can only happen while the AP is
    not the connected one - the connected AP stays listed - so every absence
    is evidence. was_connected_before: the scan just before the absence had
    this AP marked as connected (the connection ended and the AP went); None
    when that scan does not say whether it was.

    all_own_absent_together: some run of >= 2 consecutive scans in which
    EVERY own AP (connected ones included - here the question is whether
    the whole network was gone) sits inside one of its absences."""
    if summary.scan_count < 2:
        return unknown(SINGLE_SCAN)
    reason = _own_reason(summary, own)
    if reason:
        return unknown(reason)
    clock = _clock(summary)
    aps = _own_aps(summary, own)
    entry_at = {s.t_s: s for s in summary.scans}
    times_list = [s.t_s for s in summary.scans]
    rows = []
    for ap in aps:
        for a in ap.absences:
            start = times_list.index(a.from_t_s)
            before = entry_at[times_list[start - 1]]  # an absence is listed before
            was_connected = None if ap.bssid in before.unknown_bssids else ap.bssid in before.connected_bssids
            rows.append({"ap": ap.bssid, "from_t_s": a.from_t_s, "to_t_s": a.to_t_s,
                         "from_hhmm": clock.get(a.from_t_s), "to_hhmm": clock.get(a.to_t_s),
                         "missed": a.missed, "was_connected_before": was_connected})
    rows.sort(key=lambda row: (row["from_t_s"], row["ap"]))

    times = [s.t_s for s in summary.scans]
    gone = [
        all(any(absence.from_t_s <= t <= absence.to_t_s for absence in entry.absences) for entry in aps)
        for t in times
    ]
    together = []
    i = 0
    while i < len(gone):
        if not gone[i]:
            i += 1
            continue
        start = i
        while i < len(gone) and gone[i]:
            i += 1
        if i - start >= 2:
            together.append({"from_t_s": times[start], "to_t_s": times[i - 1], "missed": i - start})
    flags = ["all_own_absent_together"] if together else []
    return computed({"absences": rows, "all_own_absent": together}, flags=flags)


def series_own_signal_range(summary, own: OwnNetwork) -> Result:
    """unstable at a range of UNSTABLE_RANGE_DB or more on any own AP. Whether
    the device stood still is the user's statement; it is not asserted here."""
    if summary.scan_count < 2:
        return unknown(SINGLE_SCAN)
    reason = _own_reason(summary, own)
    if reason:
        return unknown(reason)
    rows = []
    for ap in _own_aps(summary, own):
        if ap.signal_min_dbm is None or ap.signal_max_dbm is None:
            rows.append({"ap": ap.bssid, "min_dbm": None, "max_dbm": None, "range_db": None, "class": None})
            continue
        span = ap.signal_max_dbm - ap.signal_min_dbm
        rows.append({"ap": ap.bssid, "min_dbm": ap.signal_min_dbm, "max_dbm": ap.signal_max_dbm,
                     "range_db": span,
                     "class": "unstable" if span >= c.UNSTABLE_RANGE_DB else "stable"})
    classes = [row["class"] for row in rows if row["class"] is not None]
    if not classes:
        return unknown(SIGNAL_UNKNOWN)
    # "per_ap", not "aps": "aps" is a BSSID key to the payload tokeniser.
    return computed({"per_ap": rows}, "unstable" if "unstable" in classes else "stable")


def series_connection(summary) -> Result:
    """The connected AP per scan (the scan's associated marks), its switches,
    the scans with no connection, and apart from those the scans that do not
    say whether there was one. A switch is a change of connection, not of the
    link a multi-link connection is shown by. back_and_forth: A -> B -> A seen
    at least twice in the run of connections (a gap with no connection, an
    unknown one or two at once in between does not break a pattern)."""
    if summary.scan_count < 2:
        return unknown(SINGLE_SCAN)
    per_scan = [{"t_s": scan.t_s, "local_hhmm": scan.local_hhmm, "ap": scan.connected_bssid}
                for scan in summary.scans]
    runs: list[str] = []
    switches = []
    last_ap = None
    for s in summary.scans:
        if s.connection_key is None:
            continue
        if runs and runs[-1] != s.connection_key:
            switches.append({"t_s": s.t_s, "local_hhmm": s.local_hhmm,
                             "from_ap": last_ap, "to_ap": s.connected_bssid})
        if not runs or runs[-1] != s.connection_key:
            runs.append(s.connection_key)
        last_ap = s.connected_bssid
    patterns = sum(1 for i in range(len(runs) - 2) if runs[i] == runs[i + 2] != runs[i + 1])

    def scans_in(state):
        return [{"t_s": s.t_s, "local_hhmm": s.local_hhmm} for s in summary.scans if s.connection == state]

    flags = ["back_and_forth"] if patterns >= BACK_AND_FORTH_MIN else []
    return computed({"per_scan": per_scan, "switches": switches, "not_connected": scans_in(NOT_CONNECTED),
                     "connection_unknown": scans_in(UNKNOWN),
                     "back_and_forth_count": patterns}, flags=flags)


def evaluate_series(summary, picked_ssid: str | None = None) -> Findings:
    own = own_network(summary, picked_ssid)
    results = {
        "series.interval": series_interval(summary),
        "series.own_channel_change": series_own_channel_change(summary, own),
        "series.own_absent": series_own_absent(summary, own),
        "series.own_signal_range": series_own_signal_range(summary, own),
        "series.connection": series_connection(summary),
    }
    return Findings(subject=own, results=results)
