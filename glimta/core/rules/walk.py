"""Walk-test rules: findings over a walk-test's areas, in walking order.

Input: the walk-test's areas in walking order, each the area_report of
glimta.core.walktest_report (area id -> report). The rules read the
digest of each report (session_summary.walktest_summary); the one thing the
digest leaves out - which network the samples were connected to - comes
from the report's connection.networks, read only.

Identifiers sit under key names the payload tokeniser knows: a BSSID
under "ap" or a key ending in "_ap".

t_s is area-relative. Areas are separate walks with pauses between them, so
nothing that compares times (ping-pong) crosses an area boundary.
"""

from __future__ import annotations

from collections import Counter

from glimta.core.network_name import name_state
from glimta.core.rules import constants as c
from glimta.core.rules.model import (
    NO_OWN_NETWORK,
    NO_WALKTEST,
    OWN_BASIS_LINK,
    OWN_BASIS_NONE,
    OWN_BASIS_USER_PICK,
    Findings,
    OwnNetwork,
    Result,
    computed,
    nameless_reason,
    unknown,
)
from glimta.core.rules.single import signal_class
from glimta.core.session_summary import walktest_summary

CATALOG_WALK = (
    "walk.roams",
    "walk.ping_pong",
    "walk.drop_instead_of_roam",
    "walk.sticky",
    "walk.areas",
)


def _bssids(row: dict, side: str = "") -> list[str]:
    """The BSSIDs a connection's row, or one side of an event, names: the
    links of a multi-link connection, else the one."""
    return row.get(f"{side}link_bssids") or [b for b in [row.get(f"{side}bssid")] if b]


def _key(event: dict, side: str) -> str | None:
    """The connection's identity on that side (ConnectionIdentity.key)."""
    return event.get(f"{side}mld_address") or event.get(f"{side}bssid")


def _aps(event: dict, *sides: str) -> dict:
    """from_ap and to_ap of an event. Of a multi-link connection it is not
    known which link was used: null, and from_aps or to_aps lists them."""
    out = {f"{side}_ap": event.get(f"{side}_bssid") for side in sides}
    out.update({f"{side}_aps": list(event.get(f"{side}_link_bssids") or [])
                for side in sides if event.get(f"{side}_mld_address")})
    return out


def _in_use(net: dict, bssids: set[str], keys: set[str]) -> bool:
    """A row of the closing scan is a connection's own: its access point, or
    any link of a multi-link one."""
    return net.get("bssid") in bssids or net.get("mld_address") in keys


def own_network(areas: dict, picked_ssid: str | None = None) -> OwnNetwork:
    """The SSID the samples were connected to, weighted by connected time
    across the areas (ties: the first one). A network without a name is known
    by its BSSIDs; whether it is hidden is what its first row says, the one
    its token stands for (a row without `hidden` does not say). A multi-link
    connection's BSSIDs are its links'. Never connected: the network the user
    picked, if any."""
    seconds: Counter = Counter()
    nameless: dict[str, bool | None] = {}
    for report in areas.values():
        for net in report.get("connection", {}).get("networks", []):
            seconds[net.get("ssid")] += net.get("connected_s") or 0.0
            if net.get("ssid") is None:
                for bssid in _bssids(net):
                    nameless.setdefault(bssid, net.get("hidden"))
    if seconds:
        ssid = seconds.most_common(1)[0][0]
        if ssid is None:
            state = name_state(None, next(iter(nameless.values()), None))
            return OwnNetwork(basis=OWN_BASIS_LINK, nameless=nameless_reason(state), bssids=tuple(nameless))
        return OwnNetwork(ssid=ssid, basis=OWN_BASIS_LINK)
    if picked_ssid is not None:
        return OwnNetwork(ssid=picked_ssid, basis=OWN_BASIS_USER_PICK)
    return OwnNetwork(basis=OWN_BASIS_NONE)


def _own_reason(own: OwnNetwork) -> str | None:
    if own.nameless:
        return own.nameless
    if own.ssid is None:
        return NO_OWN_NETWORK
    return None


def _events(digests: dict, kind: str):
    for area, digest in digests.items():
        for event in digest["events"]:
            if event["kind"] == kind:
                yield area, event


def walk_roams(digests: dict) -> Result:
    """Every roam; late when the signal it left at was below LATE_ROAM_DBM.
    A roam with no signal before it is not late, and says so."""
    rows = []
    for area, e in _events(digests, "roam"):
        dbm = e.get("from_dbm")
        rows.append({"area": area, "t_s": e["t_s"], **_aps(e, "from", "to"), "from_dbm": dbm,
                     "late": dbm is not None and dbm < c.LATE_ROAM_DBM,
                     "from_dbm_unknown": dbm is None})
    late = sum(r["late"] for r in rows)
    return computed({"roams": rows, "late_count": late}, flags=["late"] if late else [])


def walk_ping_pong(digests: dict) -> Result:
    """Returns to an AP left less than PINGPONG_S earlier, within one area.
    ping_pong when there is more than one such return in the walk-test. A
    multi-link connection is told apart by its own address; where its link is
    not known `ap` is null and `aps` lists its links."""
    returns = []
    for area, digest in digests.items():
        left_at: dict[str, float] = {}
        for e in digest["events"]:
            if e["kind"] != "roam":
                continue
            to, t = _key(e, "to_"), e["t_s"]
            if to in left_at and t - left_at[to] < c.PINGPONG_S:
                ap = e.get("to_bssid")
                links = {"aps": list(e.get("to_link_bssids") or [])} if ap is None and e.get("to_mld_address") else {}
                returns.append({"area": area, "t_s": t, "ap": ap, **links, "after_s": t - left_at[to]})
            left = _key(e, "from_")
            if left is not None:
                left_at[left] = t
    return computed({"returns": returns}, "ping_pong" if len(returns) > 1 else "no")


def _surroundings(digest: dict) -> list[dict] | None:
    s = digest.get("surroundings")
    return None if s is None else s.get("networks", [])


def _connected(report: dict) -> tuple[set[str], set[str]]:
    """The BSSIDs the area was connected to, and the multi-link connections'
    own addresses."""
    networks = report.get("connection", {}).get("networks", [])
    return {b for n in networks for b in _bssids(n)}, {n["mld_address"] for n in networks if n.get("mld_address")}


def walk_drop_instead_of_roam(digests: dict, own: OwnNetwork) -> Result:
    """A drop where the area's closing scan lists ANOTHER own BSS (not the
    one it dropped from, nor another link of that connection) at DROP_ALT_OWN_DBM or stronger: the device could
    have roamed. An area without a closing scan cannot decide its drops;
    they are listed as undecided, and they alone never make a yes. Every
    listed drop carries to_ap: where the device landed (null if nowhere)."""
    reason = _own_reason(own)
    if reason:
        return unknown(reason)
    found, undecided = [], []
    for area, e in _events(digests, "drop"):
        nets = _surroundings(digests[area])
        if nets is None:
            undecided.append({"area": area, "t_s": e["t_s"], **_aps(e, "to")})
            continue
        left = set(_bssids(e, "from_")), {e["from_mld_address"]} if e.get("from_mld_address") else set()
        alternatives = [
            n for n in nets
            if n.get("ssid") == own.ssid and not _in_use(n, *left)
            and n.get("signal_dbm") is not None and n["signal_dbm"] >= c.DROP_ALT_OWN_DBM
        ]
        if alternatives:
            best = max(alternatives, key=lambda n: n["signal_dbm"])
            found.append({"area": area, "t_s": e["t_s"], **_aps(e, "from", "to"),
                          "alternative_ap": best["bssid"], "alternative_dbm": best["signal_dbm"]})
    return computed({"drops": found, "undecided": undecided}, "yes" if found else "no")


def walk_sticky(digests: dict, reports: dict, own: OwnNetwork) -> Result:
    """No roam anywhere in the walk-test, and an area whose mean connected
    signal is below DROP_PRONE_DBM while its closing scan lists an own BSS
    (not one the device was connected to there, nor a link of such a connection) at least OWN_BETTER_DB
    stronger than that mean.

    The condition is the same on every band (rules_version 2): 6 GHz reads a
    few dB lower than 5 GHz in the same place, and the OWN_BETTER_DB margin
    covers that. The evidence carries the bands so the reader can see a
    cross-band case: ``connected_band`` (the closing scan's, as surroundings
    has it), ``better_band`` and ``better_by_db`` (better_dbm - mean_dbm,
    rounded like the mean). A band that is not known is null."""
    reason = _own_reason(own)
    if reason:
        return unknown(reason)
    roams = sum(1 for _ in _events(digests, "roam"))
    candidates, undecided = [], []
    for area, digest in digests.items():
        mean = digest["signal"]["mean_dbm"]
        if mean is None or mean >= c.DROP_PRONE_DBM:
            continue
        nets = _surroundings(digest)
        if nets is None:
            undecided.append(area)
            continue
        connected = _connected(reports[area])
        better = [n for n in nets
                  if n.get("ssid") == own.ssid and not _in_use(n, *connected)
                  and n.get("signal_dbm") is not None
                  and n["signal_dbm"] - mean >= c.OWN_BETTER_DB]
        if better:
            best = max(better, key=lambda n: n["signal_dbm"])
            candidates.append({"area": area, "mean_dbm": mean, "better_ap": best["bssid"],
                               "better_dbm": best["signal_dbm"],
                               "better_by_db": round(best["signal_dbm"] - mean, 1),
                               "connected_band": digest["surroundings"].get("connected_band"),
                               "better_band": best.get("band")})
    sticky = roams == 0 and bool(candidates)
    return computed({"roam_count": roams, "areas": candidates, "undecided": undecided},
                    "sticky" if sticky else "no")


def walk_areas(digests: dict) -> Result:
    rows = []
    for area, digest in digests.items():
        sig = digest["signal"]
        mean = sig["mean_dbm"]
        rows.append({
            "area": area,
            "connected_ratio": digest["connection"]["ratio"],
            "signal_min_dbm": sig["min_dbm"],
            "signal_mean_dbm": mean,
            "signal_max_dbm": sig["max_dbm"],
            "class": signal_class(mean) if mean is not None else None,
            "drops": (digest["connection"]["drops"] or {}).get("count"),
        })
    return computed({"areas": rows})


def evaluate_walktest(areas: dict, picked_ssid: str | None = None) -> Findings:
    """`areas`: area id -> walktest_report.area_report, in walking order."""
    own = own_network(areas, picked_ssid)
    if not areas:
        return Findings(subject=own, results={rule: unknown(NO_WALKTEST) for rule in CATALOG_WALK})
    digests = {area: walktest_summary(report) for area, report in areas.items()}
    results = {
        "walk.roams": walk_roams(digests),
        "walk.ping_pong": walk_ping_pong(digests),
        "walk.drop_instead_of_roam": walk_drop_instead_of_roam(digests, own),
        "walk.sticky": walk_sticky(digests, areas, own),
        "walk.areas": walk_areas(digests),
    }
    return Findings(subject=own, results=results)
