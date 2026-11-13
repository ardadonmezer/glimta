"""Every BSSID in the series and walk-test findings sits under a key the
payload tokeniser knows - found by walking the findings, not by
trusting a list someone kept by hand.

The scenarios use MAC-shaped BSSIDs and exercise every rule that can put
one in its output: channel changes, switches, absences, roams, drops with an
alternative, sticky areas.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from glimta.core.hedy_payload import BSSID_KEYS
from glimta.core.models import Network, ScanResult
from glimta.core.rules import evaluate_series, evaluate_walktest
from glimta.core.session_summary import summarize_session
from glimta.core.walktest_report import area_report
from test_rules_walk import _net, _run_of, _s

MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
T0 = datetime(2026, 9, 29, 8, 0, 0, tzinfo=timezone.utc)
A1, A2, A3 = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
WA, WB = "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"


def _keys_holding(value, key=None, found=None):
    """{key: kinds} for every key whose value (or list item) is a MAC."""
    found = {} if found is None else found
    if isinstance(value, dict):
        for k, v in value.items():
            _keys_holding(v, k, found)
    elif isinstance(value, list):
        for v in value:
            _keys_holding(v, key, found)
    elif isinstance(value, str) and MAC.match(value):
        found.setdefault(key, 0)
        found[key] += 1
    return found


def _channel_values(value, key=None, out=None):
    out = [] if out is None else out
    if isinstance(value, dict):
        for k, v in value.items():
            _channel_values(v, k, out)
    elif isinstance(value, list):
        for v in value:
            _channel_values(v, key, out)
    elif key is not None and key.endswith("_channel"):
        out.append(value)
    return out


def _n(bssid, channel=36, assoc=False):
    return Network(bssid=bssid, ssid="home", band="5", channel=channel, freq_mhz=5000 + 5 * channel,
                   signal_dbm=-60.0, associated=assoc)


def _series_findings():
    plan = [
        [_n(A1, assoc=True), _n(A2), _n(A3)],
        [_n(A1), _n(A2, assoc=True), _n(A3)],
        [_n(A1, assoc=True), _n(A2)],
        [_n(A1), _n(A2, assoc=True)],
        [_n(A1, assoc=True), _n(A2, channel=40), _n(A3)],
    ]
    scans = [ScanResult(networks=nets, scanned_at=(T0 + timedelta(seconds=30 * i)).isoformat())
             for i, nets in enumerate(plan)]
    return evaluate_series(summarize_session(scans, tz=timezone.utc)).to_dict()["results"]


def _walk_findings():
    roaming = _run_of(WA, 0, 5, dbm=-76.0) + _run_of(WB, 5, 10) + _run_of(WA, 10, 20)
    dropping = _run_of(WA, 0, 5) + [_s(5, connected=False), _s(6, connected=False)] + _run_of(WA, 7, 10)
    sticky = _run_of(WA, 0, 10, dbm=-80.0)
    one = evaluate_walktest({
        "salon": area_report(roaming),
        "mutfak": area_report(dropping, scan_networks=[_net(WA, -60.0), _net(WB, -70.0)]),
    }).to_dict()["results"]
    two = evaluate_walktest({
        "yatak": area_report(sticky, scan_networks=[_net(WA, -80.0), _net(WB, -65.0)]),
    }).to_dict()["results"]
    return one, two


def test_series_bssids_are_under_known_keys():
    found = _keys_holding(_series_findings())
    assert set(found) == {"ap", "from_ap", "to_ap"}   # changes/absences/range rows, switches
    assert set(found) <= BSSID_KEYS


def test_walk_bssids_are_under_known_keys():
    one, two = _walk_findings()
    found = {**_keys_holding(one), **_keys_holding(two)}
    assert set(found) == {"ap", "from_ap", "to_ap", "alternative_ap", "better_ap"}
    assert set(found) <= BSSID_KEYS


def _under_bssid_keys(value, under=False, out=None):
    """Every string leaf the tokeniser would treat as a BSSID."""
    out = [] if out is None else out
    if isinstance(value, dict):
        for k, v in value.items():
            _under_bssid_keys(v, under or k in BSSID_KEYS, out)
    elif isinstance(value, list):
        for v in value:
            _under_bssid_keys(v, under, out)
    elif under and isinstance(value, str):
        out.append(value)
    return out


def test_nothing_but_bssids_sits_under_a_bssid_key():
    """The reverse direction: a key the tokeniser trusts must hold BSSIDs
    only. series.own_signal_range once kept its rows under "aps", and the
    class "stable" came out as an ap token."""
    from test_rules_foundation import PAIRS, scan_and_link
    from glimta.core.rules import evaluate_scan

    one, two = _walk_findings()
    sources = [_series_findings(), one, two]
    for key in PAIRS:
        networks, link = scan_and_link(key)
        sources.append(evaluate_scan(networks, link).to_dict()["results"])
    leaves = [leaf for src in sources for leaf in _under_bssid_keys(src)]
    assert leaves and all(MAC.match(leaf) for leaf in leaves), [x for x in leaves if not MAC.match(x)]


def test_channels_are_under_channel_keys():
    values = _channel_values(_series_findings())
    assert values == [36, 40]
