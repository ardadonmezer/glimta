"""from_dict is the inverse of to_dict, and it keeps the three-way distinction
the model is built on: a field ABSENT means never measured, null means measured
but unknown, and 0 (a station count, say) is a real value. Flattening any of
those would be a quiet data loss on every recording the history viewer reads
back.
"""

from __future__ import annotations

from glimta.core.models import Network, ScanResult
from glimta.core.models.network import SCHEMA_VERSION


def _rich_network() -> Network:
    """Every field populated, including a real station_count of 0."""
    return Network(
        bssid="04:d9:f5:a5:cb:88",
        ssid="bvj",
        hidden=False,
        freq_mhz=5180,
        band="5",
        channel=36,
        channel_source="vht",
        width_mhz=80,
        center_freq_mhz=5210,
        center_freq2_mhz=None,
        center_source="vht",
        signal_dbm=-47.0,
        last_seen_boottime_s=84435.626,
        encrypted=True,
        security="WPA2",
        generation=5,
        generation_basis={"ie": "vht", "ignored": None},
        associated=True,
        vendor="ASUSTek COMPUTER INC.",
        vendor_basis="oui",
        station_count=0,
        channel_utilisation=24,
    )


def _sparse_network() -> Network:
    """A hidden BSS the scan could derive almost nothing about."""
    return Network(bssid="be:dd:c2:6f:78:6a", hidden=True)


def _scan_result() -> ScanResult:
    return ScanResult(
        networks=[_rich_network(), _sparse_network()],
        interface="wlp2s0",
        source="iw:wlp2s0",
        source_platform="linux",
        scanned_at="2026-08-31T12:00:00+00:00",
        schema_version=SCHEMA_VERSION,
    )


def test_network_roundtrips_when_rich():
    n = _rich_network()
    assert Network.from_dict(n.to_dict()).to_dict() == n.to_dict()


def test_network_roundtrips_when_sparse():
    n = _sparse_network()
    assert Network.from_dict(n.to_dict()).to_dict() == n.to_dict()


def test_from_dict_preserves_zero_against_none():
    """0 is a real station count; None means the BSS Load element was absent.
    from_dict must not turn one into the other."""
    zero = Network.from_dict(Network(bssid="a", station_count=0).to_dict())
    none = Network.from_dict(Network(bssid="b", station_count=None).to_dict())
    assert zero.station_count == 0
    assert none.station_count is None


def test_from_dict_leaves_absent_keys_to_the_dataclass_default():
    """A key missing from the dict is not a value to invent. It falls to the
    dataclass default - None for most fields, "unknown" for vendor_basis,
    False for hidden - never to a zero or an empty stand-in. associated is
    None: an absent key says nothing about the association."""
    n = Network.from_dict({"bssid": "aa:bb:cc:dd:ee:ff"})
    assert n.station_count is None
    assert n.channel_utilisation is None
    assert n.signal_dbm is None
    assert n.vendor is None
    assert n.vendor_basis == "unknown"
    assert n.hidden is False
    # Neither encrypted nor security: nothing is said about either.
    assert n.encrypted is None
    assert Network.from_dict({"bssid": "aa:bb:cc:dd:ee:ff", "security": None}).encrypted is False
    assert n.associated is None


def test_last_seen_boottime_is_omitted_from_the_dict_when_none():
    """An optional field. When it was never measured the KEY is absent from
    to_dict(), not present-with-null: an older record and a scan from an older
    iw serialise exactly as they did before, so existing tests, the schema
    check and every consumer are untouched."""
    d = Network(bssid="aa:bb:cc:dd:ee:ff").to_dict()
    assert "last_seen_boottime_s" not in d

    # And from_dict leaves an absent key at the dataclass default.
    assert Network.from_dict(d).last_seen_boottime_s is None


def test_last_seen_boottime_is_in_the_dict_and_roundtrips_when_measured():
    n = Network(bssid="aa:bb:cc:dd:ee:ff", last_seen_boottime_s=696.493)
    d = n.to_dict()
    assert d["last_seen_boottime_s"] == 696.493
    assert Network.from_dict(d).last_seen_boottime_s == 696.493
    assert Network.from_dict(d).to_dict() == d


def test_from_dict_ignores_unknown_keys():
    """A record from a newer schema carries keys this build has never heard of.
    from_dict drops them rather than crashing; the version check upstream is
    what explains the mismatch to the user."""
    n = Network.from_dict({"bssid": "aa:bb:cc:dd:ee:ff", "future_field": 123})
    assert n.bssid == "aa:bb:cc:dd:ee:ff"


def test_scanresult_roundtrips():
    r = _scan_result()
    assert ScanResult.from_dict(r.to_dict()).to_dict() == r.to_dict()


def test_scanresult_from_dict_rebuilds_networks_as_objects():
    r = ScanResult.from_dict(_scan_result().to_dict())
    assert len(r.networks) == 2
    assert all(isinstance(n, Network) for n in r.networks)


def test_scanresult_from_dict_keeps_the_records_platform():
    """An android file stays android: from_dict reads source_platform from the
    record, it does not relabel."""
    data = _scan_result().to_dict()
    data["source_platform"] = "android"
    assert ScanResult.from_dict(data).source_platform == "android"


def test_scanresult_from_dict_keeps_the_records_schema_version():
    """An old record keeps its own version number; from_dict does not stamp it
    with the current one."""
    data = _scan_result().to_dict()
    data["schema_version"] = 99
    assert ScanResult.from_dict(data).schema_version == 99
