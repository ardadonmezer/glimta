"""The gate in front of ScanResult.from_dict.

A recording or an imported file is not trusted to be well formed, and
from_dict checks nothing, so validate() is where a bad record is turned away
with a reason.
"""

from __future__ import annotations

import json

import pytest

from glimta.core.models import ScanResult
from glimta.core.scan_schema import (
    CURRENT_SCHEMA,
    MIN_SUPPORTED_SCHEMA,
    ORIGINAL_SCHEMA_KEY,
    InvalidScanRecord,
    LoadedRecord,
    SchemaFromNewerGlimta,
    UnsupportedSchemaVersion,
    read_record,
    upgrade,
    validate,
)


def _valid() -> dict:
    """A minimal well-formed schema-CURRENT_SCHEMA record: one rich network,
    one sparse hidden BSS that carries only the required key."""
    return {
        "schema_version": CURRENT_SCHEMA,
        "scanned_at": "2026-08-31T12:00:00+00:00",
        "interface": "wlp2s0",
        "source": "iw:wlp2s0",
        "source_platform": "linux",
        "networks": [
            {
                "bssid": "04:d9:f5:a5:cb:88",
                "ssid": "bvj",
                "hidden": False,
                "freq_mhz": 5180,
                "band": "5",
                "channel": 36,
                "width_mhz": 80,
                "center_freq_mhz": 5210,
                "signal_dbm": -47.0,
                "generation": 5,
                "station_count": 0,
                "channel_utilisation": 24,
            },
            {"bssid": "be:dd:c2:6f:78:6a", "hidden": True},
        ],
    }


def test_a_real_scan_record_validates():
    validate(_valid())  # does not raise


def test_current_schema_matches_the_model():
    from glimta.core.models.network import SCHEMA_VERSION

    assert CURRENT_SCHEMA == SCHEMA_VERSION


def test_missing_required_key_is_reported():
    data = _valid()
    del data["scanned_at"]
    with pytest.raises(InvalidScanRecord) as exc:
        validate(data)
    assert any("scanned_at" in problem for problem in exc.value.problems)


def test_wrong_type_top_level_is_reported():
    data = _valid()
    data["networks"] = "not a list"
    with pytest.raises(InvalidScanRecord):
        validate(data)


def test_every_problem_is_collected_not_just_the_first():
    data = _valid()
    del data["scanned_at"]
    del data["source_platform"]
    with pytest.raises(InvalidScanRecord) as exc:
        validate(data)
    assert len(exc.value.problems) >= 2


def test_unknown_platform_is_rejected():
    data = _valid()
    data["source_platform"] = "os/2"
    with pytest.raises(InvalidScanRecord):
        validate(data)


def test_the_three_known_platforms_pass():
    for platform in ("linux", "windows", "android"):
        data = _valid()
        data["source_platform"] = platform
        validate(data)


def test_a_network_without_a_bssid_is_rejected():
    data = _valid()
    data["networks"][0].pop("bssid")
    with pytest.raises(InvalidScanRecord):
        validate(data)


def test_a_network_that_is_not_an_object_is_rejected():
    data = _valid()
    data["networks"].append("nope")
    with pytest.raises(InvalidScanRecord):
        validate(data)


def test_absent_optional_network_field_is_fine():
    """station_count absent means 'never measured' - a legitimate state in
    this model, not a validation failure."""
    data = _valid()
    for network in data["networks"]:
        network.pop("station_count", None)
        network.pop("channel_utilisation", None)
    validate(data)


def test_present_but_wrongly_typed_optional_field_is_rejected():
    data = _valid()
    data["networks"][0]["station_count"] = "many"
    with pytest.raises(InvalidScanRecord):
        validate(data)


def test_bool_is_not_accepted_where_an_int_is_wanted():
    data = _valid()
    data["networks"][0]["channel"] = True
    with pytest.raises(InvalidScanRecord):
        validate(data)


def test_last_seen_boottime_is_an_optional_number_field():
    """A later addition; to_dict() now writes it, and an imported file can carry it.
    A float value passes, a wrongly typed one (a string, as a bad export might
    send) is rejected before it reaches detection_rate, and its absence stays
    valid - an optional field's missing state is legitimate, no schema bump."""
    ok = _valid()
    ok["networks"][0]["last_seen_boottime_s"] = 84435.626
    validate(ok)  # does not raise

    bad = _valid()
    bad["networks"][0]["last_seen_boottime_s"] = "84435.626s"
    with pytest.raises(InvalidScanRecord) as exc:
        validate(bad)
    assert any("last_seen_boottime_s" in problem for problem in exc.value.problems)

    absent = _valid()
    for network in absent["networks"]:
        network.pop("last_seen_boottime_s", None)
    validate(absent)  # does not raise


def test_a_version_this_build_cannot_check_is_rejected():
    """Standalone validate() does not upgrade; a record that is not
    CURRENT_SCHEMA is turned away with the note to upgrade first."""
    data = _valid()
    data["schema_version"] = 99
    with pytest.raises(InvalidScanRecord) as exc:
        validate(data)
    assert any("schema_version" in problem for problem in exc.value.problems)


def test_missing_schema_version_is_rejected():
    data = _valid()
    del data["schema_version"]
    with pytest.raises(InvalidScanRecord):
        validate(data)


def test_non_object_input_is_rejected():
    with pytest.raises(InvalidScanRecord):
        validate([1, 2, 3])


# --- the upgrade chain (empty, floor at CURRENT_SCHEMA) -------------------


def test_the_chain_is_empty_and_the_floor_is_current():
    from glimta.core.scan_schema import _UPGRADERS

    assert _UPGRADERS == []
    assert MIN_SUPPORTED_SCHEMA == CURRENT_SCHEMA


def test_a_current_record_passes_through_and_is_stamped():
    data = _valid()
    out = upgrade(data)
    assert out["schema_version"] == CURRENT_SCHEMA
    assert out[ORIGINAL_SCHEMA_KEY] == CURRENT_SCHEMA
    assert out["networks"] == data["networks"]


def test_upgrade_does_not_mutate_its_input():
    data = _valid()
    before = json.dumps(data, sort_keys=True)
    upgrade(data)
    assert json.dumps(data, sort_keys=True) == before
    assert ORIGINAL_SCHEMA_KEY not in data


def test_a_pre_release_version_is_rejected():
    for old in (1, 2):
        data = _valid()
        data["schema_version"] = old
        with pytest.raises(UnsupportedSchemaVersion) as exc:
            upgrade(data)
        assert exc.value.version == old
        assert exc.value.minimum == MIN_SUPPORTED_SCHEMA


def test_a_version_from_a_newer_glimta_is_rejected():
    data = _valid()
    data["schema_version"] = CURRENT_SCHEMA + 1
    with pytest.raises(SchemaFromNewerGlimta) as exc:
        upgrade(data)
    assert exc.value.version == CURRENT_SCHEMA + 1
    assert exc.value.current == CURRENT_SCHEMA


def test_upgrade_needs_an_integer_version():
    data = _valid()
    data["schema_version"] = "3"
    with pytest.raises(InvalidScanRecord):
        upgrade(data)


def test_upgrade_output_then_validates():
    validate(upgrade(_valid()))


# --- read_record: the composed entrypoint --------------------------------


def test_read_record_returns_a_loaded_record_with_a_scanresult():
    loaded = read_record(_valid())
    assert isinstance(loaded, LoadedRecord)
    assert isinstance(loaded.result, ScanResult)
    assert loaded.original_schema_version == CURRENT_SCHEMA


def test_read_record_does_not_leak_original_schema_version_onto_the_model():
    loaded = read_record(_valid())
    assert "original_schema_version" not in loaded.result.to_dict()
    assert loaded.result.schema_version == CURRENT_SCHEMA


def test_read_record_rebuilds_networks_and_keeps_zero_end_to_end():
    loaded = read_record(_valid())
    assert len(loaded.result.networks) == 2
    assert loaded.result.networks[0].bssid == "04:d9:f5:a5:cb:88"
    assert loaded.result.networks[0].station_count == 0  # not None, all the way through


def test_read_record_rejects_a_malformed_record():
    data = _valid()
    del data["scanned_at"]
    with pytest.raises(InvalidScanRecord):
        read_record(data)


def test_read_record_rejects_a_pre_release_version_via_the_version_gate():
    """upgrade() runs first, so schema_version 2 raises UnsupportedSchemaVersion
    - not a generic InvalidScanRecord from validate()."""
    data = _valid()
    data["schema_version"] = 2
    with pytest.raises(UnsupportedSchemaVersion):
        read_record(data)


def test_read_record_rejects_a_future_version():
    data = _valid()
    data["schema_version"] = CURRENT_SCHEMA + 1
    with pytest.raises(SchemaFromNewerGlimta):
        read_record(data)


def test_read_record_does_not_mutate_its_input():
    data = _valid()
    before = json.dumps(data, sort_keys=True)
    read_record(data)
    assert json.dumps(data, sort_keys=True) == before
