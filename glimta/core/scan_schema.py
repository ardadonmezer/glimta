"""Reading a scan record back from disk: check its shape, then let the model
rebuild it.

The history viewer reads recordings the recorder wrote and files a user
imported. Neither is trusted to be well formed - a truncated write, a
hand-edited file, an export from another tool - and
``glimta.core.models.ScanResult.from_dict`` is deliberately trusting: it
invents nothing and checks nothing. So this module is the only gate.

No jsonschema, no new dependency. The checks are a short list of required keys
and type predicates, one list per schema version; adding a version adds a
list and changes no shape.

Errors carry data, not sentences - the same rule as
``glimta/core/scanner/errors.py``, for the same reasons: the wording has to be
translatable, and more than one surface will end up phrasing it.
"""

from __future__ import annotations

from dataclasses import dataclass

from glimta.core import bounds
from glimta.core.models import SCHEMA_VERSION, ScanResult

#: The schema version this build writes and knows how to validate.
CURRENT_SCHEMA = SCHEMA_VERSION

#: The oldest schema version the read path accepts. It is CURRENT_SCHEMA on
#: purpose: no released Glimta ever wrote schema_version 1 or 2, no such file
#: exists, and the field-by-field shape of those versions is documented nowhere
#: - only the deltas. An upgrader for them would be reconstruction by
#: guesswork. When a real bump happens after the first public release, it lands
#: with an _UPGRADERS step and this floor stays where it is.
MIN_SUPPORTED_SCHEMA = 3

#: Platforms a scan record may declare.
SUPPORTED_PLATFORMS = ("linux", "windows", "android")

#: The key upgrade() stamps onto a record so a later reader can say why a field
#: is unknown ("this came from schema N, which had no such field").
ORIGINAL_SCHEMA_KEY = "original_schema_version"


class ScanRecordError(Exception):
    """A scan record could not be read. Carries the facts of what is wrong;
    the wording belongs to whoever shows it."""

    fields: tuple[str, ...] = ()

    def __str__(self) -> str:
        shown = ", ".join(f"{name}={getattr(self, name)!r}" for name in self.fields)
        return f"{type(self).__name__}({shown})"


class InvalidScanRecord(ScanRecordError):
    """Not a schema-CURRENT_SCHEMA scan: a required key is missing, a value has
    the wrong type, or the version is not one this build can check.

    ``problems`` lists every fault found in one pass, not just the first - a
    hand-edited file is easier to fix from the whole list.
    """

    fields = ("problems",)

    def __init__(self, problems: list[str]) -> None:
        self.problems = list(problems)
        super().__init__()


class UnsupportedSchemaVersion(ScanRecordError):
    """schema_version is below MIN_SUPPORTED_SCHEMA. That version was never part
    of a released Glimta, its shape is not known, and there is no upgrader for
    it."""

    fields = ("version", "minimum")

    def __init__(self, version: int, minimum: int) -> None:
        self.version = version
        self.minimum = minimum
        super().__init__()


class SchemaFromNewerGlimta(ScanRecordError):
    """schema_version is above CURRENT_SCHEMA. The file was written by a newer
    Glimta; there is no downgrade."""

    fields = ("version", "current")

    def __init__(self, version: int, current: int) -> None:
        self.version = version
        self.current = current
        super().__init__()


def _is_int(value: object) -> bool:
    # bool is an int subclass; a channel or a station count is never True/False.
    return isinstance(value, int) and not isinstance(value, bool)


def _int_or_none(value: object) -> bool:
    return value is None or _is_int(value)


def _str_or_none(value: object) -> bool:
    return value is None or isinstance(value, str)


def _bool_or_none(value: object) -> bool:
    return value is None or isinstance(value, bool)


def _str_list_or_none(value: object) -> bool:
    return value is None or (isinstance(value, list) and all(isinstance(v, str) for v in value))


def _number_or_none(value: object) -> bool:
    return value is None or (
        isinstance(value, (int, float)) and not isinstance(value, bool)
    )


# One spec per schema version. A REQUIRED key must be present and pass its
# predicate. An OPTIONAL key is checked only when present, because "absent" is
# a real state in this model - it means "never measured", which is distinct
# from a null "measured, unknown", and the recorder is allowed to omit a field
# it never had.
_TOP_REQUIRED = {
    3: {
        "scanned_at": lambda v: isinstance(v, str),
        "source_platform": lambda v: v in SUPPORTED_PLATFORMS,
        "networks": lambda v: isinstance(v, list),
    },
}
_TOP_OPTIONAL = {
    3: {
        "interface": _str_or_none,
        "source": _str_or_none,
    },
}
_NETWORK_REQUIRED = {
    3: {
        "bssid": lambda v: isinstance(v, str),
    },
}
_NETWORK_OPTIONAL = {
    3: {
        "ssid": _str_or_none,
        "hidden": lambda v: isinstance(v, bool),
        "freq_mhz": _int_or_none,
        "band": _str_or_none,
        "channel": _int_or_none,
        "width_mhz": _int_or_none,
        "center_freq_mhz": _int_or_none,
        "signal_dbm": _number_or_none,
        "last_seen_boottime_s": _number_or_none,
        "generation": _int_or_none,
        "station_count": _int_or_none,
        "channel_utilisation": _int_or_none,
        # RSN details, WPS, 802.11k/v/r. Absent in older records.
        "mfp": _str_or_none,
        "group_cipher": _str_or_none,
        "pairwise_ciphers": _str_list_or_none,
        "akm_suites": _str_list_or_none,
        "wps": _bool_or_none,
        "rm_neighbor_report": _bool_or_none,
        "bss_transition": _bool_or_none,
        "ft": _bool_or_none,
    },
}


def validate(data: object) -> None:
    """Raise ``InvalidScanRecord`` unless ``data`` is a schema-CURRENT_SCHEMA scan.

    Standalone gate: it does NOT upgrade. A record whose ``schema_version`` is
    not CURRENT_SCHEMA is rejected here, with the note to upgrade first; in the
    read pipeline ``read_record`` runs the upgrade chain before this, so by the
    time ``validate`` sees the record its version is CURRENT_SCHEMA.
    """
    if not isinstance(data, dict):
        raise InvalidScanRecord([f"not an object: {type(data).__name__}"])

    problems: list[str] = []

    version = data.get("schema_version")
    if not _is_int(version):
        problems.append("schema_version missing or not an integer")
    elif version != CURRENT_SCHEMA:
        problems.append(
            f"schema_version {version}, this build validates {CURRENT_SCHEMA} "
            "(run upgrade() first)"
        )

    # Structure is checked against the current spec whatever the version field
    # says, so a v3-shaped record carrying the wrong number reports only the
    # version problem rather than a cascade of spurious ones.
    for key, ok in _TOP_REQUIRED[CURRENT_SCHEMA].items():
        if key not in data:
            problems.append(f"missing {key}")
        elif not ok(data[key]):
            problems.append(f"{key} has the wrong type: {data[key]!r}")
    for key, ok in _TOP_OPTIONAL[CURRENT_SCHEMA].items():
        if key in data and not ok(data[key]):
            problems.append(f"{key} has the wrong type: {data[key]!r}")

    networks = data.get("networks")
    if isinstance(networks, list):
        net_required = _NETWORK_REQUIRED[CURRENT_SCHEMA]
        net_optional = _NETWORK_OPTIONAL[CURRENT_SCHEMA]
        for index, network in enumerate(networks):
            if not isinstance(network, dict):
                problems.append(f"networks[{index}] is not an object")
                continue
            for key, ok in net_required.items():
                if key not in network:
                    problems.append(f"networks[{index}] missing {key}")
                elif not ok(network[key]):
                    problems.append(
                        f"networks[{index}].{key} has the wrong type: {network[key]!r}"
                    )
            for key, ok in net_optional.items():
                if key in network and not ok(network[key]):
                    problems.append(
                        f"networks[{index}].{key} has the wrong type: {network[key]!r}"
                    )

    if problems:
        raise InvalidScanRecord(problems)


# The upgrade chain. Each step is Callable[[int, dict], tuple[int, dict]]: it
# takes (from_version, record), returns (to_version, upgraded_record), and by
# contract INVENTS NOTHING - a field the older version did not carry becomes
# null, never a default value. The list is empty and stays that way until a
# schema bump after the first public release brings its own step.
_UPGRADERS: list = []


def upgrade(data: dict) -> dict:
    """Bring a scan record up to CURRENT_SCHEMA in memory, or reject it.

    Never rewrites the file on disk. Returns a NEW dict; the input is left
    untouched. ``ORIGINAL_SCHEMA_KEY`` is stamped on so a later reader can
    explain why a field is unknown.

    Version gate:
      - below ``MIN_SUPPORTED_SCHEMA``  -> ``UnsupportedSchemaVersion``
      - above ``CURRENT_SCHEMA``        -> ``SchemaFromNewerGlimta``
    With the chain empty and the floor equal to CURRENT_SCHEMA, the only
    version that passes is CURRENT_SCHEMA itself; the loop below is written for
    the day that changes.
    """
    if not isinstance(data, dict):
        raise InvalidScanRecord([f"not an object: {type(data).__name__}"])

    version = data.get("schema_version")
    if not _is_int(version):
        raise InvalidScanRecord(["schema_version missing or not an integer"])
    if version < MIN_SUPPORTED_SCHEMA:
        raise UnsupportedSchemaVersion(version, MIN_SUPPORTED_SCHEMA)
    if version > CURRENT_SCHEMA:
        raise SchemaFromNewerGlimta(version, CURRENT_SCHEMA)

    record = dict(data)
    record[ORIGINAL_SCHEMA_KEY] = version

    step_version = version
    for step in _UPGRADERS:  # empty today (MIN == CURRENT), so this never runs
        step_version, record = step(step_version, record)

    record["schema_version"] = CURRENT_SCHEMA
    return record


@dataclass(frozen=True)
class LoadedRecord:
    """A scan record read from disk: the model, plus where it came from.

    ``original_schema_version`` rides alongside rather than inside
    ``ScanResult`` - it is a fact about this READ, not about the scan, and
    putting it on the model would leak it into ``to_dict()`` and every export.
    The history route carries it in the response envelope instead.
    """

    result: ScanResult
    original_schema_version: int


#: Every number of a stored network and the range it must be in. The types
#: are validate()'s; this is about values of the right type.
_NETWORK_BOUNDS = {
    "freq_mhz": bounds.frequency_mhz,
    "channel": bounds.octet,
    "width_mhz": bounds.channel_width_mhz,
    "center_freq_mhz": bounds.frequency_mhz,
    "center_freq2_mhz": bounds.frequency_mhz,
    "signal_dbm": bounds.signal_dbm,
    "last_seen_boottime_s": bounds.seconds,
    "generation": bounds.octet,
    "station_count": bounds.two_octets,
    "channel_utilisation": bounds.octet,
}


def read_record(data: object) -> LoadedRecord:
    """Parsed JSON scan record -> ``LoadedRecord``, or raise.

    ``upgrade()`` -> ``validate()`` -> ``ScanResult.from_dict()``, in that order:

    - upgrade first, so ``validate()`` only ever checks CURRENT_SCHEMA shape and
      a version below the floor / from the future is turned away by the version
      gate, not buried under a pile of "missing key".
    - validate before from_dict, because ``from_dict`` is trusting and would
      build a half-populated object from a malformed record without complaint.

    A number of the right type that no card could have reported is not a
    malformed record: that field becomes None, unknown, and the scan opens.
    The file is not rewritten.
    """
    upgraded = upgrade(data)
    validate(upgraded)
    result = ScanResult.from_dict(upgraded)
    for network in result.networks:
        for name, bound in _NETWORK_BOUNDS.items():
            setattr(network, name, bound(getattr(network, name)))
    return LoadedRecord(
        result=result,
        original_schema_version=upgraded[ORIGINAL_SCHEMA_KEY],
    )
