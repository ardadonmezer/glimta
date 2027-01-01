"""Reading a scan record back from disk: check its shape, then let the model
rebuild it.

The history viewer reads recordings the recorder wrote and files a user
imported. Neither is trusted to be well formed - a truncated write, a
hand-edited file, an export from another tool - and
``glimta.core.models.ScanResult.from_dict`` is deliberately trusting: it
invents nothing and checks nothing. So this module is the only gate.

Two entrances, two strictnesses. ``validate`` is the strict check of a record's
shape: every fault is a problem. ``read_record`` opens files, and has one rule
for a network's fields: a value that cannot be understood is unknown, and the
file still opens. It refuses only what leaves no scan to show - the version,
the record's own keys, a network that is no object or has no BSSID that is
an address, and a record that says of one field both that it does not apply and
what its value is.

No jsonschema, no new dependency. The checks are a short list of required keys
and type predicates, one list per schema version; adding a version adds a
list and changes no shape.

Errors carry data, not sentences - the same rule as
``glimta/core/scanner/errors.py``, for the same reasons: the wording has to be
translatable, and more than one surface will end up phrasing it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from glimta.core import bounds
from glimta.core.models import SCHEMA_VERSION, ScanResult
from glimta.core.models.frequency import BANDS
from glimta.core.models.network import (
    MLD_FIELDS,
    NOT_APPLICABLE_KEY,
    NOT_AVAILABLE_KEY,
    OPTIONAL_SECURITY_FIELDS,
)
from glimta.core.models.vocabulary import (
    CHANNEL_SOURCES,
    GENERATION_IGNORED,
    GENERATIONS,
    MFP_VALUES,
    READ_CENTER_SOURCES,
    READ_GENERATION_IES,
    SECURITY_LABELS,
)
from glimta.core.vendor import BASIS_UNKNOWN, VENDOR_BASES, vendors_for_scan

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


@dataclass(frozen=True)
class Contradiction:
    """A field a list of the file calls without a value, although the file
    gives one. `kind` is the list's key, `field` the field's name; the two
    places say where each stands, as the head of a path ("networks[0].", or
    empty for the record itself). The value is not kept."""

    kind: str
    field: str
    value_in: str = ""
    list_in: str = ""

    def __str__(self) -> str:
        return f"{self.value_in}{self.field} has a value and is in {self.list_in}{self.kind}"


class InvalidScanRecord(ScanRecordError):
    """Not a schema-CURRENT_SCHEMA scan: a required key is missing, a value has
    the wrong type, or the version is not one this build can check.

    ``problems`` lists every fault found in one pass, not just the first - a
    hand-edited file is easier to fix from the whole list.
    ``contradictions`` holds those of them that are the file contradicting
    itself, as data: a reader is told the field in their own language.
    ``read_record`` looks for them only in a record with no other fault.
    """

    fields = ("problems",)

    def __init__(self, problems: list[str], contradictions: list[Contradiction] | tuple = ()) -> None:
        self.problems = list(problems)
        self.contradictions = tuple(contradictions)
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


def _bool(value: object) -> bool:
    return isinstance(value, bool)


def _basis_or_none(value: object) -> bool:
    return value is None or (
        isinstance(value, dict)
        and _str_or_none(value.get("ie"))
        and _str_or_none(value.get("ignored"))
    )


#: Six two-digit hexadecimal octets separated by colons, in either letter case.
_BSSID = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")


def is_bssid(value: object) -> bool:
    return isinstance(value, str) and _BSSID.fullmatch(value) is not None


def _bssid_or_none(value: object) -> bool:
    return value is None or is_bssid(value)


def _non_negative_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0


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
        "bssid": is_bssid,
    },
}
_NETWORK_OPTIONAL = {
    3: {
        "ssid": _str_or_none,
        # The octets of a name that is not valid UTF-8. Never null.
        "ssid_hex": lambda v: isinstance(v, str),
        "hidden": _bool,
        "freq_mhz": _int_or_none,
        "band": _str_or_none,
        "channel": _int_or_none,
        "channel_source": _str_or_none,
        "width_mhz": _int_or_none,
        "center_freq_mhz": _int_or_none,
        "center_freq2_mhz": _int_or_none,
        "center_source": _str_or_none,
        "signal_dbm": _number_or_none,
        "last_seen_boottime_s": _number_or_none,
        # Never written as null (Network.to_dict omits it), never negative.
        "age_s": _non_negative_number,
        "encrypted": _bool,
        "security": _str_or_none,
        "generation": _int_or_none,
        # The model writes null for a network built without a basis.
        "generation_basis": _basis_or_none,
        "associated": _bool,
        "vendor": _str_or_none,
        "vendor_basis": lambda v: isinstance(v, str),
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
        # The Basic Multi-Link element: the address of the multi-link device,
        # written like a BSSID, and which of its links this BSS is.
        "mld_address": _bssid_or_none,
        "mlo_link_id": _int_or_none,
    },
}

#: The names such a list may use: every field of the record format, those this
#: build has no place for included. Another name is from a later format and is
#: ignored.
_NETWORK_FIELDS = frozenset({
    *_NETWORK_REQUIRED[CURRENT_SCHEMA], *_NETWORK_OPTIONAL[CURRENT_SCHEMA],
    NOT_APPLICABLE_KEY,
    "element_ids", "element_ids_truncated", "elements_source", "beacon_interval_tu", "capability", "country",
})
_RECORD_FIELDS = frozenset({
    "schema_version", *_TOP_REQUIRED[CURRENT_SCHEMA], *_TOP_OPTIONAL[CURRENT_SCHEMA],
    NOT_APPLICABLE_KEY, NOT_AVAILABLE_KEY,
})

#: The fields that have no null: unknown is the key being absent, which the
#: model reads as its own default (False, or None for "not recorded") and
#: "associated" as None, "the platform did not say".
_ABSENT_WHEN_UNKNOWN = frozenset({
    "hidden", "encrypted", "associated", "vendor_basis", "ssid_hex",
    "last_seen_boottime_s", "age_s", *OPTIONAL_SECURITY_FIELDS,
})

#: The fields whose key goes when their value cannot be read, although they
#: have a null: null says that the network sent the Basic Multi-Link element,
#: and a value nobody understands is no evidence of that. Beside an
#: mld_address that was read there is evidence, and an mlo_link_id that cannot
#: be read is null there (_understood).
_ABSENT_WHEN_UNREADABLE = frozenset(MLD_FIELDS)

#: The fields whose value comes from a closed set, and the set - the same
#: object the scanner's side uses, but for center_source (and
#: generation_basis["ie"], in _understood): a file may carry one word more there
#: than a scan made here. A value outside the set is unknown.
_CLOSED = {
    "band": BANDS,
    "channel_source": CHANNEL_SOURCES,
    "center_source": READ_CENTER_SOURCES,
    "security": SECURITY_LABELS,
    "mfp": MFP_VALUES,
    "generation": GENERATIONS,
    "vendor_basis": VENDOR_BASES,
}


#: Every number of a stored network and the range it must be in. The types
#: are _NETWORK_OPTIONAL's; this is about values of the right type.
_NETWORK_BOUNDS = {
    "freq_mhz": bounds.frequency_mhz,
    "channel": bounds.octet,
    "width_mhz": bounds.channel_width_mhz,
    "center_freq_mhz": bounds.frequency_mhz,
    "center_freq2_mhz": bounds.frequency_mhz,
    "signal_dbm": bounds.signal_dbm,
    "last_seen_boottime_s": bounds.seconds,
    "age_s": bounds.seconds,
    "generation": bounds.octet,
    "station_count": bounds.two_octets,
    "channel_utilisation": bounds.octet,
    "mlo_link_id": bounds.mlo_link_id,
}


#: The octets of a name, two lower-case hex digits each: 1 to 32 of them.
_NAME_OCTETS = re.compile(r"(?:[0-9a-f]{2}){1,32}")


def _undecodable_name(value: str) -> bool:
    """Whether a text is what ``ssid_hex`` holds: the octets of a name that
    is not valid UTF-8. One that is valid belongs in ``ssid``."""
    if _NAME_OCTETS.fullmatch(value) is None:
        return False
    try:
        bytes.fromhex(value).decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _known(key: str, value: object) -> bool:
    """Whether a value of the right type is one its field can hold: a member
    of its closed set, a number inside its range."""
    if value is None:
        return True
    if key == "ssid_hex":
        return _undecodable_name(value)
    if key in _CLOSED and value not in _CLOSED[key]:
        return False
    return key not in _NETWORK_BOUNDS or _NETWORK_BOUNDS[key](value) is not None


def validate(data: object) -> None:
    """Raise ``InvalidScanRecord`` unless ``data`` is a schema-CURRENT_SCHEMA scan.

    The strict check: a network's field of the wrong type is a problem here,
    where ``read_record`` reads it as unknown, and a list that calls a field
    not applicable is contradicted by whatever the file has under its name.

    Standalone gate: it does NOT upgrade. A record whose ``schema_version`` is
    not CURRENT_SCHEMA is rejected here, with the note to upgrade first; in the
    read pipeline ``read_record`` runs the upgrade chain before this, so by the
    time ``validate`` sees the record its version is CURRENT_SCHEMA.
    """
    if not isinstance(data, dict):
        raise InvalidScanRecord([f"not an object: {type(data).__name__}"])
    contradictions = _contradictions(data)
    problems = _shape_problems(data) + [str(found) for found in contradictions] + _field_problems(data)
    if problems:
        raise InvalidScanRecord(problems, contradictions)


def _shape_problems(data: dict) -> list[str]:
    """The faults that leave no scan to read: the version, the record's own
    keys, a network that is no object or whose BSSID is missing or is no
    address."""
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
        for index, network in enumerate(networks):
            if not isinstance(network, dict):
                problems.append(f"networks[{index}] is not an object")
                continue
            for key, ok in _NETWORK_REQUIRED[CURRENT_SCHEMA].items():
                if key not in network:
                    problems.append(f"networks[{index}] missing {key}")
                elif not ok(network[key]):
                    problems.append(
                        f"networks[{index}].{key} has the wrong type: {network[key]!r}"
                    )
    return problems


def _claimed(holder: dict, key: str) -> list[str]:
    """The names in one of the two lists. Anything but a list of strings makes
    no claim."""
    names = holder.get(key)
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        return []
    return list(dict.fromkeys(names))


def _written(network: dict, name: str) -> bool:
    """Whether the file has anything but null under a name of a network."""
    return network.get(name) is not None


def _says(network: dict, name: str) -> bool:
    """Whether a network that was read (``_understood``) says anything under a
    name. The two fields whose unknown is a value of its own - a basis that
    names nothing, the vendor basis "unknown" - say nothing with it."""
    value = network.get(name)
    if name == "generation_basis" and isinstance(value, dict):
        return any(word is not None for word in value.values())
    if name == "vendor_basis" and value == BASIS_UNKNOWN:
        return False
    return value is not None


def _contradictions(data: dict, has_value=_written) -> list[Contradiction]:
    """Every field a list calls not applicable or not available although it has
    a value in the scope of that list: the network, or for a record's list the
    record and all its networks. The value is not repeated.

    ``validate`` asks this of a record as it is in the file, ``read_record`` of
    one whose networks were read (with ``_says``): there a value that became
    unknown is none, and contradicts nothing.

    A null beside its name is no contradiction. A claim about mld_address or
    mlo_link_id in a record where no network has the key is unsupported, and
    is no reason to refuse either: there is no value it could contradict.
    """
    networks = data.get("networks")
    indexed = [(f"networks[{index}].", network)
               for index, network in enumerate(networks if isinstance(networks, list) else [])
               if isinstance(network, dict)]
    found = [
        Contradiction(NOT_APPLICABLE_KEY, claimed, where, where)
        for where, network in indexed
        for claimed in _claimed(network, NOT_APPLICABLE_KEY)
        if claimed in _NETWORK_FIELDS and has_value(network, claimed)
    ]
    for key in (NOT_APPLICABLE_KEY, NOT_AVAILABLE_KEY):
        for name in _claimed(data, key):
            if name in _RECORD_FIELDS and data.get(name) is not None:
                found.append(Contradiction(key, name))
            elif name in _NETWORK_FIELDS:
                with_value = next((where for where, network in indexed if has_value(network, name)), None)
                if with_value is not None:
                    found.append(Contradiction(key, name, with_value))
    return found


def _believe(record: dict) -> None:
    """Leave in the lists of a record whose networks were read
    (``_understood``) only the claims it can make: of a field this build
    knows, and of the two multi-link fields only what the record shows. That
    such a field does not apply is shown by another network having it, so not
    of all networks at once; and a network that has the key, with null too,
    sent the element. A list that is left empty goes."""
    networks = record["networks"]
    multi_link_heard = any("mld_address" in one_network for one_network in networks)
    anywhere = {name for name in MLD_FIELDS if any(name in one_network for one_network in networks)}
    for network in networks:
        _keep(network, NOT_APPLICABLE_KEY, _NETWORK_FIELDS - {
            name for name in MLD_FIELDS if not multi_link_heard or name in network})
    _keep(record, NOT_APPLICABLE_KEY, (_RECORD_FIELDS | _NETWORK_FIELDS).difference(MLD_FIELDS))
    _keep(record, NOT_AVAILABLE_KEY, (_RECORD_FIELDS | _NETWORK_FIELDS) - anywhere)


def _keep(holder: dict, key: str, names: frozenset | set) -> None:
    kept = [name for name in _claimed(holder, key) if name in names]
    holder.pop(key, None)
    if kept:
        holder[key] = kept


def _field_problems(data: dict) -> list[str]:
    """Every optional network field whose value has the wrong type."""
    networks = data.get("networks")
    return [
        f"networks[{index}].{key} has the wrong type: {network[key]!r}"
        for index, network in enumerate(networks if isinstance(networks, list) else [])
        if isinstance(network, dict)
        for key, ok in _NETWORK_OPTIONAL[CURRENT_SCHEMA].items()
        if key in network and not ok(network[key])
    ]


def _make_unknown(read: dict, key: str, network: dict) -> None:
    """Leave of a field of `read`, a copy of `network`, that it is unknown."""
    if key == "mlo_link_id" and is_bssid(network.get("mld_address")):
        read[key] = None
    elif key in _ABSENT_WHEN_UNKNOWN or key in _ABSENT_WHEN_UNREADABLE:
        del read[key]
    else:
        read[key] = None


def _understood(network: dict) -> dict:
    """A copy of a stored network in which every value that cannot be
    understood - of the wrong type, outside its closed set, a number out of
    range - is unknown: null, or the key gone where the field has no null.
    The addresses are in lower case, the way a scan writes them."""
    read = dict(network)
    read["bssid"] = read["bssid"].lower()
    for key, ok in _NETWORK_OPTIONAL[CURRENT_SCHEMA].items():
        if key in read and not (ok(read[key]) and _known(key, read[key])):
            _make_unknown(read, key, network)
    if "ssid_hex" in read and (read.get("hidden") is True or read.get("ssid") is not None):
        # The octets belong to a network that is not hidden and has no other
        # name. A hidden one has none; of two names neither is believed.
        del read["ssid_hex"]
        if read.get("hidden") is not True:
            read["ssid"] = None
    if read.get("mld_address") is not None:
        read["mld_address"] = read["mld_address"].lower()
    if "generation_basis" in read:
        # Always the object, with both of its keys: a basis that says nothing
        # is {"ie": None, "ignored": None}, never null.
        basis = read["generation_basis"] or {}
        ie, ignored = basis.get("ie"), basis.get("ignored")
        read["generation_basis"] = {
            "ie": ie if ie in READ_GENERATION_IES else None,
            "ignored": ignored if ignored in GENERATION_IGNORED else None,
        }
    if read.get("vendor") is None and "vendor_basis" in read:
        # A basis is how a name was found: without a name there is none.
        read["vendor_basis"] = BASIS_UNKNOWN
    return read


# --- how much an imported file may hold --------------------------------------
#
# Asked of a file at import only. A record that is stored already is read
# whatever its size: read_record knows nothing of this.

#: The most networks an imported scan may list; a crowded place has some
#: hundreds.
IMPORT_MAX_NETWORKS = 5000
#: The longest text, in characters, of a field that is not named below: a
#: card, a source, a network's name, a maker's name, a code.
IMPORT_MAX_TEXT = 256
#: The fields with a shorter bound of their own.
_IMPORT_MAX_TEXT = {"scanned_at": 64}


def _texts(value: object):
    """The texts a field's value holds: itself, or those in a list or an
    object, one level down."""
    held = value.values() if isinstance(value, dict) else value if isinstance(value, list) else (value,)
    return (text for text in held if isinstance(text, str))


def _text_fits(name: str, value: object) -> bool:
    return all(len(text) <= _IMPORT_MAX_TEXT.get(name, IMPORT_MAX_TEXT) for text in _texts(value))


def _texts_fit(holder: dict, names: frozenset) -> bool:
    return all(_text_fits(name, holder[name]) for name in names & holder.keys())


def _shortened(holder: dict, names: frozenset, optional) -> dict:
    """A copy of a record or a network without the texts beyond their bound:
    an optional field is unknown, the way one of a wrong type is, and of a
    field this build does not read nothing is left. In the two lists of names
    and in generation_basis only the text itself goes: it is no name of a
    field, and no word of a closed set. A required field stays."""
    read = dict(holder)
    for name in names & holder.keys():
        value = holder[name]
        if _text_fits(name, value):
            continue
        if name in (NOT_APPLICABLE_KEY, NOT_AVAILABLE_KEY) and isinstance(value, list):
            read[name] = [entry for entry in value if _text_fits(name, entry)]
        elif name == "generation_basis" and isinstance(value, dict):
            read[name] = {key: word if _text_fits(name, word) else None for key, word in value.items()}
        elif name in optional:
            _make_unknown(read, name, holder)
        elif name not in _TOP_REQUIRED[CURRENT_SCHEMA] and name not in _NETWORK_REQUIRED[CURRENT_SCHEMA]:
            del read[name]
    return read


def without_long_texts(data: object) -> object:
    """A copy of a parsed file in which every optional text beyond its import
    bound is unknown; ``read_record`` and ``fits_import`` are asked after it.
    For a file that is looked at and not kept: one that is stored is stored as
    it came. Checks nothing else; ``data`` is not changed."""
    if not isinstance(data, dict):
        return data
    record = _shortened(data, _RECORD_FIELDS - {"networks"}, _TOP_OPTIONAL[CURRENT_SCHEMA])
    if isinstance(data.get("networks"), list):
        record["networks"] = [
            _shortened(network, _NETWORK_FIELDS, _NETWORK_OPTIONAL[CURRENT_SCHEMA])
            if isinstance(network, dict) else network for network in data["networks"]]
    return record


def fits_import(record: dict) -> bool:
    """Whether a scan that ``read_record`` accepts is of a size a scan can
    have: at most IMPORT_MAX_NETWORKS networks, and no text of a field of the
    format longer than its bound."""
    networks = record["networks"]
    return (len(networks) <= IMPORT_MAX_NETWORKS
            and _texts_fit(record, _RECORD_FIELDS - {"networks"})
            and all(_texts_fit(network, _NETWORK_FIELDS) for network in networks))


def unknown_fields(data: object) -> set[str]:
    """The keys of a parsed scan that are not of the record format, those of a
    network as "networks.<key>". They are ignored; this is for naming them."""
    if not isinstance(data, dict):
        return set()
    networks = data.get("networks")
    named = {key for network in (networks if isinstance(networks, list) else ()) if isinstance(network, dict)
             for key in network.keys() - _NETWORK_FIELDS}
    return (data.keys() - _RECORD_FIELDS) | {f"networks.{key}" for key in named}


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


def read_record(data: object) -> LoadedRecord:
    """Parsed JSON scan record -> ``LoadedRecord``, or raise.

    ``upgrade()``, then the shape, then what is unknown, then what
    contradicts itself, then ``ScanResult.from_dict()``, in that order:

    - upgrade first, so the checks only ever see CURRENT_SCHEMA shape and a
      version below the floor / from the future is turned away by the version
      gate, not buried under a pile of "missing key".
    - the checks before from_dict, because ``from_dict`` is trusting and would
      build a half-populated object from a malformed record without complaint.

    - what is unknown before the contradictions, because a value that could
      not be read is no value: a list that says its field does not apply is
      not contradicted by it. And both before a manufacturer is filled in,
      which is not the file's own word.

    A field of a network whose value cannot be understood is not a malformed
    record: a value of the wrong type or outside its field's closed set
    or a number no card could have reported, becomes unknown (``_understood``),
    and the scan opens. Neither the file nor ``data`` is changed.
    """
    upgraded = upgrade(data)
    problems = _shape_problems(upgraded)
    if problems:
        raise InvalidScanRecord(problems)
    vendor_given = ["vendor" in one_network for one_network in upgraded["networks"]]
    upgraded["networks"] = [_understood(one_network) for one_network in upgraded["networks"]]
    contradictions = _contradictions(upgraded, _says)
    if contradictions:
        raise InvalidScanRecord([str(one) for one in contradictions], contradictions)
    _believe(upgraded)
    result = ScanResult.from_dict(upgraded)
    # A network without the key "vendor" was written by a program that did not
    # look its manufacturer up: it is worked out here, from the addresses of
    # the whole scan, by the function a live scan uses. A network with the
    # key, null included, keeps the file's answer.
    if not all(vendor_given):
        vendors = vendors_for_scan(one_network.bssid for one_network in result.networks)
        for network, given in zip(result.networks, vendor_given, strict=True):
            if not given:
                found = vendors[network.bssid]
                network.vendor, network.vendor_basis = found.vendor, found.basis
    return LoadedRecord(
        result=result,
        original_schema_version=upgraded[ORIGINAL_SCHEMA_KEY],
    )
