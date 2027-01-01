"""The samples of one area of a walk-test as a package holds them, both ways:
``samples_file()`` makes the object of a samples file, ``read_samples()`` reads
one. The package reader and the store of imported records read through it.

A sample keeps what the system said at one moment. The time since the machine
started at which its connection began does not leave this computer: in its
place stands ``association``, a number that goes up by one with every new
connection. All that is ever asked of that time is whether it is the same one
(glimta.core.walktests), so a sample that was read has the number there.

What is read is somebody else's: a sample whose time, address or name cannot
be one is left out and counted, and a number outside the physical range is not
known (glimta.core.bounds).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone

from glimta.core import bounds
from glimta.core.models.vocabulary import RATE_MARKS, RETRY_COUNTER_CARD_PHY_TOTAL
from glimta.core.scan_schema import IMPORT_MAX_TEXT, is_bssid
from glimta.core.walktests import WalkSample

SAMPLES_VERSION = 1
COUNTERS = "cumulative"
#: In one file.
MAX_SAMPLES = 20_000
#: As many links as an access point can number (bounds.MLO_LINK_ID).
MAX_LINKS = 15
MAX_TIME_TEXT = 64

#: The keys a sample is known to have, in the order they are written.
KEYS = ("at", "connected", "association", "bssid", "ssid", "hidden", "freq_mhz", "mld_address", "link_bssids",
        "link_freqs_mhz", "signal_dbm", "signal_avg_dbm", "tx_bitrate_mbps", "rx_bitrate_mbps", "tx_mcs", "rx_mcs",
        "tx_mark", "rx_mark", "tx_retries", "tx_failed", "beacon_loss", "retry_counter", "retry_counter_basis",
        "during_scan")
#: What a sample says of its counters when nobody said how they count.
_NOT_COUNTED = dict.fromkeys(("tx_retries", "tx_failed", "beacon_loss", "retry_counter", "retry_counter_basis"))
#: Written only where there is something to say.
_OPTIONAL = ("hidden", "mld_address", "tx_mark", "rx_mark", "retry_counter", "retry_counter_basis")


class _NoSample(ValueError):
    """This is no sample. Not a sentence for anybody."""


# --- writing -------------------------------------------------------------------


def samples_file(samples: Sequence[WalkSample]) -> tuple[dict, int]:
    """The object of a samples file, and how many of ``samples`` are not in it
    because their time or an address of theirs is none."""
    held, left_out, number, began = [], 0, 0, None
    for sample in samples:
        association = None
        if sample.connected and sample.associated_at_boottime_s is not None:
            if sample.associated_at_boottime_s != began:
                number, began = number + 1, sample.associated_at_boottime_s
            association = number
        try:
            # As a reader will take it: nothing is written that it would leave out.
            held.append(_record(_sample(_record(sample, association)), association))
        except _NoSample:
            left_out += 1
    return {"samples_version": SAMPLES_VERSION, "counters": COUNTERS, "samples": held}, left_out


def _record(sample: WalkSample, association: int | None) -> dict:
    record = {field: getattr(sample, field, None) for field in KEYS}
    record.update(at=sample.at_utc, association=association)
    for key in _OPTIONAL:
        if record[key] is None:
            del record[key]
    if sample.mld_address is None:
        del record["link_bssids"]
    else:
        record["link_bssids"] = list(sample.link_bssids)
    if sample.link_freqs_mhz:
        record["link_freqs_mhz"] = list(sample.link_freqs_mhz)
    else:
        del record["link_freqs_mhz"]
    if not sample.during_scan:
        del record["during_scan"]
    return record


# --- reading -------------------------------------------------------------------


@dataclass(frozen=True)
class ReadSamples:
    samples: tuple[WalkSample, ...]
    left_out: int
    unknown_keys: tuple[str, ...]


def is_samples_file(data: object) -> bool:
    """Whether a parsed file has the form of a samples file. How many samples
    it may hold is the caller's to ask, before they are read one by one. One
    that does not say what its counters count has samples all the same."""
    return (isinstance(data, dict) and type(data.get("samples_version")) is int
            and data["samples_version"] == SAMPLES_VERSION and data.get("counters") in (None, COUNTERS)
            and isinstance(data.get("samples"), list))


def read_samples(data: dict) -> ReadSamples:
    """The samples of an object that is_samples_file. Without the word for
    what its counters count, no counter of it is known."""
    samples, left_out = [], 0
    counted = data.get("counters") == COUNTERS
    unknown: dict[str, None] = {}
    for value in data["samples"]:
        try:
            sample = _sample(value)
            samples.append(sample if counted else replace(sample, **_NOT_COUNTED))
        except _NoSample:
            left_out += 1
            continue
        for key in value.keys() - set(KEYS):
            unknown[key] = None
    return ReadSamples(tuple(samples), left_out, tuple(sorted(unknown)))


def _need(true: object) -> None:
    if not true:
        raise _NoSample


def _address(value: object) -> str | None:
    _need(value is None or is_bssid(value))
    return value


def _addresses(values: Iterable) -> tuple[str, ...]:
    held = tuple(values)
    _need(all(is_bssid(value) for value in held))
    return held


def _whole(value: object) -> int | None:
    return value if type(value) is int else None


def _links(value: object, of: object) -> Iterable:
    if value is None:
        return ()
    _need(isinstance(value, list) and len(value) <= MAX_LINKS and of is not None)
    return value


def _moment(value: object) -> str:
    _need(isinstance(value, str) and len(value) <= MAX_TIME_TEXT)
    try:
        moment = datetime.fromisoformat(value)
        _need(moment.tzinfo is not None)
        return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds")
    except (ValueError, OverflowError):
        raise _NoSample from None


def _sample(value: object) -> WalkSample:
    """Raises _NoSample."""
    _need(isinstance(value, dict) and isinstance(value.get("connected"), bool))
    connected = value["connected"]
    # Without a connection there is nothing to say but that, and when.
    said = value if connected else {}
    association, name = said.get("association"), said.get("ssid")
    _need(association is None or type(association) is int and 1 <= association <= 2**53)
    _need(name is None or isinstance(name, str) and len(name) <= IMPORT_MAX_TEXT)
    whole = _address(said.get("mld_address"))
    marks = {}
    for side in ("rx", "tx"):
        mcs = marks[f"{side}_mcs"] = _whole(bounds.octet(said.get(f"{side}_mcs")))
        mark = said.get(f"{side}_mark")
        marks[f"{side}_mark"] = mark if mcs is not None and mark in RATE_MARKS else None
    retries = _whole(bounds.counter(value.get("retry_counter")))
    counts = retries is not None and value.get("retry_counter_basis") == RETRY_COUNTER_CARD_PHY_TOTAL
    hidden = said.get("hidden")
    return WalkSample(
        at_utc=_moment(value.get("at")), connected=connected, bssid=_address(said.get("bssid")),
        signal_dbm=bounds.signal_dbm(said.get("signal_dbm")),
        signal_avg_dbm=bounds.signal_dbm(said.get("signal_avg_dbm")),
        tx_bitrate_mbps=bounds.rate_mbps(said.get("tx_bitrate_mbps")),
        rx_bitrate_mbps=bounds.rate_mbps(said.get("rx_bitrate_mbps")),
        tx_retries=_whole(bounds.counter(said.get("tx_retries"))),
        tx_failed=_whole(bounds.counter(said.get("tx_failed"))),
        beacon_loss=_whole(bounds.counter(said.get("beacon_loss"))),
        rx_bytes=None, tx_bytes=None,
        associated_at_boottime_s=None if association is None else float(association),
        ssid=name, freq_mhz=_whole(bounds.frequency_mhz(said.get("freq_mhz"))), **marks,
        during_scan=value.get("during_scan") is True,
        hidden=hidden if name is None and isinstance(hidden, bool) else None,
        mld_address=whole,
        link_bssids=_addresses(_links(said.get("link_bssids"), whole)),
        link_freqs_mhz=tuple(_whole(bounds.frequency_mhz(freq)) for freq in _links(said.get("link_freqs_mhz"), whole)),
        retry_counter=retries if counts else None,
        retry_counter_basis=RETRY_COUNTER_CARD_PHY_TOTAL if counts else None)

