"""Whether a package keeps to the rules of its format. Not product code: the
program only writes packages, and this is written from the rules, without the
writer's own functions or numbers.

``check(raw)`` returns what was read, or raises ``Bad(step, why)``. The steps:
1 size, 2 not a zip, 3 its directory, 4 names and methods, 5 what is unpacked,
6 the manifest as JSON, 7 kind and version, 8 its shape and counts, 9 the
files, 10 sizes and hashes, 11 the number of scans, 12 the scans.

``writer=True`` asks what a package made by Glimta has to keep, too: the
narrower limits, no scan skipped, no text beyond its bound, no key of a
snapshot that an older reader does not know, and nothing said by the zip's own
fields.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import zipfile
import zlib
from datetime import datetime, timedelta

MIB = 1024 * 1024
ENTRY, TOTAL = 8 * MIB, 64 * MIB
NETWORKS, RECORDS, SCANS, TEXT, TIME = 5000, 50_000, 512, 256, 64
PLATFORMS = {"linux", "windows", "android"}
NAME = re.compile(r"(?!\.)[\x20-\x7e]{1,100}")
ADDRESS = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
SNAPSHOT_KEYS = {"kind", "bundle_version", "source_platform", "meta", "scan_files"}
SESSION_META = {"started_at", "ended_at", "interval_s", "state", "end_code", "planned_turns", "recorded_scans",
                "skipped_turns", "unread_scans"}
END_CODES = {"scan_failed", "scan_in_progress", "write_denied", "disk_full", "write_failed", "internal_error",
             "unknown"}
SKIP_CODES = {"scan_in_progress", "scan_failed", "unknown"}
UNREAD_CODES = {"record_missing", "record_unreadable", "record_schema", "record_invalid", "unknown"}
WALKTEST_META = {"site", "started_at", "ended_at", "state", "end_code", "area_cap_s", "sample_interval_s", "areas"}
WALKTEST_END_CODES = END_CODES | {"not_authorised", "interface_lost"}
AREA_KEYS = {"area", "state", "capture_mode", "started_at", "ended_at", "ended_by", "samples_file", "unread_samples",
             "closing_scan_file", "closing_snapshot", "closing_code"}
SAMPLES, ALL_SAMPLES = 20_000, 50_000
SAMPLE_KEYS = {"at", "connected", "association", "bssid", "ssid", "freq_mhz", "signal_dbm", "signal_avg_dbm",
               "tx_bitrate_mbps", "rx_bitrate_mbps", "tx_mcs", "rx_mcs", "tx_retries", "tx_failed", "beacon_loss"}
SAMPLE_OPTIONAL = {"hidden", "mld_address", "link_bssids", "link_freqs_mhz", "tx_mark", "rx_mark", "retry_counter",
                   "retry_counter_basis", "during_scan"}


class Bad(Exception):
    def __init__(self, step: int, why: str) -> None:
        self.step, self.why = step, why
        super().__init__(f"step {step}: {why}")


def _need(true, step: int, why: str) -> None:
    if not true:
        raise Bad(step, why)


def _whole(value, low: int, high: float = float("inf")) -> bool:
    return type(value) is int and low <= value <= high


def _text(value) -> bool:
    return isinstance(value, str) and 0 < len(value) <= TEXT


def _time(value) -> datetime | None:
    if not isinstance(value, str) or len(value) > TIME:
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def _depth(value) -> int:
    deepest, level = 0, [value]
    while level:
        level = [c for v in level if isinstance(v, (dict, list)) for c in (v.values() if isinstance(v, dict) else v)]
        deepest += 1
    return deepest - 1


def _object(raw: bytes) -> dict:
    """The JSON object of one file; ValueError when it is none."""
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict) or _depth(value) > 64:
        raise ValueError("no object, or too deep")
    return value


def unpack(raw: bytes, writer: bool = False) -> dict[str, bytes]:
    """Steps 1 to 5: the files of the zip, by name, in its order."""
    _need(len(raw) <= (20 if writer else 25) * MIB, 1, "the package is too large")
    _need(raw[:4] == b"PK\3\4", 2, "not a zip")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as package:
            entries, comment = package.infolist(), package.comment
    except (zipfile.BadZipFile, NotImplementedError, ValueError):
        raise Bad(3, "the directory cannot be read") from None
    _need(len(entries) <= (400 if writer else 512), 3, "too many files")
    seen = set()
    for entry in entries:
        name = entry.orig_filename
        _need(not entry.flag_bits & 1, 4, "encrypted")
        _need(entry.compress_type in (0, 8), 4, "compression method")
        _need(NAME.fullmatch(name) and name.endswith(".json") and not set("/\\") & set(name), 4, "file name")
        _need(name.lower() not in seen, 4, "a name twice")
        seen.add(name.lower())
    if writer:
        _need(not comment and not any(e.comment or e.extra for e in entries), 4, "the zip's own fields say something")
        _need(len({(e.date_time, e.create_system, e.external_attr) for e in entries}) == 1, 4, "dates or systems")
    files, total = {}, 0
    for entry in entries:
        name_length, extra_length = struct.unpack_from("<HH", raw, entry.header_offset + 26)
        start = entry.header_offset + 30 + name_length + extra_length
        data = raw[start:start + entry.compress_size]
        if entry.compress_type == 8:
            try:
                # One byte more than allowed is enough to know, whatever the header says.
                data = zlib.decompressobj(-15).decompress(data, min(ENTRY, TOTAL - total) + 1)
            except zlib.error:
                raise Bad(5, "damaged") from None
        total += len(data)
        _need(len(data) <= ENTRY and total <= TOTAL, 5, "unpacks to too much")
        _need(len(data) == entry.file_size and zlib.crc32(data) == entry.CRC, 5, "size or CRC")
        _need(data[:4] not in (b"PK\3\4", b"PK\5\6"), 5, "a zip in the zip")
        files[entry.orig_filename] = data
    return files


def _place(value) -> bool:
    return isinstance(value, dict) and _text(value.get("id")) and _text(value.get("name"))


def _snapshot(meta: dict, listed: list) -> None:
    _need(_place(meta.get("site")) and ("area" not in meta or _place(meta["area"])), 8, "site or area")
    _need(_time(meta.get("ended_at")), 8, "ended_at")
    _need(_whole(meta.get("warmup_scans"), 0, len(listed)), 8, "warmup_scans")


def _session(meta: dict, listed: list) -> None:
    _need(SESSION_META <= meta.keys(), 8, "a key of the session is missing")
    state, planned = meta["state"], meta["planned_turns"]
    _need(state in ("completed", "stopped", "aborted", "interrupted"), 8, "state")
    _need(_time(meta["ended_at"]) or meta["ended_at"] is None and state == "interrupted", 8, "ended_at")
    interval = meta["interval_s"]
    _need(type(interval) in (int, float) and 0 < interval <= 86_400, 8, "interval_s")
    _need((meta["end_code"] in END_CODES) if state == "aborted" else meta["end_code"] is None, 8, "end_code")
    skipped, unread = meta["skipped_turns"], meta["unread_scans"]
    _need(isinstance(skipped, list) and all(
        isinstance(s, dict) and _whole(s.get("turn"), 1) and _time(s.get("at")) and s.get("code") in SKIP_CODES
        for s in skipped), 8, "skipped_turns")
    _need(isinstance(unread, list) and all(
        isinstance(u, dict) and _whole(u.get("scan"), 1) and u.get("code") in UNREAD_CODES for u in unread),
        8, "unread_scans")
    _need(_whole(meta["recorded_scans"], 0) and meta["recorded_scans"] == len(listed) + len(unread), 8, "counts")
    _need(planned is None or _whole(planned, 1, 100_000) and meta["recorded_scans"] + len(skipped) <= planned,
          8, "planned_turns")
    _need(meta.get("last_heard_basis", "heard") in ("heard", "delivered"), 8, "last_heard_basis")


def _number(value) -> bool:
    return type(value) in (int, float) and 0 < value <= 1e9


def _walktest(meta: dict, writer: bool) -> tuple[list[str], list[str]]:
    """The files of its scans, and those of its samples."""
    _need(WALKTEST_META <= meta.keys(), 8, "a key of the walk-test is missing")
    _need(_place(meta["site"]), 8, "site")
    state = meta["state"]
    _need(state in ("completed", "stopped", "aborted", "interrupted"), 8, "state")
    _need(_time(meta["ended_at"]) or meta["ended_at"] is None and state == "interrupted", 8, "ended_at")
    _need((meta["end_code"] in WALKTEST_END_CODES) if state == "aborted" else meta["end_code"] is None, 8, "end_code")
    _need(_number(meta["area_cap_s"]) and _number(meta["sample_interval_s"]), 8, "a length of time")
    _need(meta.get("last_heard_basis", "heard") in ("heard", "delivered"), 8, "last_heard_basis")
    areas = meta["areas"]
    _need(isinstance(areas, list) and areas and all(isinstance(area, dict) for area in areas), 8, "areas")
    _need(len(areas) <= 100, 3, "too many areas")
    scans, samples = [], []
    for area in areas:
        place = area.get("area")
        _need(isinstance(place, dict) and _text(place.get("id")) and "name" in place, 8, "area")
        if area.get("state") in ("not_started", "aborted"):
            _need(place["name"] is None or _text(place["name"]), 8, "area")
            _need(not writer or area.keys() == {"area", "state"}, 8, "a key of an area nothing was recorded in")
            continue
        _need(_text(place["name"]) and area.get("state") == "completed" and AREA_KEYS <= area.keys(), 8, "area")
        _need(area["capture_mode"] in ("single", "snapshot") and area["ended_by"] in ("user", "ceiling", None), 8,
              "how an area ended")
        _need(_time(area["started_at"]) and _time(area["ended_at"]), 8, "the times of an area")
        _need(isinstance(area["samples_file"], str) and _whole(area["unread_samples"], 0), 8, "samples")
        one, many, code = area["closing_scan_file"], area["closing_snapshot"], area["closing_code"]
        _need(one is None or many is None and area["capture_mode"] == "single" and isinstance(one, str), 8, "closing")
        _need(code is None or one is many is None and code in WALKTEST_END_CODES | UNREAD_CODES, 8, "closing_code")
        if many is not None:
            _need(isinstance(many, dict) and area["capture_mode"] == "snapshot", 8, "closing_snapshot")
            listed = many.get("scan_files")
            _need(isinstance(listed, list) and listed and all(isinstance(name, str) for name in listed), 8, "scan_files")
            _need(_time(many.get("started_at")) and _time(many.get("ended_at"))
                  and _whole(many.get("warmup_scans"), 0, len(listed)), 8, "closing_snapshot")
            scans += listed
        scans += [one] if one is not None else []
        samples.append(area["samples_file"])
    return scans, samples


def _samples(raw: bytes, writer: bool) -> list[dict]:
    """A samples file; ValueError when it is none."""
    held = _object(raw)
    if held.get("samples_version") != 1 or held.get("counters") != "cumulative" or not isinstance(
            held.get("samples"), list):
        raise ValueError("no samples file")
    samples, before = held["samples"], 0
    _need(len(samples) <= SAMPLES, 12, "too many samples")
    for sample in samples if writer else ():
        if not SAMPLE_KEYS <= sample.keys() <= SAMPLE_KEYS | SAMPLE_OPTIONAL:
            raise ValueError("the keys of a sample")
        moment = _time(sample["at"])
        if moment is None or moment.utcoffset() != timedelta(0) or not isinstance(sample["connected"], bool):
            raise ValueError("a sample's time")
        if not sample["connected"] and any(sample[key] is not None for key in SAMPLE_KEYS - {"at", "connected"}):
            raise ValueError("a value without a connection")
        number = sample["association"]
        if number is not None:
            if not _whole(number, 1) or number not in (before, before + 1):
                raise ValueError("association")
            before = number
        if _long(sample):
            raise ValueError("a long text")
    return samples


def _item(manifest: dict, writer: bool) -> tuple[list[str], list[str]]:
    """Step 8 for one item: the names of its scans' files, and of its samples'."""
    if manifest["kind"] == "walktest":
        meta = manifest.get("meta")
        _need(not manifest.keys() & {"scans", "scan_files"}, 8, "scan_files")
        _need(manifest.get("source_platform") in PLATFORMS and isinstance(meta, dict), 8, "shape")
        _need(_time(meta.get("started_at")), 8, "started_at")
        return _walktest(meta, writer)
    listed, meta = manifest.get("scan_files"), manifest.get("meta")
    _need("scans" not in manifest and isinstance(listed, list) and listed, 8, "scan_files")
    _need(all(isinstance(name, str) for name in listed), 8, "scan_files")
    _need(manifest.get("source_platform") in PLATFORMS and isinstance(meta, dict), 8, "shape")
    _need(_time(meta.get("started_at")), 8, "started_at")
    if manifest["kind"] == "snapshot":
        _snapshot(meta, listed)
        _need(not writer or manifest.keys() == SNAPSHOT_KEYS, 8, "a key an older reader does not know")
    else:
        _session(meta, listed)
    return listed, []


def _known(manifest: dict, kinds: tuple[str, ...]) -> None:
    _need(manifest.get("kind") in kinds, 7, "kind")
    _need(_whole(manifest.get("bundle_version"), 1, 1), 7, "version")


def _long(value) -> bool:
    held = value.values() if isinstance(value, dict) else value if isinstance(value, list) else (value,)
    return any(isinstance(text, str) and len(text) > TEXT for text in held)


def _scan(raw: bytes, writer: bool) -> dict:
    """Step 12 for one scan; ValueError when it is to be skipped."""
    scan = _object(raw)
    moment, networks = _time(scan.get("scanned_at")), scan.get("networks")
    if scan.get("schema_version") != 3 or scan.get("source_platform") not in PLATFORMS or moment is None:
        raise ValueError("no scan record")
    if not isinstance(networks, list) or len(networks) > NETWORKS:
        raise ValueError("networks")
    for network in networks:
        if not isinstance(network, dict) or not ADDRESS.fullmatch(str(network.get("bssid"))):
            raise ValueError("a network")
    if writer:
        if moment.utcoffset() != timedelta(0) or ":" in (scan.get("source") or "") or "interface" in scan:
            raise ValueError("a field a package does not have")
        if any(_long(value) for holder in (scan, *networks) for key, value in holder.items() if key != "networks"):
            raise ValueError("a long text")
    return scan


def check(raw: bytes, writer: bool = False) -> dict:
    """What a package holds: {"manifest", "scans": {file name: scan},
    "samples": {file name: [sample]}, "skipped"}."""
    files = unpack(raw, writer)
    _need("manifest.json" in files, 6, "no manifest")
    _need(not writer or next(iter(files)) == "manifest.json", 6, "the manifest is not first")
    try:
        manifest = _object(files.pop("manifest.json"))
    except (ValueError, RecursionError):
        raise Bad(6, "the manifest is no JSON object") from None
    kinds = ("snapshot", "session", "walktest")
    _known(manifest, kinds if writer else (*kinds, "collection"))
    items = [manifest]
    if manifest["kind"] == "collection":
        items = manifest.get("items")
        _need(isinstance(items, list) and items and all(isinstance(item, dict) for item in items), 8, "items")
        for item in items:
            _known(item, kinds)
    lists = [_item(item, writer) for item in items]
    used = [name for listed, sampled in lists for name in (*listed, *sampled)]
    _need(len(used) == len(set(used)), 9, "a file used twice")
    stated = manifest.get("files")
    _need(stated is not None or manifest["kind"] == "snapshot", 9, "no list of files")
    _need(set(files) == set(used), 9, "the files are not those of the manifest")
    if stated is not None:
        _need(isinstance(stated, list) and all(isinstance(f, dict) for f in stated), 9, "files")
        _need(sorted(str(f.get("name")) for f in stated) == sorted(used), 9, "files names other files")
        for f in stated:
            _need(f.get("size") == len(files[f["name"]]), 10, "size")
            _need(f.get("sha256") == hashlib.sha256(files[f["name"]]).hexdigest(), 10, "SHA-256")
    _need(len(used) <= SCANS, 11, "too many scans")
    scans, samples, skipped = {}, {}, 0
    for listed, sampled in lists:
        good = 0
        for name in sampled:
            try:
                samples[name] = _samples(files[name], writer)
                good += len(samples[name])
            except (ValueError, RecursionError) as exc:
                _need(not writer, 12, f"{name}: {exc}")
        for name in listed:
            try:
                scans[name] = _scan(files[name], writer)
                good += 1
            except (ValueError, RecursionError) as exc:
                _need(not writer, 12, f"{name}: {exc}")
                skipped += 1
        _need(good, 12, "no scan left")
    _need(sum(len(scan["networks"]) for scan in scans.values()) <= RECORDS, 12, "too many networks")
    _need(sum(len(held) for held in samples.values()) <= ALL_SAMPLES, 12, "too many samples")
    return {"manifest": manifest, "scans": scans, "samples": samples, "skipped": skipped}
