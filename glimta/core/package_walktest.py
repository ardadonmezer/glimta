"""The numbers of a walk-test out of a package, as the walk-test's own page has
them for one that was recorded here (glimta.core.walktest_report).

They are worked out when they are asked for, from the samples and the closing
scans the package brought. The areas have no id of this computer: each goes by
its place, and its name is text.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from itertools import pairwise

from glimta.core import jsontext, walktest_report
from glimta.core.holes import gap_seconds_for
from glimta.core.models import ScanResult
from glimta.core.package_items import PackageItem, WalkedArea
from glimta.core.package_samples import is_samples_file, read_samples
from glimta.core.scan_schema import ScanRecordError, read_record
from glimta.core.snapshot_report import Uncomputable, snapshot_aps
from glimta.core.walktests import SAMPLE_INTERVAL_S

#: The words of a walk-test's record for the state of an area.
_AREA_STATUS = {"completed": "done", "aborted": "aborted", "not_started": None, "unknown": "unknown"}


def walktest_body(
    item: PackageItem, samples: Callable[[int], bytes | None], scan: Callable[[int], bytes | None]
) -> dict:
    """The walk-test in the shape of GET /api/walktests/<id>, without what is
    this computer's. ``samples`` and ``scan`` give the file of an area's
    samples, by its place from 1, and of a scan, by its number; None where it
    cannot be had."""
    held = item.walktest
    walked = [area for area in held.areas if area.recorded]
    return {
        "status": item.state,
        "last_error_code": item.end_code,
        "started_at": item.started_at,
        "ended_at": item.ended_at,
        "capture_mode": next((area.capture_mode for area in walked if area.capture_mode), None),
        # Whether a closing scan was made or tried anywhere.
        "environment_scan": any(area.closing or area.closing_code for area in walked),
        "duration_cap_s": held.area_cap_s,
        "planned_areas": [str(place) for place, _walked in enumerate(held.areas, 1)],
        "areas": [_area(place, area, held.sample_interval_s, samples, scan) for place, area in enumerate(held.areas, 1)],
    }


def _area(place: int, area: WalkedArea, interval: float | None, samples: Callable, scan: Callable) -> dict:
    said = {"area_id": str(place), "area_name": area.name, "status": _AREA_STATUS[area.state]}
    if not area.recorded:
        return said
    code, read = area.samples_code, None
    if area.sample_count is not None:
        read = _samples(samples(place))
        if read is None:
            code = "record_unknown"
    networks, aps, problem = None, None, None
    if area.closing:
        scans = [_scan(scan(number)) for number in area.closing]
        if any(one is None for one in scans) or area.capture_mode != "single" and len(scans) < 2:
            # Part of a closing snapshot would be another count of scans, and
            # one scan alone counts nothing.
            problem = "record_unknown"
        elif area.capture_mode == "single":
            networks = scans[0].networks
        else:
            aps = snapshot_aps(scans, str(place))
            if isinstance(aps, Uncomputable):
                aps, problem = None, aps.reason
    report = walktest_report.area_report(
        read or (), networks, aps, ended_at=_end(area, interval, read), gap_seconds=_gap_seconds(interval, read or ()))
    if read is None and code is None:
        # Nobody sampled: the time in the area is what the package says it was.
        lasted = _seconds_between(area.started_at, area.ended_at)
        report["connection"]["duration_s"] = None if lasted is None or lasted < 0 else round(lasted, 1)
    if problem:
        report["surroundings_error"] = problem
    return {
        **said, "samples_code": code, "sampled": read is not None or code is not None,
        "scan_error_code": area.closing_code, "sample_count": len(read or ()), "bad_line_count": area.unread_samples, "closing": area.closing,
        "warmup_scans": area.warmup_scans, "report": report,
    }


def _end(area: WalkedArea, interval: float | None, samples: tuple | None) -> str | None:
    """Until when the last sample lasted: the end of the area. Not known, or
    before that sample, it is the sample's own time - nobody knows more. Only
    beside samples taken once a second, as this program takes them, the end
    may be a whole second and a little early (walktest_report)."""
    if not samples or interval == SAMPLE_INTERVAL_S and area.ended_at is not None:
        return area.ended_at
    last = samples[-1].at_utc
    return last if (_seconds_between(last, area.ended_at) or 0) <= 0 else area.ended_at


def _gap_seconds(interval: float | None, samples: tuple) -> float:
    """From where on a time without samples is a gap (glimta.core.holes): by
    the interval the package says. Without one by the middle one of the
    distances the samples have, so that none is called a gap for being as long
    as the others are."""
    if interval is None:
        apart = sorted(_seconds_between(one.at_utc, other.at_utc) for one, other in pairwise(samples))
        interval = apart[len(apart) // 2] if apart else 0
    return gap_seconds_for(interval)


def _seconds_between(earlier: str | None, later: str | None) -> float | None:
    """None where one of the two is not known."""
    if earlier is None or later is None:
        return None
    return (datetime.fromisoformat(later) - datetime.fromisoformat(earlier)).total_seconds()


def _samples(raw: bytes | None) -> tuple | None:
    try:
        data = None if raw is None else jsontext.loads(raw)
    except ValueError:
        return None
    return read_samples(data).samples if is_samples_file(data) else None


def _scan(raw: bytes | None) -> ScanResult | None:
    if raw is None:
        return None
    try:
        return read_record(jsontext.loads(raw)).result
    except (ScanRecordError, ValueError):
        return None
