"""Walk-test packages as another program may write them: the invented record of
package_records, with less in it, other words, or other times than this
program's own writer gives. All of them are packages a reader has to accept
(docs/package-format.md, "A walk test")."""

from __future__ import annotations

import io
import zipfile

import package_records as records
from glimta.core.package import walktest_package
from test_package_reader import remade, unzip

#: When the samples of the first area were taken: nothing about them is even.
#: The longest distance is 31 seconds.
UNEVEN = (0, 0.5, 4, 12, 13, 44, 45, 52, 60)
FIRST, SECOND = "area1-samples.json", "area2-samples.json"


def base(**said) -> bytes:
    return walktest_package(*records.walktest_ids(records.walktest(**{"site": "Another Site", **said}))).data


def least(manifest, files) -> None:
    """The first area says when and whether; the second what a phone knows."""
    for name, keys in ((FIRST, ()), (SECOND, ("bssid", "ssid", "freq_mhz", "signal_dbm"))):
        file = files[name]
        del file["counters"]
        file["samples"] = [{key: value for key, value in sample.items() if key in ("at", "connected", *keys)}
                           for sample in file["samples"]]


def spaced(seconds, interval="absent"):
    """The first area sampled at these seconds, and what is said of the
    interval: a value, or "absent"."""
    def edit(manifest, files):
        meta, area = manifest["meta"], manifest["meta"]["areas"][0]
        first = files[FIRST]["samples"][0]
        files[FIRST]["samples"] = [
            {**first, "at": records.sample(second).at_utc, "tx_retries": 3 * number, "signal_dbm": -50 - number}
            for number, second in enumerate(seconds)]
        area["ended_at"] = records.at(seconds[-1])
        del meta["sample_interval_s"]
        if interval != "absent":
            meta["sample_interval_s"] = interval
    return edit


def unsampled(*areas, absent=False):
    """These areas have their closing scans and no samples."""
    def edit(manifest, files):
        for number in areas:
            area = manifest["meta"]["areas"][number]
            del files[area["samples_file"]]
            area["samples_file"] = None
            if absent:
                del area["samples_file"]
    return edit


def other_words(manifest, _files) -> None:
    manifest["meta"]["area_cap_s"] = None
    manifest["meta"]["areas"][0]["ended_by"] = "battery"


def without_a_cap(manifest, _files) -> None:
    del manifest["meta"]["area_cap_s"]


def aborted(manifest, _files) -> None:
    """The walk stopped in the second area, and what it has of it is there."""
    manifest["meta"].update(state="aborted", end_code="interface_lost")
    manifest["meta"]["areas"][1]["state"] = "aborted"


def twice(manifest, _files) -> None:
    """The first area, walked again; the third was not reached."""
    areas = manifest["meta"]["areas"]
    areas[1]["area"] = dict(areas[0]["area"])


def reserved(manifest, files) -> None:
    manifest["meta"]["plan"] = {"RESERVED": [[0, 0], [4.5, 3]], "image": None}
    manifest["meta"]["areas"][0]["position"] = {"RESERVED": 1.5, "y": [2]}
    for number, sample in enumerate(files[FIRST]["samples"]):
        sample["position"] = [None, True, "RESERVED", number, [number, 1.25], {"x": {"RESERVED": -1e3}}][number % 6]


#: One of each, by the name it has where it is handed to other programs.
EACH = {
    "6a-least-samples": least,
    "6b-uneven-samples": spaced(UNEVEN, 10.0),
    "6c-no-samples": unsampled(0),
    "6d-other-words": other_words,
    "6e-aborted-area": aborted,
    "6f-area-twice": twice,
}

#: The same points said in the other ways, and the two reserved names.
ALSO = {
    **{f"interval {interval}": spaced([interval * n for n in range(9)], interval) for interval in (0.5, 2.0, 10.0)},
    "interval absent": spaced(UNEVEN), "interval null": spaced(UNEVEN, None), "interval wrong": spaced(UNEVEN, 1.0),
    "no samples, absent": unsampled(0, absent=True), "no samples at all": unsampled(0, 1),
    "no cap": without_a_cap, "reserved names": reserved,
}


def made(edit, **said) -> bytes:
    return remade(base(**said), edit)


def dated(raw: bytes) -> bytes:
    """The same package without the moment it was made in it."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zipped:
        for name, data in unzip(raw).items():
            zipped.writestr(zipfile.ZipInfo(name), data, zipfile.ZIP_DEFLATED)
    return out.getvalue()
