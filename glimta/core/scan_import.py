"""The checks a scan from outside goes through, whichever way it came in: as a
file of its own (the history import) or as one of a package
(glimta.core.package_reader).

The outcome is data: what was read, or an exception that says what is wrong.
The wording belongs to whoever shows it.
"""

from __future__ import annotations

from dataclasses import dataclass

from glimta.core.scan_schema import LoadedRecord, ScanRecordError, fits_import, read_record, without_long_texts


class AnonymisedExport(ScanRecordError):
    """The data that is sent for an analysis, not a scan."""

    fields = ("payload_version",)

    def __init__(self, payload_version: object) -> None:
        self.payload_version = payload_version
        super().__init__()


class BeyondImportBounds(ScanRecordError):
    """A scan, but with more networks or a longer text than one can have."""


@dataclass(frozen=True)
class CheckedScan:
    """``data`` is what was read: the file's own value, or, when an optional
    text went (``shortened``), a copy without it."""

    data: dict
    loaded: LoadedRecord
    shortened: bool


def check_scan(data: object, *, kept: bool) -> CheckedScan:
    """A parsed file (glimta.core.jsontext.loads) as a scan, or
    ScanRecordError.

    ``kept``: the file is stored as it came, so one with a text beyond its
    bound is refused. Otherwise such a text is unknown where its field is
    optional (scan_schema.without_long_texts).
    """
    if isinstance(data, dict) and "payload_version" in data and "schema_version" not in data:
        raise AnonymisedExport(data.get("payload_version"))
    shortened = False
    if not kept:
        without = without_long_texts(data)
        data, shortened = without, without != data
    loaded = read_record(data)
    if not fits_import(data):
        raise BeyondImportBounds()
    return CheckedScan(data, loaded, shortened)
