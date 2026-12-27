"""One vocabulary for "this record on disk cannot be used", shared by every
listing that shows a broken entry: an auto-scan session, a saved scan, a
site, an area, a snapshot, a walk-test run, a walk-test area.

The screens name a *kind* of breakage in their own words; the exception's
own text - the path, the errno, the parser's message - is for the server's
log and never leaves the server (the same rule glimta.core.snapshot_report
applies to an excluded snapshot). Each ``Broken*Meta`` class carries both:
``reason`` for the log, ``code`` (one of ``RECORD_CODES``) for the screen.

``load_meta`` is the one reader behind every ``read_*_meta``: the six used
to be copies of each other, and six copies is how one of them ends up with
a code the others do not know.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, TypeVar

from glimta.core.inplace import read_text

#: Every code a broken record can carry, in the order a reader meets them.
RECORD_CODES = (
    "record_missing",        # the file is not there (an orphan directory)
    "record_unreadable",     # it is there and could not be read (permissions, I/O, not UTF-8)
    "record_not_json",       # not valid JSON, or JSON that is not an object
    "record_schema",         # a schema_version this build does not read
    "record_missing_field",  # a JSON object short of a field the record needs
    "record_invalid",        # JSON, but not the kind of record expected (a saved scan)
)

T = TypeVar("T")


def load_meta(
    path: Path,
    schema: int,
    from_dict: Callable[[dict], T],
    broken: Callable[[str, str], Exception],
) -> T:
    """Read one ``*.json`` record: bytes, JSON object, ``schema_version ==
    schema``, ``from_dict``. ``broken(reason, code)`` builds the exception to
    raise - the caller's own class, so ``except BrokenSessionMeta`` and its
    kin keep working exactly as before. ``reason`` keeps the exception's own
    words (for the log); ``code`` is what the screen gets.

    A missing file says "unreadable" in its reason like any other OSError -
    the code (``record_missing``) is what tells the two apart.
    """
    try:
        # inplace.read_text: on Windows a read that meets a writer replacing
        # the file waits for it (briefly) instead of reading as unreadable.
        raw = read_text(path, encoding="utf-8")
    except FileNotFoundError as exc:
        raise broken(f"unreadable: {exc}", "record_missing") from exc
    except (OSError, ValueError) as exc:  # ValueError: not UTF-8
        raise broken(f"unreadable: {exc}", "record_unreadable") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise broken(f"not valid JSON: {exc}", "record_not_json") from exc
    if not isinstance(data, dict):
        raise broken("not a JSON object", "record_not_json")
    version = data.get("schema_version")
    if version != schema:
        raise broken(f"schema_version {version!r}, this build reads {schema}", "record_schema")
    try:
        return from_dict(data)
    except TypeError as exc:
        raise broken(f"missing a required field: {exc}", "record_missing_field") from exc
