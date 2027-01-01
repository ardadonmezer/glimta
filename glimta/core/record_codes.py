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

import dataclasses
import functools
import types
import typing
from pathlib import Path
from typing import Callable, TypeVar

from glimta.core import jsontext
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


# --- a value of another kind than the field's ------------------------------------
#
# A dataclass holds whatever it is given: a list where a number belongs is read
# without a word and fails later, in the listing that adds it up or sorts by it -
# and then every other record is gone from the screen too. So a record is looked
# at once, where it is read, against the annotations of its own fields.


def _accepts(annotation) -> Callable[[object], bool]:
    """Whether a value read from JSON is of the annotated kind. An annotation
    this does not know accepts everything."""
    origin, args = typing.get_origin(annotation), typing.get_args(annotation)
    if origin in (typing.Union, types.UnionType):
        kinds = [_accepts(arg) for arg in args]
        return lambda value: any(kind(value) for kind in kinds)
    if origin in (list, tuple):
        inner = _accepts(args[0])
        return lambda value: isinstance(value, origin) and all(inner(item) for item in value)
    if origin is dict:
        inner = _accepts(args[1])
        return lambda value: isinstance(value, dict) and all(inner(item) for item in value.values())
    if annotation is type(None):
        return lambda value: value is None
    if annotation is float:
        return lambda value: isinstance(value, (int, float))
    if isinstance(annotation, type) and dataclasses.is_dataclass(annotation):
        return lambda value: isinstance(value, annotation) and wrong_field(value) is None
    if annotation in (str, int, bool, list, tuple, dict):
        return lambda value: isinstance(value, annotation)
    return lambda _value: True


@functools.lru_cache(maxsize=None)
def _kinds(cls: type) -> tuple:
    hints = typing.get_type_hints(cls)
    return tuple((f.name, _accepts(hints[f.name]),
                  f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING)
                 for f in dataclasses.fields(cls))


def wrong_field(record: object) -> str | None:
    """The first field of a dataclass read from JSON whose value is of
    another kind than the field's, or None. A null in a field that has a
    default is let through: a file may say "not known" of what came later."""
    for name, accepts, required in _kinds(type(record)):
        value = getattr(record, name)
        if not accepts(value) and (required or value is not None):
            return name
    return None



def load_meta(
    path: Path,
    schema: int | tuple[int, ...],
    from_dict: Callable[[dict], T],
    broken: Callable[[str, str], Exception],
) -> T:
    """Read one ``*.json`` record: bytes, JSON object, ``schema_version ==
    schema`` (or one of several), ``from_dict``. ``broken(reason, code)``
    builds the exception to raise - the caller's own class, so ``except
    BrokenSessionMeta`` and its kin keep working exactly as before. ``reason``
    keeps the exception's own words (for the log); ``code`` is what the screen
    gets.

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
        data = jsontext.loads(raw)
    except ValueError as exc:
        raise broken(f"not valid JSON: {exc}", "record_not_json") from exc
    if not isinstance(data, dict):
        raise broken("not a JSON object", "record_not_json")
    version = data.get("schema_version")
    if version not in (schema if isinstance(schema, tuple) else (schema,)):
        raise broken(f"schema_version {version!r}, this build reads {schema}", "record_schema")
    try:
        record = from_dict(data)
        wrong = wrong_field(record) if dataclasses.is_dataclass(record) else None
        if wrong is not None:
            raise ValueError(f"the value of {wrong}")
        return record
    except TypeError as exc:
        raise broken(f"missing a required field: {exc}", "record_missing_field") from exc
    except (AttributeError, ValueError) as exc:
        # JSON of another shape inside: a list or a number where a record is
        # expected, or a value the record's own check refuses.
        raise broken(f"not the shape of this record: {exc}", "record_invalid") from exc
