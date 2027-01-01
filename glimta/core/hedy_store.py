"""Hedy conversations on this computer.

The server keeps no conversation: the client sends the whole of it with every
turn (contract v1.3, 5.7) and keeps it here, so a conversation credit was
spent on survives the app being closed. One file per conversation,
``$XDG_DATA_HOME/glimta/hedy/<id>.json`` - a sibling of ``scans/`` and
``sites/``, never inside them (their listings would read it as a broken
record).

**The one file that holds a token map.** A conversation is continued
by sending its earlier turns again exactly as they were sent, tokens and
all, and an answer is shown with the real names put back; both need the map
the conversation was built with. So the map is stored here, beside the
turns, and nowhere else: the file is written by
glimta.core.securefile.write_private (0600, in a 0700 directory) and is not
a share format - nothing exports, uploads or attaches it.

What a conversation holds:

- ``turns``: exactly as sent; hedy turns exactly as the server returned them
  (5.7.1). The store does not check the grammar (glimta.core.hedy_request
  does, before sending).
- ``mapping``: anonymise.Mapping.to_dict().
- ``data_sources``: for each data-bearing turn (by its index in ``turns``),
  what the data was - kind, the record's ref, when it was captured. Local
  only, so a card can say what it shows and open the record again.
- ``sources``: every source the server has named in this conversation, id ->
  {title, publisher, url} (5.7.5 sends only the ids of one turn).
- ``prompt_versions``: each server prompt version seen, in order.
- ``pending_request``: the hedy tool_request waiting for the user, or null.
- ``last_credit`` / ``last_daily``: the latest credit and daily figures.
- ``measurement``: a series Hedy asked for that is being measured (its
  request, the auto-scan session, the count and interval asked and used),
  or null. ``pending_result``: a finished measurement's result that could not
  be sent yet ({request_id, result, attach, error}), or null. Both were added
  without a schema bump: a file without them reads them as null.

A file that cannot be read is listed as broken with a record code
(glimta.core.record_codes), never raised out of a listing.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from glimta.core.anonymise import Mapping
from glimta.core.inplace import remove_file
from glimta.core.record_codes import load_meta
from glimta.core import dirs
from glimta.core.securefile import write_private

log = logging.getLogger(__name__)

SCHEMA_VERSION = 1

_ID = re.compile(r"[0-9a-f]{32}")
_SUFFIX = ".json"


class InvalidConversationId(ValueError):
    """Not a conversation id (32 lowercase hex characters). Checked before
    any path is built, so an id can never name a file outside the store."""


class ConversationNotFound(LookupError):
    """No conversation with that id."""


class ConversationUnreadable(Exception):
    """The file is there and cannot be used. ``code`` is one of
    record_codes.RECORD_CODES; ``reason`` is for the log only."""

    def __init__(self, reason: str, code: str):
        super().__init__(reason)
        self.reason = reason
        self.code = code


def hedy_root() -> Path:
    """``<data home>/glimta/hedy`` on Linux, ``<private>\\hedy`` on Windows
    (``glimta.core.dirs.hedy_dir``). Derived on every call, never cached."""
    return dirs.hedy_dir()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def check_id(conversation_id: object) -> str:
    if not isinstance(conversation_id, str) or not _ID.fullmatch(conversation_id):
        raise InvalidConversationId("not a conversation id")
    return conversation_id


def _path(conversation_id: str, root: Path | None) -> Path:
    return (root or hedy_root()) / (check_id(conversation_id) + _SUFFIX)


def _object_or_none(value, key: str) -> dict | None:
    if value is not None and not isinstance(value, dict):
        raise ValueError(f"{key} is not an object")
    return value


@dataclass
class Conversation:
    id: str
    title: str
    created_at: str
    updated_at: str
    turns: list = field(default_factory=list)
    mapping: Mapping = field(default_factory=Mapping)
    # turn index -> {"kind", "ref", "captured_at"}
    data_sources: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)
    prompt_versions: list = field(default_factory=list)
    pending_request: dict | None = None
    last_credit: dict | None = None
    last_daily: dict | None = None
    measurement: dict | None = None
    pending_result: dict | None = None
    # hedy turn index -> the card map of the request that turn answered:
    # {"card_1": {"interface": "wlp2s0", "bands": ["2.4", "5", "6"]}, ...}.
    # What Hedy's "card_2" meant THEN - the numbering moves when a dongle is
    # plugged in. Local only, like the token mapping: never sent, and absent
    # from a conversation stored before this existed.
    card_maps: dict = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    def add_sources(self, sources: dict | None) -> None:
        """Keep every source this conversation has been given; a later turn
        naming the same id refreshes its details."""
        for source_id, details in (sources or {}).items():
            if isinstance(source_id, str) and isinstance(details, dict):
                self.sources[source_id] = dict(details)

    def note_prompt_version(self, version: str | None) -> None:
        if version and (not self.prompt_versions or self.prompt_versions[-1] != version):
            self.prompt_versions.append(version)

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "id": self.id,
            "title": self.title,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "turns": self.turns,
            "mapping": self.mapping.to_dict(),
            "data_sources": {str(index): entry for index, entry in self.data_sources.items()},
            "sources": self.sources,
            "prompt_versions": self.prompt_versions,
            "pending_request": self.pending_request,
            "last_credit": self.last_credit,
            "last_daily": self.last_daily,
            "measurement": self.measurement,
            "pending_result": self.pending_result,
            "card_maps": {str(index): cards for index, cards in self.card_maps.items()},
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Conversation":
        """TypeError for a missing field, ValueError for a malformed one."""
        check_id(data["id"])
        for key in ("title", "created_at", "updated_at"):
            if not isinstance(data[key], str):
                raise ValueError(f"{key} is not a string")
        turns = data["turns"]
        if not isinstance(turns, list) or not all(isinstance(t, dict) for t in turns):
            raise ValueError("turns is not a list of objects")
        raw_sources = data["data_sources"]
        if not isinstance(raw_sources, dict):
            raise ValueError("data_sources is not an object")
        data_sources = {}
        for index, entry in raw_sources.items():
            if not (isinstance(index, str) and index.isdigit()) or not isinstance(entry, dict):
                raise ValueError("data_sources entry is malformed")
            data_sources[int(index)] = entry
        if not isinstance(data["sources"], dict):
            raise ValueError("sources is not an object")
        versions = data["prompt_versions"]
        if not isinstance(versions, list) or not all(isinstance(v, str) for v in versions):
            raise ValueError("prompt_versions is not a list of strings")
        card_maps = {}
        raw_cards = data.get("card_maps") or {}
        if not isinstance(raw_cards, dict):
            raise ValueError("card_maps is not an object")
        for index, cards in raw_cards.items():
            if not (isinstance(index, str) and index.isdigit()) or not isinstance(cards, dict) or not all(
                    isinstance(token, str) and isinstance(card, dict) and isinstance(card.get("interface"), str)
                    for token, card in cards.items()):
                raise ValueError("card_maps entry is malformed")
            card_maps[int(index)] = cards
        return cls(
            id=data["id"], title=data["title"],
            created_at=data["created_at"], updated_at=data["updated_at"],
            turns=turns, mapping=Mapping.from_dict(data["mapping"]),
            data_sources=data_sources, sources=data["sources"], prompt_versions=versions,
            pending_request=_object_or_none(data["pending_request"], "pending_request"),
            last_credit=_object_or_none(data["last_credit"], "last_credit"),
            last_daily=_object_or_none(data["last_daily"], "last_daily"),
            measurement=_measurement(data.get("measurement")),
            pending_result=_object_or_none(data.get("pending_result"), "pending_result"),
            card_maps=card_maps,
            schema_version=data["schema_version"],
        )


def _measurement(value) -> dict | None:
    """The series being measured: what its progress is worked out from is
    there and of its kind."""
    found = _object_or_none(value, "measurement")
    if found is not None and not (
            isinstance(found.get("session_id"), str) and isinstance(found.get("count"), int)
            and isinstance(found.get("interval_s"), (int, float))):
        raise ValueError("measurement is malformed")
    return found


def _from_dict_strict(data: dict) -> Conversation:
    try:
        return Conversation.from_dict(data)
    except KeyError as exc:
        # load_meta reads TypeError as "a field is missing".
        raise TypeError(f"missing {exc}") from exc


def new(title: str = "") -> Conversation:
    """A new, empty conversation with a fresh id and map. In memory until
    the first save(): an empty conversation is not listed."""
    now = _now()
    return Conversation(id=uuid.uuid4().hex, title=title, created_at=now, updated_at=now)


def load(conversation_id: str, root: Path | None = None) -> Conversation:
    path = _path(conversation_id, root)

    def broken(reason: str, code: str) -> Exception:
        if code == "record_missing":
            return ConversationNotFound(conversation_id)
        return ConversationUnreadable(reason, code)

    try:
        conversation = load_meta(path, SCHEMA_VERSION, _from_dict_strict, broken)
    except (ValueError, InvalidConversationId) as exc:
        raise ConversationUnreadable(f"malformed: {exc}", "record_invalid") from exc
    if conversation.id != conversation_id:
        raise ConversationUnreadable("the file's id is not its name", "record_invalid")
    return conversation


def save(conversation: Conversation, root: Path | None = None) -> Path:
    """Write the conversation (0600) and stamp updated_at."""
    path = _path(conversation.id, root)
    conversation.updated_at = _now()
    text = json.dumps(conversation.to_dict(), indent=2, ensure_ascii=False) + "\n"
    return write_private(path, text)


def list_conversations(root: Path | None = None) -> list[dict]:
    """Every stored conversation, newest first: ``{id, broken: False, title,
    updated_at, turn_count}``, or ``{id, broken: True, code}`` for a file that
    cannot be used (listed after the readable ones). Files that are not named
    like a conversation (a write's temporary sibling) are not listed."""
    folder = root or hedy_root()
    try:
        names = sorted(p.name for p in folder.iterdir())
    except FileNotFoundError:
        return []
    good, bad = [], []
    for name in names:
        stem = name[: -len(_SUFFIX)] if name.endswith(_SUFFIX) else None
        if stem is None or not _ID.fullmatch(stem):
            continue
        try:
            conversation = load(stem, root=folder)
        except (ConversationUnreadable, ConversationNotFound) as exc:
            code = exc.code if isinstance(exc, ConversationUnreadable) else "record_missing"
            log.warning("hedy conversation %s is unreadable: %s", stem, code)
            bad.append({"id": stem, "broken": True, "code": code})
            continue
        good.append({
            "id": conversation.id, "broken": False, "title": conversation.title,
            "updated_at": conversation.updated_at, "turn_count": len(conversation.turns),
        })
    good.sort(key=lambda entry: entry["updated_at"], reverse=True)
    return good + bad


def rename(conversation_id: str, title: str, root: Path | None = None) -> Conversation:
    conversation = load(conversation_id, root=root)
    conversation.title = title
    save(conversation, root=root)
    return conversation


def delete(conversation_id: str, root: Path | None = None) -> bool:
    """Remove the conversation (and a leftover temporary sibling). True if
    there was one."""
    path = _path(conversation_id, root)
    existed = False
    for target in (path, path.with_name(path.name + ".tmp")):
        try:
            remove_file(target)
            existed = existed or target == path
        except FileNotFoundError:
            pass
    return existed
