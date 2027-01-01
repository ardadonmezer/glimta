"""One POST /v1/hedy body, built from a stored conversation (contract v1.3,
5.7).

The conversation's turns are already what goes out: user text tokenised
(anonymise.tokenise_text), data blocks built by the payload builders with the
conversation's one map, hedy turns exactly as the server returned them. This
module only puts the envelope around them, checks the turn grammar the server
checks (so a broken conversation is caught here, not charged as an
invalid_request round trip), and keeps the body under the size limit by the
contract's own rule.
"""

from __future__ import annotations

import copy
import json

from glimta.core.anonymise import PAYLOAD_VERSION
from glimta.core.license_client import PLATFORM

#: 5.7: the body limit, 256 KiB.
BODY_LIMIT = 262144

ROLES = ("user", "hedy", "tool")
HEDY_KINDS = ("answer", "tool_request", "declined")
#: The request kinds a data block can give (5.7.2), plus "followup".
KINDS = ("scan", "session", "snapshot", "walktest", "followup")

OMITTED = {"omitted": True}


class InvalidTurns(ValueError):
    """The conversation breaks the 5.7.1 grammar. ``index`` is the turn at
    fault (or None for the list as a whole)."""

    def __init__(self, reason: str, index: int | None = None):
        super().__init__(reason if index is None else f"turn {index}: {reason}")
        self.reason = reason
        self.index = index

    @property
    def log_facts(self) -> tuple[str, ...]:
        """For a log line (glimta.core.logline): which turn."""
        return () if self.index is None else (f"turn {self.index:d}",)


class PayloadTooLarge(Exception):
    """Over the limit even with every data block but the newest omitted."""

    def __init__(self, size: int, limit: int):
        super().__init__(f"{size} bytes, the limit is {limit}")
        self.size = size
        self.limit = limit


def encode_body(body: dict) -> bytes:
    """The bytes that are sent - the same serialisation as
    license_client's request path, so the size measured is the size sent."""
    return json.dumps(body).encode("utf-8")


def block_kind(data) -> str | None:
    """Which builder made a data block (5.7.2), or None for no data or an
    omitted one."""
    if not isinstance(data, dict) or data.get("omitted") is True:
        return None
    for kind in ("walktest", "session", "snapshot"):
        if kind in data:
            return kind
    if "networks" in data:
        return "scan"
    return None


def request_kind(turns: list) -> str:
    """5.7: the kind of the newest data block - which, as the last turn is the
    one being answered, is the last turn's own data; ``followup`` when the
    last turn carries no data."""
    if not turns:
        return "followup"
    return block_kind(turns[-1].get("data")) or "followup"


def validate_turns(turns) -> None:
    """The 5.7.1 grammar, as the server applies it. Raises InvalidTurns.

    - a non-empty list that starts with a user turn and ends with a user or
      tool turn;
    - user and tool turns alternate with hedy turns: every user or tool turn
      is answered by exactly one hedy turn;
    - a hedy turn is exactly one of answer, tool_request, declined;
    - a tool turn answers the tool_request just before it, with its id.
    """
    if not isinstance(turns, list) or not turns:
        raise InvalidTurns("a conversation needs at least one turn")
    for index, turn in enumerate(turns):
        if not isinstance(turn, dict) or turn.get("role") not in ROLES:
            raise InvalidTurns("not a turn of a known role", index)
        role = turn["role"]
        asking = index % 2 == 0
        if asking and role == "hedy":
            raise InvalidTurns("a hedy turn must answer a user or tool turn", index)
        if not asking and role != "hedy":
            raise InvalidTurns("a user or tool turn must be answered before the next one", index)
        if role == "user":
            _check_keys(turn, {"role", "text"}, {"data"}, index)
            if not isinstance(turn["text"], str):
                raise InvalidTurns("text is not a string", index)
            _check_data(turn, index)
        elif role == "tool":
            _check_keys(turn, {"role", "request_id", "result"}, {"data"}, index)
            if index == 0:
                raise InvalidTurns("the conversation starts with a user turn", index)
            asked = turns[index - 1].get("tool_request")
            if not isinstance(asked, dict) or asked.get("id") != turn["request_id"]:
                raise InvalidTurns("a tool turn without its request", index)
            if not isinstance(turn["result"], str):
                raise InvalidTurns("result is not a string", index)
            _check_data(turn, index)
        else:
            present = [kind for kind in HEDY_KINDS if kind in turn]
            if len(present) != 1 or set(turn) != {"role", present[0]}:
                raise InvalidTurns("a hedy turn is exactly one of answer, tool_request, declined", index)
            if present[0] == "tool_request" and not (
                isinstance(turn["tool_request"], dict) and isinstance(turn["tool_request"].get("id"), str)
            ):
                raise InvalidTurns("a tool request without an id", index)
    if turns[0]["role"] != "user":
        raise InvalidTurns("the conversation starts with a user turn", 0)
    if turns[-1]["role"] == "hedy":
        raise InvalidTurns("the last turn is a user or tool turn", len(turns) - 1)


def _check_keys(turn: dict, required: set, optional: set, index: int) -> None:
    keys = set(turn)
    if not required <= keys or keys - required - optional:
        raise InvalidTurns(f"a {turn['role']} turn has {sorted(required | optional)} and nothing else", index)


def _check_data(turn: dict, index: int) -> None:
    if "data" in turn and not isinstance(turn["data"], dict):
        raise InvalidTurns("data is not an object", index)


def build_request(conversation, capabilities: dict, client: dict) -> dict:
    """The body of POST /v1/hedy for ``conversation`` (a hedy_store
    Conversation, or anything with ``turns``) as it stands.

    ``client``: ``{"app_version", "locale"}``; the platform is this build's.
    The turns are checked (InvalidTurns) and copied, never changed."""
    turns = conversation.turns
    validate_turns(turns)
    return {
        "payload_version": PAYLOAD_VERSION,
        "kind": request_kind(turns),
        "client": {"platform": PLATFORM, "app_version": client["app_version"],
                   "locale": client["locale"]},
        "capabilities": capabilities,
        "conversation": copy.deepcopy(turns),
    }


def fit_to_limit(body: dict, limit: int = BODY_LIMIT) -> dict:
    """``body`` if it fits; otherwise a copy with the data of every
    data-bearing turn except the newest replaced by ``{"omitted": true}``
    (5.7). Hedy turns and texts are kept as they are. Raises PayloadTooLarge
    when even that does not fit."""
    size = len(encode_body(body))
    if size <= limit:
        return body
    fitted = copy.deepcopy(body)
    bearing = [i for i, turn in enumerate(fitted["conversation"])
               if turn.get("role") in ("user", "tool") and "data" in turn]
    for index in bearing[:-1]:
        fitted["conversation"][index]["data"] = dict(OMITTED)
    size = len(encode_body(fitted))
    if size > limit:
        raise PayloadTooLarge(size, limit)
    return fitted
