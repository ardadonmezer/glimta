"""What a file calls a wireless card.

The kernel's name of a USB card is often built from its hardware address:
"wlx" and the twelve digits. A file is shared, and must not carry the address,
so such a card is written as "card 1", "card 2", ... A name that is not built
from an address is written as it is.

The label is for what is WRITTEN: records, exports, the meta files, a
conversation. In memory, on the page and in the local API a card keeps its
name - the page sends it back to ask for the next scan. Everything that is
written goes through without_card_names().

The number belongs to the card for as long as the process lives: it is given
the first time the card is seen, in the order the system lists the cards
(seen(), called by every scanner's list_interfaces()), it stays when another
card leaves, and it is not given to a second card.

The way back from a label to the card is card_of(), and only for a file this
process wrote and nothing has changed since. A label alone says nothing:
another process, or another computer, numbers its cards in its own order.
Nothing about it is written to disk.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable
from pathlib import Path

#: A card name built from a hardware address, alone or inside a sentence.
_ADDRESS_NAME = re.compile(r"(?<![0-9A-Za-z])wlx[0-9A-Fa-f]{12}(?![0-9A-Za-z])")

#: The keys under which something written names a card: by itself, after the
#: origin word of a "source", or in the words of an error.
CARD_KEYS = frozenset({
    "interface", "source", "reason", "abort_reason", "last_error", "last_error_detail", "scan_error",
    "scan_error_detail",
})


class CardLabels:
    """The numbers of the cards one process has seen."""

    def __init__(self) -> None:
        self._numbers: dict[str, int] = {}
        self._lock = threading.Lock()

    def seen(self, names: Iterable[str]) -> None:
        """Number the cards of a listing, in its order. A card that has a
        number keeps it."""
        for name in names:
            if _ADDRESS_NAME.fullmatch(name):
                self._number(name)

    def labelled(self, text: str) -> str:
        """`text` with every card name built from an address replaced by the
        card's label; any other text comes back as it is."""
        return _ADDRESS_NAME.sub(lambda found: f"card {self._number(found.group())}", text)

    def _number(self, name: str) -> int:
        with self._lock:
            return self._numbers.setdefault(name.lower(), len(self._numbers) + 1)


#: The labels of this process.
LABELS = CardLabels()


def seen(names: Iterable[str]) -> None:
    """The cards the system just listed, in its order."""
    LABELS.seen(names)


def without_card_names(data: dict) -> dict:
    """A copy of what is about to be written, a card's label in place of
    every name built from an address under one of CARD_KEYS, at any depth.
    `data` is not changed. The networks of a scan name no card and are
    taken as they are."""
    return {key: value if key == "networks" else _written(key, value) for key, value in data.items()}


def _written(key: str, value: object) -> object:
    if isinstance(value, str):
        return LABELS.labelled(value) if key in CARD_KEYS else value
    if isinstance(value, dict):
        return without_card_names(value)
    if isinstance(value, list):
        return [_written(key, one) for one in value]
    return value


class WrittenFiles:
    """Which card the files of this process name: the resolved path -> the
    card's name, and the file's size and modification time as it was left."""

    def __init__(self) -> None:
        self._files: dict[Path, tuple[str, tuple[int, int]]] = {}
        self._lock = threading.Lock()

    def wrote(self, path: Path, name: str | None) -> None:
        """This process has just written `path`, and the card in it is
        `name`. Only a name the file has a label for is kept: any other is
        in the file itself. Never raises for a file that cannot be looked at."""
        try:
            path = path.resolve()
            state = _state(path)
        except OSError:
            return
        with self._lock:
            if name is not None and LABELS.labelled(name) != name:
                self._files[path] = (name, state)
            else:
                self._files.pop(path, None)

    def card_of(self, path: Path, label: str) -> str | None:
        """The name of the card `label` stands for in the file at `path`, or
        None: not a file this process wrote, changed since, or a label that
        is not that card's."""
        try:
            path = path.resolve()
            with self._lock:
                name, state = self._files.get(path, (None, None))
            if name is None or _state(path) != state:
                return None
        except OSError:
            return None
        return name if LABELS.labelled(name) == label else None


def _state(path: Path) -> tuple[int, int]:
    found = path.stat()
    return found.st_size, found.st_mtime_ns


#: The files of this process.
FILES = WrittenFiles()


def wrote(path: Path, name: str | None) -> None:
    """A scan file or a meta file was just written with the card `name`."""
    FILES.wrote(path, name)


def card_of(path: Path, label: str) -> str | None:
    """The card a label in a file of this process stands for, or None."""
    return FILES.card_of(path, label)
