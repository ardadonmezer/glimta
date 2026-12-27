"""What is known of a network's name: the one place that tells a hidden
network from one without a name.

=============  ===========  =========
ssid           hidden       state
=============  ===========  =========
a name         False, None  named
"" or None     False, None  unnamed
any            True         hidden
=============  ===========  =========

- ``named``: a name is known, also one shown from octets that are not UTF-8.
- ``hidden``: the network sent a name element, empty or all zero.
- ``unnamed``: no name is known, and nothing says that it was hidden. Either
  no name element was heard, or the data (an older file) does not say.

``unnamed`` never claims that a network hides its name: where the knowledge
is missing, that is the answer.
"""

from __future__ import annotations

NAMED = "named"
HIDDEN = "hidden"
UNNAMED = "unnamed"


def name_state(ssid: str | None, hidden: bool | None) -> str:
    """NAMED, HIDDEN or UNNAMED (the module's table)."""
    if hidden is True:
        return HIDDEN
    return NAMED if ssid else UNNAMED


def hidden_key(ssid: str | None, hidden: bool | None) -> dict[str, bool]:
    """What a row that has only "ssid" gains: {"hidden": true or false} when
    the name is unknown and it is known whether it was hidden, else nothing.
    A row without the key: its name is known, or nobody recorded it."""
    return {"hidden": hidden} if not ssid and hidden is not None else {}


def unnamed_key(ssid: str | None, hidden: bool | None) -> dict[str, bool]:
    """What an entry that already has "hidden" gains in the data sent with an
    AI analysis: {"unnamed": true} for a network whose name is not known and
    of which nothing says that it was hidden, else nothing. A hidden false
    alone reads as if the network showed its name."""
    return {"unnamed": True} if name_state(ssid, hidden) == UNNAMED else {}
