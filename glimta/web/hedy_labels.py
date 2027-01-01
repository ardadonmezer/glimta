"""Readable access-point labels in Hedy's answers.

Hedy names an access point by its token (``ap_3``). Put back as its full
BSSID it reads "04:d9:f5:a5:cb:84'e gecti" - exact, and unreadable. The page
shows a label instead:

    zpd · 5 GHz/52 (…cb:84)

the network, the band and channel it was last seen on, and the BSSID's last
two octets; the full BSSID goes in the label's tooltip. What is known decides
the form: without band/channel "zpd (…cb:84)", without the network either
"…cb:84" (and with a band and channel but no network, "5 GHz/52 (…cb:84)").
A hidden network is named by the page's word for hidden, and one of which the
conversation's data or its map says that it sent no name by the sentence for that
(nameless_labels).

Display only: nothing sent to the server or stored changes. The label table
is rebuilt from the conversation's own data blocks each time it is shown -
the network, band and channel of every AP token in them - and when an AP was
seen on different channels, the most recent data block's values win.

Each text Hedy wrote becomes ``segments``: plain text with the network and
area tokens put back as names, and one ``{"ap": label, "bssid": full}`` per
AP token. Joined, they are the item's ``text``. An AP token the map does not
know stays as written.

Card tokens get the same treatment: Hedy says "card_2", the page says
"wlp2s0 (2.4/5/6 GHz)" - one ``{"card": label, "bands": "2.4/5/6 GHz"}``
segment, the bands as its tooltip. Which adapter a token names is read from
the card map of the request that turn answered (hedy_store's ``card_maps``):
the numbering changes when a dongle is plugged in, and an old answer must
keep meaning what it meant. A card token that map does not have stays as
written.
"""

from __future__ import annotations

import re

from glimta.core.anonymise import Mapping
from glimta.core.network_name import HIDDEN, name_state
from glimta.core.rules.model import OWN_NETWORK_HIDDEN, OWN_NETWORK_UNNAMED

#: The character before the BSSID's last two octets.
ELLIPSIS = "…"

#: A card label longer than this is the interface name alone; the bands are
#: then only in the tooltip.
CARD_LABEL_MAX = 24
_CARD = re.compile(r"(?<!\w)card_\d+(?!\w)")


def card_segment(card: dict) -> dict:
    """The segment for one adapter: "<interface> (<bands> GHz)", or the
    interface alone when that is long or the bands are not known."""
    interface = card["interface"]
    bands = card.get("bands")
    listed = "/".join(str(b) for b in bands) + " GHz" if isinstance(bands, list) and bands else ""
    label = f"{interface} ({listed})" if listed else interface
    return {"card": label if len(label) <= CARD_LABEL_MAX else interface, "bands": listed}


def _blocks(turns: list):
    """The data blocks of the conversation, oldest first."""
    for turn in turns:
        if isinstance(turn, dict) and turn.get("role") in ("user", "tool") and isinstance(turn.get("data"), dict):
            yield turn["data"]


def _entries(data: dict):
    """Every (ap, network token, band, channel) a data block states."""
    for network in data.get("networks") or []:
        if isinstance(network, dict):
            yield network.get("ap"), network.get("token"), network.get("band"), network.get("channel")
    link = data.get("link")
    if isinstance(link, dict) and link.get("connected"):
        yield link.get("ap"), link.get("token"), link.get("band"), link.get("channel")
    walktest = data.get("walktest") if isinstance(data.get("walktest"), dict) else {}
    for area in walktest.get("areas") or []:
        if not isinstance(area, dict):
            continue
        surroundings = area.get("surroundings") if isinstance(area.get("surroundings"), dict) else {}
        for network in surroundings.get("networks") or []:
            if isinstance(network, dict):
                yield network.get("ap"), network.get("token"), network.get("band"), network.get("channel")
        for event in area.get("events") or []:
            if isinstance(event, dict) and event.get("band") is not None:
                for key in ("ap", "to_ap"):
                    if event.get(key):
                        yield event.get(key), None, event.get("band"), event.get("channel")


def ap_table(turns: list) -> dict[str, dict]:
    """AP token -> {"token", "band", "channel"}. Within one block the first
    value stated for each field is kept; a later block replaces the earlier
    one's entry for the APs it states (the most recent channel wins)."""
    table: dict[str, dict] = {}
    for data in _blocks(turns):
        seen: dict[str, dict] = {}
        for ap, token, band, channel in _entries(data):
            if not isinstance(ap, str):
                continue
            info = seen.setdefault(ap, {"token": None, "band": None, "channel": None})
            for key, value in (("token", token), ("band", band), ("channel", channel)):
                if info[key] is None and value is not None:
                    info[key] = value
        table.update(seen)
    return table


def _hidden_flags(data: dict):
    """Every (network token, hidden) a data block states: the flag beside the
    token where there is one, then what the findings say of the own network
    (all that a walk test states)."""
    link = data.get("link")
    rows = [*(data.get("networks") or []), *([link] if isinstance(link, dict) else [])]
    for block in ("session", "snapshot"):
        rows += (data[block].get("aps") or []) if isinstance(data.get(block), dict) else []
    for row in rows:
        if isinstance(row, dict):
            yield row.get("token"), row.get("hidden")
    findings = data.get("findings") if isinstance(data.get("findings"), dict) else {}
    for rule, result in (findings.get("results") or {}).items():
        reason = result.get("reason") if isinstance(result, dict) else None
        if reason in (OWN_NETWORK_HIDDEN, OWN_NETWORK_UNNAMED):
            # A session has two: the last scan's, and the one of the series rules.
            subject = findings.get("series_subject" if rule.startswith("series.") else "subject")
            if isinstance(subject, dict):
                yield subject.get("own_token"), reason == OWN_NETWORK_HIDDEN


def nameless_labels(turns: list, mapping: Mapping, hidden_label: str, unnamed_label: str) -> dict[str, str]:
    """What to call each network token that has no name: ``unnamed_label``
    where the conversation's data says that the network is not hidden, else
    ``hidden_label``. As in ap_table, the first statement of a block holds
    and a later block replaces an earlier one's.

    The connection of a snapshot travels without a flag, and that of a network
    around a walk test is not read here; for a token no block states, the map says it
    (Mapping.nameless). Where neither does - a conversation file written
    before the map had that table - a token keeps the word for hidden."""
    hidden: dict[str, bool] = dict(mapping.nameless)
    for data in _blocks(turns):
        stated: dict[str, bool] = {}
        for token, flag in _hidden_flags(data):
            if isinstance(token, str) and isinstance(flag, bool):
                stated.setdefault(token, flag)
        hidden.update(stated)
    return {one_token: hidden_label if name_state(None, hidden.get(one_token, True)) == HIDDEN else unnamed_label
            for one_token, ssid in mapping.ssids.items() if ssid is None}


def ap_label(bssid: str, info: dict | None, mapping: Mapping, nameless: dict[str, str]) -> str:
    """The short label for one access point (see the module docstring).
    ``nameless``: nameless_labels()."""
    tail = ELLIPSIS + bssid[-5:]
    info = info or {}
    network = None
    token = info.get("token")
    if token in mapping.ssids:
        ssid = mapping.ssids[token]
        network = ssid if ssid is not None else nameless.get(token)
    band, channel = info.get("band"), info.get("channel")
    place = f"{band} GHz/{channel}" if band is not None and channel is not None else None
    if network and place:
        return f"{network} · {place} ({tail})"
    if network:
        return f"{network} ({tail})"
    if place:
        return f"{place} ({tail})"
    return tail


class Labeller:
    """Turns Hedy's texts into segments for one conversation."""

    def __init__(self, turns: list, mapping: Mapping, nameless: dict[str, str]) -> None:
        table = ap_table(turns)
        self.aps = {token: {"ap": ap_label(bssid, table.get(token), mapping, nameless), "bssid": bssid}
                    for token, bssid in mapping.aps.items()}
        named = {token: ssid for token, ssid in mapping.ssids.items() if ssid is not None}
        self.names: dict[str, str] = {**named, **nameless, **mapping.areas}
        known = sorted({*self.aps, *self.names}, key=len, reverse=True)
        # The same boundary deanonymise uses: a token stands on its own.
        self.pattern = re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, known)) + r")(?!\w)") if known else None

    def segments(self, text, cards: dict | None = None) -> list[dict]:
        """``cards``: the card map of the request this text answered
        (token -> {"interface", "bands"}), or None."""
        if not isinstance(text, str):
            return []
        out: list[dict] = []
        cards = cards or {}

        def add_text(piece: str) -> None:
            if not piece:
                return
            if out and "text" in out[-1]:
                out[-1]["text"] += piece
            else:
                out.append({"text": piece})

        matches = list(self.pattern.finditer(text)) if self.pattern else []
        matches += [m for m in _CARD.finditer(text) if m.group(0) in cards]
        position = 0
        for match in sorted(matches, key=lambda m: m.start()):
            if match.start() < position:
                continue
            add_text(text[position:match.start()])
            token = match.group(0)
            if token in self.aps:
                out.append(dict(self.aps[token]))
            elif token in self.names:
                add_text(self.names[token])
            else:
                out.append(card_segment(cards[token]))
            position = match.end()
        add_text(text[position:])
        return out

    @staticmethod
    def joined(segments: list[dict]) -> str:
        return "".join(s["text"] if "text" in s else s["ap"] if "ap" in s else s["card"] for s in segments)

    def text(self, text, cards: dict | None = None) -> str:
        return self.joined(self.segments(text, cards)) if isinstance(text, str) else text
