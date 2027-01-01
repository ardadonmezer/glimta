"""Turning a scan into something that can leave the machine.

Glimta's central claim is that raw scan data stays local. Once an analysis
feature exists, something has to be sent, and this module is where that claim
either holds or fails - so it is written before the feature, on its own, and
tested against a real recording.

What goes and what does not:

- **SSIDs become index tokens** (`network_3`), not invented names. A plausible
  name reads as meaningful to a model and invites it to comment on something
  that is not there.
- **BSSIDs become sequential tokens** (`ap_4`), one per address in order of
  first sight; the address itself never leaves. The token is what lets an
  analysis follow one access point across several scans. It is not a hash: a
  salted MAC hash can be brute-forced once the salt is known, and the OUI
  narrows the space to a few million candidates, while an index gives
  nothing away.
- **The manufacturer is sent** - a many-to-one OUI mapping is a far weaker
  identifier than the channel and signal already in the payload. It is read
  straight from the scan, `vendor_basis` beside it: `oui` for a normal read,
  `inferred-from-bssid` when a locally-administered BSSID's maker was worked
  out from a globally-administered sibling in the same scan, `unknown` when
  neither applied. Nothing is blanked for being locally administered - the
  scan already gave the honest answer.
- **Relationships survive.** The token comes from the SSID, so the nine BSSes
  of one network share one token and the mesh is still visible. Hidden
  networks each get their own token instead: giving them a shared one would
  invent a relationship nobody measured. A hidden network's token follows its
  BSSID, so within one mapping the same hidden BSS keeps the same token, and a
  link to it carries the token of the scanned entry.
- **Nothing about this machine.** Not the interface name, which on a USB
  adapter contains our own MAC (`wlx025a563e91c4`); not the source, which
  contains a home directory. When a record was taken does go, but only to
  the minute, as local time with its UTC offset (glimta.core.hedy_payload) -
  enough to tell two records apart, not a clock.
- **No behaviour.** Byte counters say how much the user browses, and a raw
  RSSI series says whether they were moving. The signal history is reduced to
  a summary, and there is no option to send more - a user who changes a
  default does not re-read what it means.

The token map is returned to the caller. It is a file that links tokens
back to real network names, so it may be written in exactly one place: the
local Hedy conversation file (glimta.core.hedy_store, mode 0600, under
$XDG_DATA_HOME), where a conversation needs it to be continued after the
app was closed. It never enters a share format - not
the .anon.json written beside a recording, not an export, not a request to
the server. A Hedy conversation passes one map to every call it makes, so a
token means the same network, access point or walk-test area in every block
of that conversation.

Text goes both ways through the same map: tokenise_text() turns the network
names a user typed into their tokens before a question is sent,
deanonymise() puts the real names back into an answer.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from glimta.core.connections import members_of, naming_bssid, record_unclear
from glimta.core.mac import is_locally_administered
from glimta.core.models.vocabulary import SOURCE_KINDS
from glimta.core.vendor import BASIS_UNKNOWN, vendors_for_scan

#: Version of the payload shape, independent of the scan schema: this is what
#: a consumer of the anonymised form has to understand.
# 2: every network entry gained vendor_basis, and the connected link's vendor
# is now resolved (from the matching scanned network, or a lone OUI lookup)
# rather than always being null.
# 3: every entry and the link gained "ap" (a per-BSSID token), hidden networks
# are keyed by BSSID within one mapping, and network entries carry the BSS Load
# element as station_count and channel_utilisation_pct.
# 4: "findings" (the rule engine's output, tokenised with the same map) and
# the multi-scan input blocks "session", "snapshot" and "walktest" MAY be
# present (glimta.core.hedy_payload). The .anon.json share file is this
# module's payload alone and never carries them. One version for both.
PAYLOAD_VERSION = 4

TOKEN_PREFIX = "network_"
AP_PREFIX = "ap_"
AREA_PREFIX = "area_"

#: The shape of Mapping.to_dict(), for the one file that stores it.
MAPPING_SCHEMA = 1


@dataclass
class Mapping:
    """Tokens back to what they stand for: one per call, or one per Hedy
    conversation, passed in by the caller. Stored only inside the local
    conversation file (see the module docstring)."""

    ssids: dict[str, str | None] = field(default_factory=dict)
    # ap token -> BSSID.
    aps: dict[str, str] = field(default_factory=dict)
    # BSSID -> the network token of the hidden network it advertises.
    hidden: dict[str, str] = field(default_factory=dict)
    # area token -> the name the user gave the area. An area without a
    # name still takes a number (area_counter), it only has nothing to
    # restore.
    areas: dict[str, str] = field(default_factory=dict)
    area_counter: int = 0
    # network token -> whether that network hides its name (True) or no name
    # of it is known (False), for a nameless network that travels without its
    # "hidden" flag. A token that is not here: not known, or the data blocks
    # say it. For the page's words only; never sent.
    nameless: dict[str, bool] = field(default_factory=dict)

    def new_area_token(self, name: str | None) -> str:
        """The next area token of this conversation. Never reused: two
        walk-tests in one conversation are areas area_1.. and then the
        next numbers, whatever the rooms were called."""
        self.area_counter += 1
        token = f"{AREA_PREFIX}{self.area_counter}"
        if name is not None:
            self.areas[token] = name
        return token

    def area_token_for(self, name: str) -> str:
        """The token a named place already has - the newest, as
        tokenise_text reads a shared name - or the next area token. For
        the names a record brings that its block does not carry (a
        snapshot's area, a record's site): the map learns them so a
        typed question can be tokenised, and a name met again keeps its
        token."""
        for token in reversed(list(self.areas)):
            if self.areas[token] == name:
                return token
        return self.new_area_token(name)

    def to_dict(self) -> dict:
        return {
            "schema": MAPPING_SCHEMA,
            "ssids": dict(self.ssids),
            "aps": dict(self.aps),
            "hidden": dict(self.hidden),
            "areas": dict(self.areas),
            "area_counter": self.area_counter,
            **({"nameless": dict(self.nameless)} if self.nameless else {}),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Mapping":
        """The inverse of to_dict(). Raises ValueError for anything that is
        not that shape - a map that half-loads would restore wrong names."""
        if not isinstance(data, dict) or data.get("schema") != MAPPING_SCHEMA:
            raise ValueError("not a token mapping of a known schema")

        def table(key: str, nullable: bool = False) -> dict:
            value = data.get(key)
            if not isinstance(value, dict) or not all(
                isinstance(k, str) and (isinstance(v, str) or (nullable and v is None))
                for k, v in value.items()
            ):
                raise ValueError(f"mapping field {key!r} is malformed")
            return dict(value)

        # Optional: a file written before it, or with nothing to say, has none.
        nameless = data.get("nameless", {})
        if not isinstance(nameless, dict) or not all(
                isinstance(k, str) and isinstance(v, bool) for k, v in nameless.items()):
            raise ValueError("mapping field 'nameless' is malformed")
        counter = data.get("area_counter")
        if not isinstance(counter, int) or isinstance(counter, bool) or counter < 0:
            raise ValueError("mapping field 'area_counter' is malformed")
        return cls(ssids=table("ssids", nullable=True), aps=table("aps"),
                   hidden=table("hidden"), areas=table("areas"), area_counter=counter,
                   nameless=dict(nameless))

    def token_for_ssid(self, ssid: str) -> str:
        for token, known in self.ssids.items():
            if known == ssid:
                return token
        return self._new(ssid)

    def new_hidden_token(self) -> str:
        return self._new(None)

    def hidden_token(self, bssid: str | None) -> str:
        """The hidden network's token, stable for its BSSID. Without a BSSID
        there is nothing to keep it stable by, so it is always a new one."""
        if not bssid:
            return self.new_hidden_token()
        if bssid not in self.hidden:
            self.hidden[bssid] = self.new_hidden_token()
        return self.hidden[bssid]

    def note_nameless(self, token: str | None, hidden: bool | None) -> None:
        """What a record says of a nameless network whose entry goes out
        without the flag; the newest record that says it holds. None: the
        record does not say, and nothing changes."""
        if token is not None and hidden is not None:
            self.nameless[token] = hidden

    def token_for_bssid(self, bssid: str) -> str:
        for token, known in self.aps.items():
            if known == bssid:
                return token
        token = f"{AP_PREFIX}{len(self.aps) + 1}"
        self.aps[token] = bssid
        return token

    def _new(self, ssid: str | None) -> str:
        token = f"{TOKEN_PREFIX}{len(self.ssids) + 1}"
        self.ssids[token] = ssid
        return token


#: The longest maker's name that is sent. The longest one in the address
#: registry is a little over a hundred characters.
VENDOR_TEXT_MAX = 128


def vendor_text(vendor: str | None) -> str | None:
    """A maker's name as it is sent: one line of ordinary characters, at most
    VENDOR_TEXT_MAX of them. The scans made here take the name from the
    address registry and are not changed by this; the name in an opened file
    is whatever the file says. None when nothing is left of it."""
    if not vendor:
        return None
    plain = "".join(" " if unicodedata.category(c) in ("Zl", "Zp") or c in "\t\r\n" else c
                    for c in vendor if c in "\t\r\n" or not unicodedata.category(c).startswith("C"))
    return plain[:VENDOR_TEXT_MAX].strip() or None


def source_kind(source: str | None) -> str | None:
    """What kind of scanner a scan came from: the word before the first colon
    of its source, if it is one of SOURCE_KINDS. None: not known."""
    kind = source.split(":")[0] if source else None
    return kind if kind in SOURCE_KINDS else None


def utilisation_pct(raw: int | None) -> int | None:
    """The BSS Load channel utilisation as a percentage. iw reports the raw
    0-255 numerator; the raw value is not sent, the percentage is."""
    if raw is None:
        return None
    return round(raw * 100 / 255)


def _network(network, mapping: Mapping) -> dict:
    if network.hidden or network.ssid is None:
        # Each hidden network keeps its own token: a shared one would assert
        # that they belong together, which nothing here can know.
        token = mapping.hidden_token(network.bssid)
    else:
        token = mapping.token_for_ssid(network.ssid)

    return {
        "token": token,
        "ap": mapping.token_for_bssid(network.bssid) if network.bssid else None,
        "hidden": network.hidden,
        # Straight from the scan (commits 6-8): the name, and the basis it
        # rests on. A locally-administered BSSID is NOT blanked here - if the
        # scan inferred its maker from a sibling, vendor_basis says so and the
        # name is real.
        "vendor": vendor_text(network.vendor),
        "vendor_basis": network.vendor_basis,
        "locally_administered": is_locally_administered(network.bssid),
        "band": network.band,
        "channel": network.channel,
        "channel_source": network.channel_source,
        "freq_mhz": network.freq_mhz,
        "width_mhz": network.width_mhz,
        "center_freq_mhz": network.center_freq_mhz,
        "center_freq2_mhz": network.center_freq2_mhz,
        "center_source": network.center_source,
        "signal_dbm": network.signal_dbm,
        "encrypted": network.encrypted,
        "security": network.security,
        "generation": network.generation,
        # Codes, not prose, and no identity in them: they let an analysis say
        # why a value is missing instead of guessing.
        "generation_basis": network.generation_basis,
        # The AP's own report of how busy it is (BSS Load element). None when
        # the AP did not send the element, which is not the same as 0.
        "station_count": network.station_count,
        "channel_utilisation_pct": utilisation_pct(network.channel_utilisation),
    }


def _link_vendor(bssid, networks) -> tuple[str | None, str]:
    """(vendor, vendor_basis) for the connected link.

    Link is not scan-parsed and has no vendor field of its own, so it is
    resolved here:

    - Disconnected (no BSSID): unknown.
    - The BSSID is one of the scanned networks: reuse that Network's
      already-computed answer. This is the common single-adapter, freshly
      scanned case, and the only path that can carry an "inferred-from-bssid"
      result, because inference needs the rest of the scan for sibling
      context.
    - Otherwise (connected on an interface the scan did not cover, or the AP
      was simply missed): a singleton lookup. With no siblings it can only
      come back "oui" or "unknown" - the honest limit of what one address on
      its own supports, not a bug.
    """
    if not bssid:
        return None, BASIS_UNKNOWN
    for network in networks:
        if network.bssid == bssid:
            return vendor_text(network.vendor), network.vendor_basis
    info = vendors_for_scan([bssid])[bssid]
    return info.vendor, info.basis


def connected_aps(connection, members, mapping: Mapping) -> dict:
    """What the entry of a multi-link connection also has: the tokens of its
    links among the scanned networks (`members`). The address of the whole is
    no access point and gets no token. Empty for an ordinary connection."""
    if connection.mld_address is None:
        return {}
    return {"connected_aps": [mapping.token_for_bssid(n.bssid) for n in members]}


def _link(link, mapping: Mapping, networks) -> dict:
    members = members_of(networks, link)
    bssid = naming_bssid(link, members)
    token = None
    if link.hidden or link.ssid is None:
        if bssid:
            token = mapping.hidden_token(bssid)
    elif link.key:
        token = mapping.token_for_ssid(link.ssid)
    unclear = record_unclear(networks, link)
    ap = mapping.token_for_bssid(link.bssid) if link.bssid and not unclear else None
    # The maker of a multi-link access point is read from the address of the
    # whole where no one link is known: a maker is no address.
    vendor, vendor_basis = _link_vendor(link.bssid or link.key, networks)
    # Of one address only: not known when it is not known which link it is.
    local = None if link.link_unknown or unclear else bool(link.bssid) and is_locally_administered(link.bssid)
    return {
        "connected": link.connected,
        "token": token,
        "ap": ap,
        **connected_aps(link, members, mapping),
        "hidden": link.hidden,
        "vendor": vendor,
        "vendor_basis": vendor_basis,
        "locally_administered": local,
        "band": link.band,
        "channel": link.channel,
        "freq_mhz": link.freq_mhz,
        "signal_dbm": link.signal_dbm,
        "signal_avg_dbm": link.signal_avg_dbm,
        # The negotiated rates, without the raw line: it is iw's wording, and
        # wording is not what an analysis needs.
        "rx_mbps": link.rx.mbps,
        "rx_mcs": link.rx.mcs,
        "rx_nss": link.rx.nss,
        "rx_width_mhz": link.rx.width_mhz,
        # How firm those three are; absent where the system reported them.
        **({"rx_mark": link.rx.mark} if link.rx.mark is not None else {}),
        "tx_mbps": link.tx.mbps,
        "tx_mcs": link.tx.mcs,
        "tx_nss": link.tx.nss,
        "tx_width_mhz": link.tx.width_mhz,
        **({"tx_mark": link.tx.mark} if link.tx.mark is not None else {}),
        "dtim_period": link.dtim_period,
        "beacon_int_tu": link.beacon_int_tu,
        # The card's own counter, with what it counts; absent where it gives none.
        **link.retry_counter_keys(),
    }


def rssi_summary(snapshot: dict | None) -> dict | None:
    """The signal history reduced to shape, with the timeline dropped.

    Thirty timestamped readings say whether someone was walking around; a
    minimum, a maximum and a mean say that the signal varies, which is what an
    analysis needs. The gaps and outages are counted because they change what
    the numbers mean - a mean over a window with holes is not a mean over a
    continuous one. "outages" are the samples that were not connected;
    "no_signal" the connected ones that had no signal value.
    """
    if not snapshot:
        return None
    no_signal = len(snapshot.get("no_signal", []))
    values = [p["signal_dbm"] for seg in snapshot.get("segments", []) for p in seg]
    if not values:
        return {
            "samples": 0, "min_dbm": None, "max_dbm": None, "mean_dbm": None,
            "gaps": len(snapshot.get("segments", [])), "outages": len(snapshot.get("outages", [])),
            "no_signal": no_signal,
            "window_seconds": snapshot.get("window_seconds"),
        }
    return {
        "samples": len(values),
        "min_dbm": min(values),
        "max_dbm": max(values),
        "mean_dbm": round(sum(values) / len(values), 1),
        "gaps": max(0, len(snapshot.get("segments", [])) - 1),
        "outages": len(snapshot.get("outages", [])),
        "no_signal": no_signal,
        "window_seconds": snapshot.get("window_seconds"),
    }


def anonymise(
    networks,
    link=None,
    rssi=None,
    source: str | None = None,
    mapping: Mapping | None = None,
) -> tuple[dict, Mapping]:
    """The payload that may leave the machine, and the map to undo it.

    `source` is reduced to its kind ("iw", "mock"; source_kind): the rest of
    that field is a device name or a filesystem path. `mapping` is the session's map when
    the caller has one; tokens it already holds are reused and new ones are
    added to it. Without one, a fresh map is made for this call.
    """
    networks = list(networks)  # iterated once for entries, again to place the link
    if mapping is None:
        mapping = Mapping()
    payload = {
        "payload_version": PAYLOAD_VERSION,
        "source_kind": source_kind(source),
        "networks": [_network(n, mapping) for n in networks],
    }
    if link is not None:
        payload["link"] = _link(link, mapping, networks)
    summary = rssi_summary(rssi)
    if summary is not None:
        payload["rssi"] = summary
    return payload, mapping


# A name in the user's text is a name only where it is not part of a longer
# word: no letter or digit right before or after it. "zpd" in "zpdside" is
# not the network "zpd".
_NOT_AFTER_ALNUM = r"(?<![^\W_])"
_NOT_BEFORE_ALNUM = r"(?![^\W_])"


def tokenise_text(text: str, mapping: Mapping, others: dict[str, str] | None = None) -> str:
    """The user's text with every network name and every area name the map
    knows replaced by its token - and every name in
    ``others`` (name -> token; the caller's own, e.g. this machine's
    interface names -> their card tokens) by its token.

    Case-sensitive, as SSIDs are. Longest name first, in one pass, so "zpd
    house" is one network and not "zpd" followed by a word, and a token put
    in is never matched again. A name the map does not know cannot be
    replaced; that is what the page's "pick your network" choice is for.

    An area name that two walk-tests of the conversation share stands for
    the newest of them (the highest area token); a name that is both a
    network and an area is the network; a name of ``others`` gives way to
    both."""
    tokens: dict[str, str] = dict(others or {})
    for token, name in mapping.areas.items():
        tokens[name] = token  # in counter order: the newest area wins
    for token, ssid in mapping.ssids.items():
        if ssid:
            tokens[ssid] = mapping.token_for_ssid(ssid)
    names = sorted((real_name for real_name in tokens if real_name), key=len, reverse=True)
    if not names:
        return text
    pattern = re.compile(
        _NOT_AFTER_ALNUM + "(?:" + "|".join(re.escape(n) for n in names) + ")" + _NOT_BEFORE_ALNUM
    )
    return pattern.sub(lambda m: tokens[m.group(0)], text)


# A hardware address as a user types it: six pairs joined by one kind of
# separator, or twelve hex digits in one piece with at least one letter (a
# twelve-digit number is a number). Not part of a longer hex run either way.
_ADDRESS = re.compile(
    r"(?<![0-9A-Za-z:\-])[0-9A-Fa-f]{2}([:\-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Za-z:\-])"
    r"|(?<![0-9A-Za-z_])(?=[0-9]*[A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Za-z_])"
)


def tokenise_addresses(text: str, mapping: Mapping) -> str:
    """Every hardware address in the user's text replaced by an AP token:
    the token the map already has for it, else a new one - a BSSID the
    user read off a router label is as identifying as one from a scan, and
    the token lets the answer name it back (deanonymise)."""
    def token(match: re.Match) -> str:
        digits = re.sub(r"[^0-9A-Fa-f]", "", match.group(0)).lower()
        return mapping.token_for_bssid(":".join(digits[i:i + 2] for i in range(0, 12, 2)))

    return _ADDRESS.sub(token, text)


def deanonymise(text: str, mapping: Mapping, hidden_label: str | None = None,
                nameless: dict[str, str] | None = None) -> str:
    """Put the real names back into an answer.

    Network tokens become their SSID, AP tokens their BSSID, area tokens the
    name the user gave the area. A token is replaced only where it stands on
    its own - no letter, digit or underscore on either side - so "map_1" or
    "ap_10" is never read as "ap_1". One pass: a restored name that happens
    to contain something token-shaped is not replaced again.

    Tokens standing for networks without a name have none to restore. They are
    left as they are unless the caller supplies a label - core does not decide
    what the word for "hidden" is, in any language: ``nameless`` has the label
    of a token of its own, ``hidden_label`` is that of every other. An area without a name stays
    a token as well.
    """
    real: dict[str, str] = {}
    for token, ssid in mapping.ssids.items():
        if ssid is not None:
            real[token] = ssid
        else:
            label = (nameless or {}).get(token, hidden_label)
            if label is not None:
                real[token] = label
    real.update(mapping.aps)
    real.update(mapping.areas)
    if not real:
        return text
    # Longest first as well, though the boundary alone already keeps
    # network_10 whole.
    pattern = re.compile(
        r"(?<!\w)(?:" + "|".join(re.escape(t) for t in sorted(real, key=len, reverse=True)) + r")(?!\w)"
    )
    return pattern.sub(lambda m: real[m.group(0)], text)
