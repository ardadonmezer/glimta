"""The current connection, as reported by `iw dev <interface> link`.

This is a different shape from Network and deliberately not folded into it: a
scan result describes neighbours seen from outside, while a link describes the
association this machine is actually in - byte counters, negotiated bitrates,
DTIM and beacon settings that a scan can never show.

The honesty rule is the same. `iw link` prints a different subset of fields
depending on driver, band and iw version; anything absent stays None rather than
being defaulted. The fixture shows this directly: `rx bitrate` carries an MCS
index while `tx bitrate` carries none, and `bss flags:` arrives with an empty
value. An empty value is None, not an empty list - "no flags set" and "flags not
reported" cannot be told apart, so neither is claimed.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from glimta.core.models.frequency import band_for_freq, channel_for_freq


@dataclass
class Bitrate:
    """One direction's negotiated rate.

    `raw` keeps the original line verbatim. iw's bitrate syntax varies by
    generation (MCS / VHT-MCS / HE-MCS, with or without NSS and GI), so parsing
    it into fields is lossy by nature; the raw text means nothing is thrown away
    even when a field is not recognised.

    `mark` and `cut` are for a rate whose fields were worked out from its Mbps:
    how firm the answer is, one of glimta.core.rates.MARKS, and whether it was
    found by reading the rate as cut rather than rounded. None means that
    nothing was worked out - today always - and to_dict() then omits the key.
    """

    mbps: float | None = None
    mcs: int | None = None
    nss: int | None = None
    width_mhz: int | None = None
    short_gi: bool | None = None
    raw: str | None = None
    mark: str | None = None
    cut: bool | None = None

    def to_dict(self) -> dict:
        data = {
            "mbps": self.mbps,
            "mcs": self.mcs,
            "nss": self.nss,
            "width_mhz": self.width_mhz,
            "short_gi": self.short_gi,
            "raw": self.raw,
        }
        for key in ("mark", "cut"):
            value = getattr(self, key)
            if value is not None:
                data[key] = value
        return data


class ConnectionIdentity:
    """What tells one connection from another, for everything that records
    which connection it was: Link, and the rows made from one. The class has
    `bssid`, `mld_address` and `link_bssids`.

    `mld_address` is the address of a multi-link (WiFi 7) connection as a
    whole. It is no BSSID and no access point of a scan, and is never written
    or shown as one. None for an ordinary connection.
    """

    @property
    def key(self) -> str | None:
        """The connection's identity. A change of it is a roam; a change of
        the links under the same one is not."""
        return self.mld_address or self.bssid

    @property
    def bssids(self) -> tuple[str, ...]:
        """Every BSSID the connection is known to use."""
        return tuple(self.link_bssids) or ((self.bssid,) if self.bssid else ())

    @property
    def link_unknown(self) -> bool:
        """A multi-link connection of which nothing says which link its
        signal, rates and counters belong to: it has no BSSID, frequency,
        band or channel of its own."""
        return self.mld_address is not None and self.bssid is None

    def multi_link_keys(self) -> dict:
        """The two keys a stored row of a multi-link connection has; no other
        row has them."""
        if self.mld_address is None:
            return {}
        return {"mld_address": self.mld_address, "link_bssids": list(self.link_bssids)}


@dataclass(frozen=True)
class LinkPart:
    """One link of a multi-link connection, as the system names it."""

    bssid: str
    #: None when the system gives no id.
    link_id: int | None = None
    freq_mhz: int | None = None

    def to_dict(self) -> dict:
        return {"link_id": self.link_id, "bssid": self.bssid, "freq_mhz": self.freq_mhz}


@dataclass
class Link(ConnectionIdentity):
    """The association state of one interface.

    connected=False is a normal, complete answer, not an error: `iw link` prints
    "Not connected." and every other field stays None.

    A multi-link connection (WiFi 7) has `mld_address` and `links`; no other
    has. With two or more links, `bssid`, `freq_mhz`, `band` and `channel` are
    None: the signal, the rates and the counters are the connection's, and
    nothing says which link they belong to. With exactly one link everything
    is that link's, and the four are its own (of_links).
    """

    connected: bool = False
    interface: str | None = None
    bssid: str | None = None
    ssid: str | None = None
    # Same contract as Network: a hidden SSID is None plus hidden=True.
    hidden: bool = False

    freq_mhz: int | None = None
    band: str | None = None
    channel: int | None = None
    channel_source: str | None = None

    signal_dbm: float | None = None
    signal_avg_dbm: float | None = None

    rx: Bitrate = field(default_factory=Bitrate)
    tx: Bitrate = field(default_factory=Bitrate)

    rx_bytes: int | None = None
    rx_packets: int | None = None
    tx_bytes: int | None = None
    tx_packets: int | None = None

    # bss flags arrives with an empty value in the fixture: None, never [].
    bss_flags: list[str] | None = None
    dtim_period: int | None = None
    # Beacon interval is measured in TU (1 TU = 1024 us), not milliseconds.
    # Converting it to ms would be derived data, so the raw unit is kept.
    beacon_int_tu: int | None = None

    # A multi-link connection only (ConnectionIdentity, LinkPart). `links` is
    # empty when the system names none.
    mld_address: str | None = None
    links: tuple[LinkPart, ...] = ()

    source: str | None = None
    sampled_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    @property
    def link_bssids(self) -> tuple[str, ...]:
        return tuple(part.bssid for part in self.links)

    def of_links(self, mld_address: str, links: Iterable[LinkPart]) -> Link:
        """This reading as that of a multi-link connection: `mld_address` is
        the address of the whole, `links` those that are set up. The one place
        that decides what `bssid`, `freq_mhz`, `band` and `channel` then are."""
        # Here, not at the top: the privileged scan helper loads the models, and
        # no more modules than it needs.
        from glimta.core.models.vocabulary import CHANNEL_SOURCE_FREQ

        links = tuple(links)
        only = links[0] if len(links) == 1 else None
        freq = only.freq_mhz if only else None
        channel = channel_for_freq(freq)
        return replace(
            self, mld_address=mld_address, links=links, bssid=only.bssid if only else None,
            freq_mhz=freq, band=band_for_freq(freq), channel=channel,
            channel_source=CHANNEL_SOURCE_FREQ if channel is not None else None,
        )

    def to_dict(self) -> dict:
        """The two multi-link keys only for a multi-link connection."""
        multi = {} if self.mld_address is None else {
            "mld_address": self.mld_address, "links": [part.to_dict() for part in self.links]}
        return {
            "connected": self.connected,
            "sampled_at": self.sampled_at,
            "source": self.source,
            "interface": self.interface,
            "bssid": self.bssid,
            "ssid": self.ssid,
            "hidden": self.hidden,
            "freq_mhz": self.freq_mhz,
            "band": self.band,
            "channel": self.channel,
            "channel_source": self.channel_source,
            "signal_dbm": self.signal_dbm,
            "signal_avg_dbm": self.signal_avg_dbm,
            "rx": self.rx.to_dict(),
            "tx": self.tx.to_dict(),
            "rx_bytes": self.rx_bytes,
            "rx_packets": self.rx_packets,
            "tx_bytes": self.tx_bytes,
            "tx_packets": self.tx_packets,
            "bss_flags": self.bss_flags,
            "dtim_period": self.dtim_period,
            "beacon_int_tu": self.beacon_int_tu,
            **multi,
        }
