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

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Bitrate:
    """One direction's negotiated rate.

    `raw` keeps the original line verbatim. iw's bitrate syntax varies by
    generation (MCS / VHT-MCS / HE-MCS, with or without NSS and GI), so parsing
    it into fields is lossy by nature; the raw text means nothing is thrown away
    even when a field is not recognised.
    """

    mbps: float | None = None
    mcs: int | None = None
    nss: int | None = None
    width_mhz: int | None = None
    short_gi: bool | None = None
    raw: str | None = None

    def to_dict(self) -> dict:
        return {
            "mbps": self.mbps,
            "mcs": self.mcs,
            "nss": self.nss,
            "width_mhz": self.width_mhz,
            "short_gi": self.short_gi,
            "raw": self.raw,
        }


@dataclass
class Link:
    """The association state of one interface.

    connected=False is a normal, complete answer, not an error: `iw link` prints
    "Not connected." and every other field stays None.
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

    source: str | None = None
    sampled_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def to_dict(self) -> dict:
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
        }
