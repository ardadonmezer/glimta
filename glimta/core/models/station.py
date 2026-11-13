"""One entry from `iw dev <interface> station dump`.

`iw link` answers "what am I connected to"; `station dump` answers "how is
that connection actually performing" - retransmissions, tx failures, beacon
loss, an averaged signal rather than an instant one, how long the association
has lasted. None of it is in `iw link`'s output. A walk test that wants to
judge an AP's performance rather than just its presence needs this data, and
until this module nothing in the codebase parsed it.

The honesty rule is the same as Link's: whatever a driver does not print stays
None, nothing is defaulted or interpolated. `expected_throughput` is declared
below because it is a real field of this command on some drivers, but no
capture on the hardware this was written against ever showed it - so the
parser has no confirmed text to match, and the field is always None here. This
module was verified against a single driver (Intel AX210 / iwlwifi) only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from glimta.core.models.link import Bitrate


@dataclass
class Station:
    """One "Station <mac> (on <if>)" block.

    `station dump` prints a LIST of these - zero when nothing is associated,
    one for the common client case, more than one on an AP or in an IBSS/mesh.
    Nothing here decides which entry is "the" connection; matching one of these
    against `Link.bssid` is the caller's job, deliberately left undone.
    """

    mac: str | None = None
    interface: str | None = None

    # "inactive time: 29 ms" - time since the last frame was exchanged.
    inactive_time_ms: int | None = None

    rx_bytes: int | None = None
    rx_packets: int | None = None
    tx_bytes: int | None = None
    tx_packets: int | None = None
    tx_retries: int | None = None
    tx_failed: int | None = None
    rx_drop_misc: int | None = None

    # "signal" is the latest frame's RSSI; "signal avg" is a running average.
    # Adjacent lines, same unit, easy to swap by accident - see
    # tests/test_station_parser.py for the negative control this pair got.
    signal_dbm: float | None = None
    signal_avg_dbm: float | None = None

    tx_bitrate: Bitrate = field(default_factory=Bitrate)
    rx_bitrate: Bitrate = field(default_factory=Bitrate)

    beacon_loss: int | None = None
    beacon_rx: int | None = None
    beacon_signal_avg_dbm: float | None = None

    connected_time_s: int | None = None
    # Same contract as Network.last_seen_boottime_s: CLOCK_BOOTTIME seconds,
    # not wall-clock. Two different fields answering "when", one meaning.
    associated_at_boottime_s: float | None = None

    # Declared, never filled - see the module docstring.
    expected_throughput: float | None = None

    dtim_period: int | None = None
    beacon_int_tu: int | None = None

    authorized: bool | None = None
    authenticated: bool | None = None
    associated: bool | None = None
    preamble: str | None = None
    wmm_wme: bool | None = None
    mfp: bool | None = None
    tdls_peer: bool | None = None

    source: str | None = None
    sampled_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def to_dict(self) -> dict:
        return {
            "mac": self.mac,
            "interface": self.interface,
            "sampled_at": self.sampled_at,
            "source": self.source,
            "inactive_time_ms": self.inactive_time_ms,
            "rx_bytes": self.rx_bytes,
            "rx_packets": self.rx_packets,
            "tx_bytes": self.tx_bytes,
            "tx_packets": self.tx_packets,
            "tx_retries": self.tx_retries,
            "tx_failed": self.tx_failed,
            "rx_drop_misc": self.rx_drop_misc,
            "signal_dbm": self.signal_dbm,
            "signal_avg_dbm": self.signal_avg_dbm,
            "tx_bitrate": self.tx_bitrate.to_dict(),
            "rx_bitrate": self.rx_bitrate.to_dict(),
            "beacon_loss": self.beacon_loss,
            "beacon_rx": self.beacon_rx,
            "beacon_signal_avg_dbm": self.beacon_signal_avg_dbm,
            "connected_time_s": self.connected_time_s,
            "associated_at_boottime_s": self.associated_at_boottime_s,
            "expected_throughput": self.expected_throughput,
            "dtim_period": self.dtim_period,
            "beacon_int_tu": self.beacon_int_tu,
            "authorized": self.authorized,
            "authenticated": self.authenticated,
            "associated": self.associated,
            "preamble": self.preamble,
            "wmm_wme": self.wmm_wme,
            "mfp": self.mfp,
            "tdls_peer": self.tdls_peer,
        }
