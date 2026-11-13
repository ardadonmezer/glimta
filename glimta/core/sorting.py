"""Ordering a list of networks.

Core rather than presentation: which rows come first is a property of the
data, and both the CLI and the web interface have to agree on it - the web
layer used to reach into glimta.cli for exactly this function.
"""

from __future__ import annotations

from glimta.core.models import Network


def sort_networks(networks: list[Network], key: str) -> list[Network]:
    """Different BSSes of the same SSID stay on their own rows - no folding."""
    if key == "signal":
        # Descending; unknown signal last.
        return sorted(
            networks, key=lambda n: (n.signal_dbm is None, -(n.signal_dbm or 0.0))
        )
    if key == "ssid":
        return sorted(networks, key=lambda n: (n.ssid is None, n.ssid or "", n.bssid))
    if key == "channel":
        return sorted(
            networks, key=lambda n: (n.channel is None, n.channel or 0, n.bssid)
        )
    return sorted(networks, key=lambda n: n.bssid)
