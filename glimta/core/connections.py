"""What this device was connected to in one scan, decided in one place.

The input is the `associated` mark of each record: True, False, or None for
"the platform did not say". Everything that has to know whether a scan was
connected, and to what, asks connections_of(); nothing reads the marks for
that on its own.

A multi-link connection (Wi-Fi 7) marks one record per link. Those records
carry the same mld_address, so they are one connection, not several.

members_of() is the other direction: which records of a scan a connection that
is already known uses.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from glimta.core.models.link import ConnectionIdentity
from glimta.core.models.network import Network

CONNECTED = "connected"
NOT_CONNECTED = "not_connected"
#: Nothing said that the device was connected, and something - or everything -
#: did not say. Never to be read as "was not connected".
UNKNOWN = "unknown"
CONNECTION_STATES = (CONNECTED, NOT_CONNECTED, UNKNOWN)


@dataclass(frozen=True)
class Connection:
    #: The mld_address of a multi-link connection, else the BSSID. Two scans
    #: were on the same connection when their keys are equal: which links a
    #: multi-link connection uses can change without a roam.
    key: str
    #: The marked BSSIDs, the representative first: the smallest link id (an
    #: unknown one last), then BSSID order.
    bssids: tuple[str, ...]
    #: The name of the first member that has one; None when all are hidden.
    ssid: str | None = None


@dataclass(frozen=True)
class ScanConnections:
    state: str
    connections: tuple[Connection, ...] = ()
    #: The records whose own mark is unknown, whatever the state is.
    unknown_bssids: tuple[str, ...] = ()

    @property
    def only(self) -> Connection | None:
        """The connection, when there is exactly one."""
        return self.connections[0] if len(self.connections) == 1 else None

    @property
    def own(self) -> tuple[Connection, ...]:
        """The connections that say which network is the user's own: the only
        one, or several that all carry the same name. Connections to different
        networks, or to networks without a name, choose none."""
        if len(self.connections) > 1:
            names = {c.ssid for c in self.connections}
            if len(names) > 1 or None in names:
                return ()
        return self.connections


def _link_order(network: Network) -> tuple[bool, int, str]:
    link = network.mlo_link_id
    return link is None, link or 0, network.bssid


def members_of(networks: Iterable[Network], connection: ConnectionIdentity) -> list[Network]:
    """The scanned records `connection` uses - a Link, or a row made from one -
    each BSSID once, in the connection's own order. Everything that looks for
    a known connection among scanned networks asks this.

    By BSSID: the connected one, or the BSSIDs of a multi-link connection's
    links. Only a multi-link connection that names none is looked for by its
    address as a whole, and then a record has to be marked as well: an access
    point's other radios carry the same mld_address without being in use."""
    networks = list(networks)
    if connection.bssids:
        first: dict[str, Network] = {}
        for n in networks:
            first.setdefault(n.bssid, n)
        return [first[bssid] for bssid in dict.fromkeys(connection.bssids) if bssid in first]
    if connection.mld_address is None:
        return []
    marked = {n.bssid: n for n in reversed(networks)
              if n.mld_address == connection.mld_address and n.associated is True}
    return sorted(marked.values(), key=_link_order)


def naming_bssid(connection: ConnectionIdentity, members: Iterable[Network]) -> str | None:
    """The BSSID a connection's network goes by where a network without a name
    is known by one: the connected one; of a multi-link connection the first
    link `members` (members_of) has, else the first it names. Never the
    address of the whole, which no scan lists."""
    if connection.bssid:
        return connection.bssid
    return next((n.bssid for n in members), next(iter(connection.bssids), None))


def connections_of(networks: Iterable[Network]) -> ScanConnections:
    """The connections one scan's records show.

    connected: at least one record is marked. not_connected: every record says
    it is not the connected one. unknown: none is marked and at least one does
    not say - or there is no record at all, which says nothing either way.
    """
    networks = list(networks)
    marked: dict[str, list[Network]] = {}
    for n in networks:
        if n.associated is True:
            marked.setdefault(n.mld_address or n.bssid, []).append(n)
    unknown = tuple(dict.fromkeys(n.bssid for n in networks if n.associated is None))
    if marked:
        connections = []
        for key, members in marked.items():
            members.sort(key=_link_order)
            connections.append(Connection(
                key=key,
                bssids=tuple(dict.fromkeys(n.bssid for n in members)),
                ssid=next((n.ssid for n in members if n.ssid and not n.hidden), None),
            ))
        return ScanConnections(CONNECTED, tuple(connections), unknown)
    if unknown or not networks:
        return ScanConnections(UNKNOWN, (), unknown)
    return ScanConnections(NOT_CONNECTED)
