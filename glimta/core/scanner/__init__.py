"""Glimta scanning layer.

Importing the package loads the neutral contract only: the Scanner base,
the errors and the interface model. The names that belong to the iw
scanners - the two scanners, the iw parsers - and the choice of a card from
a list are still importable from here under the same names, but
each is loaded the first time it is asked for (__getattr__ below), so code
that never asks for one never imports it.
"""

from typing import TYPE_CHECKING

from glimta.core.scanner.base import Scanner
from glimta.core.scanner.errors import (
    AmbiguousInterface,
    AmbiguousLinkInterface,
    LinkInterfaceUnread,
    FixtureInterfaceMismatch,
    InterfaceError,
    NoInterfaceFound,
    ScanFailed,
    ScannerError,
    UnknownInterface,
)
from glimta.core.models.interface import WirelessInterface

if TYPE_CHECKING:  # what a type checker sees; nothing is imported at run time
    from glimta.core.scanner.iface import parse_iw_dev
    from glimta.core.scanner.iw_parser import parse_scan
    from glimta.core.scanner.mock import MockScanner
    from glimta.core.scanner.real import RealScanner
    from glimta.core.scanner.selection import (
        scannable,
        select_interface,
        select_link_interface,
    )

#: The names loaded on first access: name -> the module that defines it.
_LAZY = {
    "parse_iw_dev": "glimta.core.scanner.iface",
    "scannable": "glimta.core.scanner.selection",
    "select_interface": "glimta.core.scanner.selection",
    "select_link_interface": "glimta.core.scanner.selection",
    "parse_scan": "glimta.core.scanner.iw_parser",
    "MockScanner": "glimta.core.scanner.mock",
    "RealScanner": "glimta.core.scanner.real",
}


def __getattr__(name: str):
    """A lazy name: imported from its module, then kept in this module's
    namespace, so the next access does not come here. Any other name is an
    AttributeError - which is also what lets `from glimta.core.scanner
    import <submodule>` go on to import the submodule."""
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(module), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(_LAZY))


__all__ = [
    "AmbiguousInterface",
    "AmbiguousLinkInterface",
    "LinkInterfaceUnread",
    "FixtureInterfaceMismatch",
    "InterfaceError",
    "MockScanner",
    "NoInterfaceFound",
    "RealScanner",
    "ScanFailed",
    "Scanner",
    "ScannerError",
    "UnknownInterface",
    "WirelessInterface",
    "parse_iw_dev",
    "parse_scan",
    "scannable",
    "select_interface",
    "select_link_interface",
]
