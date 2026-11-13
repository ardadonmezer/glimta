"""Manufacturer (OUI) lookup for a BSSID.

Glimta maps the leading bytes of a globally-administered BSSID to the
organization IEEE assigned them to, from the snapshot in
glimta/core/data/oui.tsv (built by tools/refresh_vendor_data.py out of the
MA-L / MA-M / MA-S registries).

Longest prefix wins. IEEE hands out 24-bit blocks (MA-L) and also carves
28-bit (MA-M) and 36-bit (MA-S) blocks out of ranges it has already given
away, so one address can match at more than one length and only the most
specific match names the real owner. The lookup tries 36 bits, then 28, then
24.

A prefix with more than one owner in the registry - there are a few historical
multi-assignments, 08:00:30 among them - comes back as all of them joined with
" / " rather than one picked arbitrarily.

A locally-administered BSSID has no real OUI. `vendors_for_scan` resolves a
whole scan at once so those can borrow the vendor of a globally-administered
sibling (same `mac.sibling_key`) seen in the SAME scan. Each result is a
`VendorInfo(vendor, basis)` with basis one of "oui" / "inferred-from-bssid" /
"unknown".

Nothing here is wired into the scanner yet; that waits for the schema bump that
adds `vendor` to `Network`. This module is a pure lookup library.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from glimta.core.mac import is_locally_administered, sibling_key

#: The bundled snapshot. Shipped as package data (see pyproject.toml,
#: [tool.setuptools.package-data] "glimta.core"), so this path resolves inside
#: an installed package too.
DATA_PATH = Path(__file__).resolve().parent / "data" / "oui.tsv"

#: The three prefix lengths oui.tsv uses, in HEX DIGITS, most specific first:
#: 36-bit (MA-S) = 9, 28-bit (MA-M) = 7, 24-bit (MA-L) = 6. The lookup walks
#: this in order and takes the first hit, which is the longest-prefix match.
_PREFIX_HEXLEN = (9, 7, 6)

_MULTI_OWNER_JOIN = " / "
_HEX = frozenset("0123456789ABCDEF")


def load_table(path: Path = DATA_PATH) -> dict[str, str]:
    """Parse oui.tsv into ``{prefix: organization name}``.

    ``prefix`` is the bare uppercase hex key exactly as the file stores it - 6,
    7 or 9 digits. A prefix that appears on more than one line (a registry
    multi-assignment) has its names joined with " / " in file order.
    """
    table: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        prefix, _bits, name = line.split("\t")
        table[prefix] = (
            table[prefix] + _MULTI_OWNER_JOIN + name if prefix in table else name
        )
    return table


_table_cache: dict[str, str] | None = None


def _default_table() -> Mapping[str, str]:
    """The bundled oui.tsv, parsed once per process."""
    global _table_cache
    if _table_cache is None:
        _table_cache = load_table()
    return _table_cache


def oui_vendor(bssid: str, table: Mapping[str, str] | None = None) -> str | None:
    """The organization name for ``bssid``'s OUI, or None if it is not listed.

    Longest prefix wins: the 36-bit prefix is tried, then 28-bit, then 24-bit.
    ``table`` is ``{prefix: name}`` as returned by :func:`load_table`; the
    bundled snapshot is used when it is omitted. Anything that is not twelve
    hex digits (with or without ``:`` / ``-`` separators) yields None - this is
    a lookup, not a validator, and a caller has already decided the address is
    worth asking about.
    """
    if table is None:
        table = _default_table()
    digits = bssid.replace(":", "").replace("-", "").upper()
    if len(digits) != 12 or not _HEX.issuperset(digits):
        return None
    for hexlen in _PREFIX_HEXLEN:
        name = table.get(digits[:hexlen])
        if name is not None:
            return name
    return None


# --- the whole-scan API: OUI lookup plus local-MAC inference --------------

#: The three values `VendorInfo.basis` can take (vendor_basis follows
#: center_source's flat-string shape).
BASIS_OUI = "oui"
BASIS_INFERRED = "inferred-from-bssid"
BASIS_UNKNOWN = "unknown"
#: The closed set of vendor_basis values.
VENDOR_BASES = (BASIS_OUI, BASIS_INFERRED, BASIS_UNKNOWN)


@dataclass(frozen=True)
class VendorInfo:
    """One BSSID's manufacturer, and how it was arrived at.

    ``basis`` is exactly one of :data:`BASIS_OUI` (read from the BSSID's own
    OUI), :data:`BASIS_INFERRED` (borrowed from a globally-administered
    sibling seen in the same scan) or :data:`BASIS_UNKNOWN` (neither worked).
    ``vendor`` is None exactly when ``basis`` is ``BASIS_UNKNOWN``.
    """

    vendor: str | None
    basis: str


def vendors_for_scan(
    bssids: Iterable[str], table: Mapping[str, str] | None = None
) -> dict[str, VendorInfo]:
    """Resolve a manufacturer for every BSSID seen in ONE scan.

    This is the entry point, not :func:`oui_vendor`: a locally-administered
    BSSID has no OUI of its own, and the only thing that can name its vendor
    is another BSSID in the same scan - so the whole set is resolved together.

    - **Globally-administered** BSSID: direct OUI lookup. ``basis`` is
      ``BASIS_OUI``, or ``BASIS_UNKNOWN`` when the OUI is not in ``table``.
    - **Locally-administered** BSSID: if a globally-administered BSSID *in this
      set* has the same :func:`glimta.core.mac.sibling_key` and resolves to a
      vendor, that vendor is borrowed and ``basis`` is ``BASIS_INFERRED``.
      Otherwise ``BASIS_UNKNOWN``.

    The inference never looks outside ``bssids``: it is fixed to a single scan,
    because a matching sibling from another scan may be a different device by
    now. If two globally-administered siblings in the set resolve to
    *different* vendors - no such case in the fixtures, but the format allows
    it - the local BSSID is left ``BASIS_UNKNOWN`` rather than guessing between
    them.

    Returns ``{bssid: VendorInfo}``, one entry per distinct input BSSID, input
    order preserved.
    """
    if table is None:
        table = _default_table()
    unique = list(dict.fromkeys(bssids))

    # sibling_key -> the set of vendor names the GLOBAL members with that key
    # resolve to. Exactly one name can be borrowed; more than one is ambiguous.
    key_names: dict[tuple[int, int, int], set[str]] = defaultdict(set)
    for bssid in unique:
        if is_locally_administered(bssid):
            continue
        name = oui_vendor(bssid, table)
        if name is None:
            continue
        try:
            key_names[sibling_key(bssid)].add(name)
        except ValueError:
            continue

    out: dict[str, VendorInfo] = {}
    for bssid in unique:
        if not is_locally_administered(bssid):
            name = oui_vendor(bssid, table)
            out[bssid] = VendorInfo(
                name, BASIS_OUI if name is not None else BASIS_UNKNOWN
            )
            continue
        borrowed: str | None = None
        try:
            candidates = key_names.get(sibling_key(bssid))
        except ValueError:
            candidates = None
        if candidates and len(candidates) == 1:
            borrowed = next(iter(candidates))
        out[bssid] = VendorInfo(
            borrowed, BASIS_INFERRED if borrowed is not None else BASIS_UNKNOWN
        )
    return out
