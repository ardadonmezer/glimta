#!/usr/bin/env python3
"""Refresh the committed IEEE OUI registry snapshot and its reduced form.

Glimta maps a BSSID's OUI to a manufacturer name from IEEE's own registry -
not Wireshark's `manuf`, which is GPLv2 and was rejected for that licence.
Three registries are needed because their prefixes are different lengths:
MA-L is a 24-bit OUI, MA-M a 28-bit OUI-28, MA-S a 36-bit OUI-36, and a
longer assignment overrides a shorter one that happens to share its leading
bits - so the reduced form keeps each entry's prefix bit length rather than
assuming 24.

This script does two things:

1. Downloads the three current registry CSVs into vendor-data/ at the repo
   root, with a machine-readable meta.json recording when and from where.
   vendor-data/ is dev data: it sits outside the glimta/ package tree, so -
   exactly like fixtures/ - setuptools never puts it in the wheel and none of
   the .deb / .rpm / AUR packages carry it. There is no exclusion rule; the
   package boundary is structural.

2. Reduces those three CSVs to glimta/core/data/oui.tsv - prefix, bit length
   and organization name only, every other column dropped - with
   glimta/core/data/oui-meta.json alongside carrying the source fetch date
   for the UI to show. Those two DO ship, via pyproject.toml's
   [tool.setuptools.package-data], the same way glimta/locales/*.json does.
   The tsv format is documented in glimta/core/data/README.md.

Run it by hand when the snapshot should be refreshed. It needs network access
and nothing else. Raw and reduced are committed together, so a registry format
change breaks here, in review, rather than at runtime.

    tools/refresh_vendor_data.py              # fetch, then reduce
    tools/refresh_vendor_data.py --no-fetch   # reduce the committed raw only

Underscored filename, unlike tools/verify-aur-pkgbuild.sh: the reduction logic
is imported directly by tests/test_vendor_data.py, and a hyphen would force an
importlib dance there.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import urllib.request
from collections import Counter
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = REPO_ROOT / "vendor-data"
COMPACT_DIR = REPO_ROOT / "glimta" / "core" / "data"
COMPACT_TSV = COMPACT_DIR / "oui.tsv"
COMPACT_META = COMPACT_DIR / "oui-meta.json"

# The three IEEE registry exports. URLs verified against
# https://standards-oui.ieee.org/ on 2026-09-02; IEEE has moved these before,
# so a 404 here means "check the site", not "the script is broken".
#   registry -> (url, local filename, prefix bit length)
SOURCES: dict[str, tuple[str, str, int]] = {
    "MA-L": ("https://standards-oui.ieee.org/oui/oui.csv", "oui.csv", 24),
    "MA-M": ("https://standards-oui.ieee.org/oui28/mam.csv", "mam.csv", 28),
    "MA-S": ("https://standards-oui.ieee.org/oui36/oui36.csv", "oui36.csv", 36),
}

# Registry name -> prefix bit length. Authoritative: the reducer tags each
# entry from the registry it came out of, never from how many hex digits the
# assignment happens to have.
REGISTRY_BITS: dict[str, int] = {"MA-L": 24, "MA-M": 28, "MA-S": 36}

# Honest, and specific enough to be allow-listed rather than rate-limited if
# IEEE ever starts filtering. A plain Python-urllib/x UA is the one most likely
# to be blocked.
_USER_AGENT = "glimta-vendor-data-refresh (+https://glimta.app)"

META_NAME = "meta.json"


# --- fetch ----------------------------------------------------------------


def _download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def _row_count(data: bytes) -> int:
    """CSV data rows, header excluded. Uses the csv module rather than a line
    count because organization addresses contain quoted newlines."""
    reader = csv.reader(io.StringIO(data.decode("utf-8")))
    return max(sum(1 for _ in reader) - 1, 0)


def fetch(raw_dir: Path = RAW_DIR) -> dict:
    """Download the three registries into raw_dir and return the meta record."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "fetched_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "note": "Regenerate with tools/refresh_vendor_data.py. Dev data - not "
                "shipped in any package; the reduced glimta/core/data/oui.tsv is.",
        "sources": {},
    }
    for registry, (url, filename, bits) in SOURCES.items():
        print(f"  {registry:<5} {url}", file=sys.stderr)
        data = _download(url)
        (raw_dir / filename).write_bytes(data)
        meta["sources"][registry] = {
            "url": url,
            "file": filename,
            "prefix_bits": bits,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "rows": _row_count(data),
        }
    (raw_dir / META_NAME).write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return meta


# --- reduce -------------------------------------------------------------


def clean_name(raw: str) -> str:
    """One line, trimmed, internal whitespace runs collapsed to one space.

    IEEE names carry trailing spaces and the occasional embedded newline (the
    CSV quotes it). The tsv is one record per line and tab-delimited, so any
    tab or newline inside a name has to go; ``" ".join(raw.split())`` does all
    of it at once.
    """
    return " ".join(raw.split())


def reduce_rows(
    rows: Iterable[Sequence[str]], registry: str
) -> list[tuple[str, int, str]]:
    """CSV rows from ONE registry file -> ``(prefix, bits, name)`` triples.

    ``rows`` is what ``csv.reader`` yields for that file, header included.
    ``registry`` is ``"MA-L"`` / ``"MA-M"`` / ``"MA-S"``; ``bits`` on every
    triple is :data:`REGISTRY_BITS` for it - authoritative, never counted from
    the prefix.

    Each data row is ``(Registry, Assignment, Organization Name,
    Organization Address)``:

    - A row whose first column is not ``registry`` is skipped. That drops the
      header (``Registry``) and, defensively, any row that does not belong to
      this file.
    - ``Assignment`` -> ``prefix``: upper-cased, otherwise untouched. It is
      already bare hex - 6 digits at 24 bits, 7 at 28, 9 at 36.
    - ``Organization Name`` -> ``name`` via :func:`clean_name`. ``"Private"``
      is kept as-is: it is IEEE's own marker for an assigned-but-undisclosed
      block, a real answer and not the same as "not in the registry".
    - A row with no prefix or an empty name after cleaning is dropped: nothing
      to map to.

    No de-duplication. The raw MA-L registry carries a few historical
    multi-assignments - ``080030`` is CERN, Network Research Corporation and
    Royal Melbourne Inst of Tech at once - and picking one arbitrarily would
    hide that the source itself is ambiguous there.
    """
    bits = REGISTRY_BITS[registry]
    out: list[tuple[str, int, str]] = []
    for row in rows:
        if len(row) < 3 or row[0].strip() != registry:
            continue
        prefix = row[1].strip().upper()
        cleaned = clean_name(row[2])
        if not prefix or not cleaned:
            continue
        out.append((prefix, bits, cleaned))
    return out


def _read_csv(path: Path) -> list[list[str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.reader(handle))


def reduce_snapshot(raw_dir: Path = RAW_DIR) -> list[tuple[str, int, str]]:
    """Reduce all three committed raw CSVs into one list, sorted by
    ``(prefix, bits, name)``."""
    triples: list[tuple[str, int, str]] = []
    for registry, (_url, filename, bits) in SOURCES.items():
        assert bits == REGISTRY_BITS[registry]
        triples.extend(reduce_rows(_read_csv(raw_dir / filename), registry))
    triples.sort()
    return triples


_FORMAT_DOC = (
    "oui.tsv: one line per registry entry, '<prefix>\\t<bits>\\t<organization "
    "name>', sorted by (prefix, bits, name). <prefix> is bare uppercase hex "
    "with no separators: 6 digits for a 24-bit OUI (MA-L), 7 for a 28-bit "
    "OUI-28 (MA-M), 9 for a 36-bit OUI-36 (MA-S). <bits> is 24, 28 or 36 and "
    "is authoritative - do not infer it from prefix length. A longer prefix "
    "wins over a shorter one it shares leading digits with. A handful of "
    "prefixes appear on more than one line: the raw MA-L registry has a few "
    "historical multi-assignments (e.g. 080030 -> CERN / Network Research "
    "Corporation / Royal Melbourne Inst of Tech), kept rather than picked "
    "between. Names are whitespace-collapsed; 'Private' is a real value "
    "(IEEE's marker for an undisclosed registrant). See "
    "glimta/core/data/README.md."
)


def write_compact(
    triples: list[tuple[str, int, str]],
    raw_meta: dict,
    tsv_path: Path = COMPACT_TSV,
    meta_path: Path = COMPACT_META,
) -> dict:
    """Write oui.tsv and oui-meta.json, and return the meta dict."""
    tsv_path.parent.mkdir(parents=True, exist_ok=True)
    with tsv_path.open("w", encoding="utf-8", newline="\n") as handle:
        for prefix, bits, name in triples:
            handle.write(f"{prefix}\t{bits}\t{name}\n")

    by_bits = Counter(bits for _prefix, bits, _name in triples)
    meta = {
        "format": _FORMAT_DOC,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "IEEE MA-L, MA-M and MA-S registries",
        # Carried through from vendor-data/meta.json - this is the date the UI
        # shows as "vendor data as of ...".
        "source_fetched_utc": raw_meta.get("fetched_utc"),
        "source_urls": {
            registry: rec["url"]
            for registry, rec in raw_meta.get("sources", {}).items()
        },
        "entries": len(triples),
        "entries_by_bits": {str(b): by_bits.get(b, 0) for b in (24, 28, 36)},
    }
    meta_path.write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return meta


# --- driver ----------------------------------------------------------------


def _print_raw_summary(meta: dict) -> None:
    print(f"\nfetched {meta['fetched_utc']}  ->  {RAW_DIR}", file=sys.stderr)
    total = 0
    for registry, rec in meta["sources"].items():
        total += rec["bytes"]
        print(
            f"  {registry:<5} {rec['file']:<10} {rec['bytes']:>9,} bytes  "
            f"{rec['rows']:>6,} rows  ({rec['prefix_bits']}-bit)",
            file=sys.stderr,
        )
    print(f"  {'total':<16} {total:>9,} bytes", file=sys.stderr)


def _print_compact_summary(meta: dict) -> None:
    print(f"\nreduced  ->  {COMPACT_TSV}", file=sys.stderr)
    print(
        f"  {meta['entries']:,} entries  "
        + "  ".join(f"{k}-bit {v:,}" for k, v in meta["entries_by_bits"].items()),
        file=sys.stderr,
    )
    print(f"  source fetched {meta['source_fetched_utc']}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="refresh_vendor_data.py",
        description="Fetch the IEEE MA-L / MA-M / MA-S registries into "
                    "vendor-data/ and reduce them to glimta/core/data/oui.tsv.",
    )
    parser.add_argument(
        "--no-fetch",
        action="store_true",
        help="skip the download; reduce the raw CSVs already in vendor-data/",
    )
    args = parser.parse_args(argv)

    if args.no_fetch:
        raw_meta = json.loads((RAW_DIR / META_NAME).read_text(encoding="utf-8"))
        print(f"reusing raw snapshot from {raw_meta['fetched_utc']}", file=sys.stderr)
    else:
        print("fetching IEEE registries...", file=sys.stderr)
        raw_meta = fetch()
        _print_raw_summary(raw_meta)

    compact_meta = write_compact(reduce_snapshot(), raw_meta)
    _print_compact_summary(compact_meta)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
