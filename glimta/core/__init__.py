"""Glimta core: everything that is not a way of showing things.

The split exists because tier 3 will be a separate application. What both
applications need - the data model, the scanners that fill it, the spectrum
geometry, the export formats - lives here; what is specific to one way of
presenting it - the CLI table, the web API, the SVG coordinates, the string
table - does not.

The boundary runs in one direction only: core must not import from
`glimta.web` or `glimta.cli`. tests/test_layering.py enforces that, and lists
the one exception that still exists today.

`models/network.py` is also the PLATFORM boundary: a Windows scanner would
produce the same `Network` objects, and everything above this package would be
unchanged.
"""
