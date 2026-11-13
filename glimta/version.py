"""The application's version, read from the installed package metadata.

`pyproject.toml` is the one place the number is written. Anything that needs to
show a version asks here rather than repeating it: a version repeated in a
second file is a version that goes stale in a second file, and `web/app.py`
carried its own copy of the number until this module existed - the OpenAPI
document and the package could have disagreed and nothing would have said so.
(The number itself is deliberately not written here either; a test enforces
that, and this sentence would have been the first thing to break the rule.)

**Not in `glimta/__init__.py`.** That module is imported for the package path
alone (`core.scanner.mock`, `web.freshness`), so a metadata lookup there would
be paid by every import of anything. Here it is paid when somebody asks.
"""

from __future__ import annotations

import importlib.metadata

#: The distribution name in pyproject.toml, which is not required to match the
#: import package name - they happen to be the same here.
DISTRIBUTION = "glimta"

#: What a source tree that was never installed reports. Not a version number:
#: there is no version to report, and a plausible-looking default would be a
#: guess printed as a fact. The same rule the scanner follows when `iw` does
#: not print a field - say unknown rather than fill it in.
UNKNOWN = "unknown"


def version() -> str:
    """The installed version of Glimta, or `UNKNOWN` when it is not installed."""
    try:
        return importlib.metadata.version(DISTRIBUTION)
    except importlib.metadata.PackageNotFoundError:
        return UNKNOWN
