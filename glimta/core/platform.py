"""Which platform this client is - the one place that says it.

The value names the client to the licence server: it is the platform in
the User-Agent (``glimta/<version> (<platform>)``), the platform an
activation registers the device under, and ``client.platform`` in an AI
analysis request (docs/client-server-contract.md, sections 1, 5.1 and
5.7). It is "windows" on Windows and "linux" everywhere else - every
platform but Windows sends what it sent before this module existed.

It is NOT ``ScanResult.source_platform``. That field says which platform's
scanner produced a record (glimta/core/models/network.py) and is set by the
scanner and the runners that write records. The mock scanner writes this
same value into the records it produces. A record's platform says which
machine Glimta ran on; that it was replayed is said by its source
("mock:...").
"""

from __future__ import annotations

import sys


def client_platform(sys_platform: str | None = None) -> str:
    """The platform value for ``sys_platform`` (default: this interpreter's
    ``sys.platform``): "windows" for "win32", "linux" for anything else."""
    if sys_platform is None:
        sys_platform = sys.platform
    return "windows" if sys_platform == "win32" else "linux"


#: This client's platform, fixed at import.
PLATFORM = client_platform()
