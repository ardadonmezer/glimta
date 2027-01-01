"""The XDG data and config directories, each asked in one place.

Recordings and Hedy conversations are data and hang off ``$XDG_DATA_HOME``
(``recording.py``, ``snapshots.py``, ``hedy_store.py``). The licence state is
configuration - which device this is and what the server last said about it -
so it hangs off ``$XDG_CONFIG_HOME`` instead. One rule for both: honour the
variable when it is an absolute path, fall back to the spec's default when it
is unset, empty, or relative (the spec says a relative value is invalid and
must be ignored).

Derived on every call, never cached: the environment is the source of truth,
and the test suite points it at a per-test directory (tests/conftest.py).
"""

from __future__ import annotations

import os
from pathlib import Path

#: The two variables, for whoever has to name them (glimta.core.dirs).
DATA_ENV = "XDG_DATA_HOME"
CONFIG_ENV = "XDG_CONFIG_HOME"


def config_home() -> Path:
    """``$XDG_CONFIG_HOME`` if it is set to an absolute path, else ``~/.config``."""
    value = os.environ.get(CONFIG_ENV, "")
    if value and os.path.isabs(value):
        return Path(value)
    return Path.home() / ".config"


def data_home() -> Path:
    """``$XDG_DATA_HOME`` if it is set to an absolute path, else ``~/.local/share``."""
    value = os.environ.get(DATA_ENV, "")
    if value and os.path.isabs(value):
        return Path(value)
    return Path.home() / ".local" / "share"
