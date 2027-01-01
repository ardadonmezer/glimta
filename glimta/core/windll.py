"""A library of Windows itself, loaded from its system directory and from
nowhere else.

``winmode`` (Python 3.8 and later) gives LoadLibraryExW its flags:
LOAD_LIBRARY_SEARCH_SYSTEM32 alone means %windir%\\System32, for the library
and for the ones it needs in turn. A library that is not there is an
OSError, as with any name.
"""

from __future__ import annotations

#: LOAD_LIBRARY_SEARCH_SYSTEM32 (libloaderapi.h).
SEARCH_SYSTEM32 = 0x00000800


def system_dll(name: str, *, use_last_error: bool = False):
    """``ctypes.WinDLL(name)`` from the system directory. Windows only."""
    import ctypes

    return ctypes.WinDLL(name, use_last_error=use_last_error, winmode=SEARCH_SYSTEM32)
