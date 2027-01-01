"""Where Glimta keeps its files - the one place that decides.

Two kinds of files, and one function per thing kept:

- RECORDS are what the user keeps and may copy or back up: the scans
  (``scans_dir()``, imported ones under it) and the sites with their areas,
  snapshots and walk-tests (``sites_dir()``).
- PRIVATE is application state only this user's Glimta reads: the licence
  state (``license_file()``), the remembered opening (``intro_file()``) and
  the Hedy conversations (``hedy_dir()``).

Linux (every platform that is not Windows) keeps the XDG layout it always
had, through ``glimta.core.xdg``: records under ``<data home>/glimta``, the
licence and intro files under ``<config home>/glimta``, the conversations
under ``<data home>/glimta/hedy``. PRIVATE is two places there, and the
per-thing functions keep it so.

Windows reads no XDG variable. Its defaults are the folders Windows itself
reports (SHGetKnownFolderPath, so a redirected or OneDrive-backed Documents
is honoured): records under ``<Documents>\\Glimta``, private state under
``<LocalAppData>\\Glimta`` (per machine: the licence's device id must not
roam). Two environment variables override them, each on its own:
``GLIMTA_RECORDS_DIR`` and ``GLIMTA_PRIVATE_DIR``. A variable rather than a
call, because the suite and a packaged launcher start the server as a child
process, and only the environment reaches it. An empty or relative value is
ignored, the way ``glimta.core.xdg`` ignores one. The layout under the two
roots mirrors the Linux sub-folders: ``scans\\`` and ``sites\\`` under
RECORDS; ``license.json``, ``intro.json`` and ``hedy\\`` under PRIVATE.

Derived on every call, never cached, and asking creates nothing: a
directory is made by whoever writes into it, when it has something to
write, through ``securefile.make_dir`` (recording.py, snapshots.py,
walktests.py, intro.py) or ``securefile.write_private`` (hedy_store.py,
license_state.py): for the owner only.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path, PureWindowsPath

from glimta.core import xdg
from glimta.core.windll import system_dll

log = logging.getLogger(__name__)

#: The two overrides, read on Windows only.
RECORDS_ENV = "GLIMTA_RECORDS_DIR"
PRIVATE_ENV = "GLIMTA_PRIVATE_DIR"

#: The folder Glimta owns under Documents and under LocalAppData (Windows).
WINDOWS_DIRNAME = "Glimta"
#: The folder Glimta owns under each XDG home (Linux).
_XDG_DIRNAME = "glimta"

SCANS_DIRNAME = "scans"
SITES_DIRNAME = "sites"
HEDY_DIRNAME = "hedy"
LICENSE_FILENAME = "license.json"
INTRO_FILENAME = "intro.json"

#: Known folder ids (KnownFolders.h).
FOLDERID_DOCUMENTS = "FDD39AD0-238F-46AF-ADB4-6C85480369C7"
FOLDERID_LOCAL_APP_DATA = "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"

#: Known folders already reported as unavailable in this process: the
#: fallback is logged once per folder, not on every request.
_warned: set[str] = set()


def is_windows() -> bool:
    """The one platform decision for locations and for how they are shown."""
    return sys.platform == "win32"


def _home() -> Path:
    return Path.home()


def _known_folder(folder_id: str) -> Path | None:
    """The path Windows reports for a known folder, or None when it reports
    none (SHGetKnownFolderPath fails - for example when the folder does not
    exist, or the profile it expands through is not there). Windows only."""
    import ctypes
    import uuid
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    shell32, ole32 = system_dll("shell32"), system_dll("ole32")
    shell32.SHGetKnownFolderPath.argtypes = (ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_wchar_p))
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = (ctypes.c_void_p,)
    guid = GUID.from_buffer_copy(uuid.UUID(folder_id).bytes_le)
    found = ctypes.c_wchar_p()
    result = shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(found))
    try:
        if result != 0 or not found.value:
            return None
        return Path(found.value)
    finally:
        ole32.CoTaskMemFree(ctypes.cast(found, ctypes.c_void_p))


def _windows_absolute(value: str) -> bool:
    """Absolute by Windows rules: a drive and a root (``C:\\x``) or a UNC
    share. ``C:x`` and ``\\x`` are relative to a current drive or directory,
    so they do not count - on every Python version (os.path.isabs accepted
    ``\\x`` before 3.13)."""
    return PureWindowsPath(value).is_absolute()


def _override(name: str) -> Path | None:
    value = os.environ.get(name, "")
    if value and _windows_absolute(value):
        return Path(value)
    return None


def _known_or_fallback(folder_id: str, label: str, fallback: Path) -> Path:
    """The known folder, or - when Windows reports none - ``fallback``, the
    folder's default location under the profile, with a warning in the log.
    Not a silent guess: the log names the folder that was not reported (not
    where it is: that path holds the user's name). Refusing to run would take the whole program down over a
    location; the default location is where Windows itself puts the folder
    unless it was moved, and a moved folder is reported, so this branch is
    taken only when the shell cannot answer at all."""
    folder = _known_folder(folder_id)
    if folder is not None:
        return folder
    if folder_id not in _warned:
        _warned.add(folder_id)
        log.warning("Windows reported no %s folder; using its default place", label)
    return fallback


def _local_app_data_fallback() -> Path:
    value = os.environ.get("LOCALAPPDATA", "")
    if value and _windows_absolute(value):
        return Path(value)
    return _home() / "AppData" / "Local"


def records_root() -> Path:
    """The parent of ``scans`` and ``sites``.

    Linux: ``<data home>/glimta``. Windows: ``%GLIMTA_RECORDS_DIR%`` when it is
    an absolute path, else ``<Documents>\\Glimta``."""
    if not is_windows():
        return xdg.data_home() / _XDG_DIRNAME
    override = _override(RECORDS_ENV)
    if override is not None:
        return override
    documents = _known_or_fallback(FOLDERID_DOCUMENTS, "Documents", _home() / "Documents")
    return documents / WINDOWS_DIRNAME


def private_root() -> Path:
    """The parent of ``license.json`` and ``intro.json`` - and, on Windows,
    of ``hedy``.

    Linux: ``<config home>/glimta`` (the conversations stay under the data
    home there, see ``hedy_dir``). Windows: ``%GLIMTA_PRIVATE_DIR%`` when it is
    an absolute path, else ``<LocalAppData>\\Glimta``."""
    if not is_windows():
        return xdg.config_home() / _XDG_DIRNAME
    override = _override(PRIVATE_ENV)
    if override is not None:
        return override
    local = _known_or_fallback(FOLDERID_LOCAL_APP_DATA, "LocalAppData", _local_app_data_fallback())
    return local / WINDOWS_DIRNAME


def given_by() -> tuple[str, str]:
    """The variables that move the data and the config directory here."""
    return (RECORDS_ENV, PRIVATE_ENV) if is_windows() else (xdg.DATA_ENV, xdg.CONFIG_ENV)


def is_given(name: str) -> bool:
    """Whether one of given_by()'s variables holds a value that counts: an
    empty or a relative one is ignored, by the functions above too."""
    if is_windows():
        return _override(name) is not None
    return os.path.isabs(os.environ.get(name, ""))


def default_places(home: Path) -> list[Path]:
    """Every place a Glimta of the user with this home keeps files in when no
    variable says otherwise; whether a variable does is not asked.

    Linux: the two default XDG homes as a whole, and Glimta's folders in them,
    each of which can be a link to somewhere else. Windows: Glimta's folders
    alone - the temporary directory is in LocalAppData - under the folders
    Windows reports and under the usual ones."""
    if is_windows():
        # Asked without the warning of _known_or_fallback: nothing is kept there now.
        documents = (_known_folder(FOLDERID_DOCUMENTS), home / "Documents")
        local = (_known_folder(FOLDERID_LOCAL_APP_DATA), _local_app_data_fallback(), home / "AppData" / "Local")
        records = [parent / WINDOWS_DIRNAME for parent in documents if parent is not None]
        private = [parent / WINDOWS_DIRNAME for parent in local if parent is not None]
        homes = []
    else:
        homes = [home / ".local" / "share", home / ".config"]
        records, private = [homes[0] / _XDG_DIRNAME], [homes[1] / _XDG_DIRNAME]
    return [*homes, *(root / name for root in records for name in ("", SCANS_DIRNAME, SITES_DIRNAME, HEDY_DIRNAME)),
            *(root / name for root in private for name in ("", HEDY_DIRNAME, LICENSE_FILENAME, INTRO_FILENAME))]


def scans_dir() -> Path:
    """Recorded and imported scans: ``<records>/scans``."""
    return records_root() / SCANS_DIRNAME


def sites_dir() -> Path:
    """Sites, and under each its areas, snapshots and walk-tests:
    ``<records>/sites``."""
    return records_root() / SITES_DIRNAME


def hedy_dir() -> Path:
    """The Hedy conversations. Linux: ``<data home>/glimta/hedy``, as before.
    Windows: ``<private>\\hedy``."""
    if not is_windows():
        return xdg.data_home() / _XDG_DIRNAME / HEDY_DIRNAME
    return private_root() / HEDY_DIRNAME


def license_file() -> Path:
    """The licence state: ``<private>/license.json``."""
    return private_root() / LICENSE_FILENAME


def intro_file() -> Path:
    """Which version's opening this computer has seen:
    ``<private>/intro.json``, beside the licence state."""
    return private_root() / INTRO_FILENAME


def display_dir(path: Path) -> str:
    """A directory as the page shows it under a "Saved to" line. The server
    spells it, not the page - the page never joins paths itself.

    Linux: the home directory spelled ``~``, a trailing ``/`` so it reads as
    a folder; outside home (an XDG data home elsewhere) it stays absolute: a
    shortened form there would name a folder that does not exist.

    Windows: the full native path with a trailing backslash
    (``C:\\Users\\<name>\\Documents\\Glimta\\scans\\``) - no ``~``, which
    Explorer does not understand, and no forward slash."""
    if is_windows():
        text = str(PureWindowsPath(path))
        return text if text.endswith("\\") else text + "\\"
    try:
        relative = path.relative_to(_home())
    except ValueError:
        return f"{path}/"
    return f"~/{relative.as_posix()}/" if relative.parts else "~/"
