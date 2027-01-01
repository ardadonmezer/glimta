"""The libraries of Windows are loaded from its system directory only
(glimta.core.windll)."""

from __future__ import annotations

import ast
import ctypes
from pathlib import Path

import pytest

import glimta
from glimta import i18n
from glimta.core import dirs, windll

PACKAGE = Path(glimta.__file__).parent
#: Every way ctypes has to load a library by name.
LOADERS = {"WinDLL", "CDLL", "OleDLL", "PyDLL", "windll", "cdll", "oledll", "pydll", "LoadLibrary",
           "LoadLibraryW", "LoadLibraryExW", "find_library"}


def test_no_other_module_loads_a_library():
    found = set()
    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            name = node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else None
            if name in LOADERS:
                found.add(path.relative_to(PACKAGE).as_posix())
    assert found == {"core/windll.py"}


def test_each_library_is_asked_for_in_the_system_directory(monkeypatch):
    asked = []

    def loader(name, **options):
        asked.append((name, options.get("winmode")))
        raise OSError("not here")

    monkeypatch.setattr(ctypes, "WinDLL", loader, raising=False)
    assert i18n.windows_ui_languages() == []
    with pytest.raises(OSError):
        dirs._known_folder(dirs.FOLDERID_DOCUMENTS)
    with pytest.raises(OSError):
        windll.system_dll("ole32")
    assert asked == [("kernel32", 0x800), ("shell32", 0x800), ("ole32", 0x800)]


@pytest.mark.windows_only(reason="LoadLibraryExW with LOAD_LIBRARY_SEARCH_SYSTEM32")
def test_the_libraries_come_from_the_system_directory(tmp_path, monkeypatch):
    """Where each one was loaded from; and a name that is only in the current
    directory is not found."""
    import os
    from ctypes import wintypes

    kernel32 = windll.system_dll("kernel32", use_last_error=True)
    kernel32.GetModuleFileNameW.argtypes = (wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD)
    system = os.path.join(os.environ["SystemRoot"], "System32").lower()
    for name in ("kernel32", "shell32", "ole32"):
        path = ctypes.create_unicode_buffer(1024)
        assert kernel32.GetModuleFileNameW(windll.system_dll(name)._handle, path, 1024)
        assert os.path.dirname(path.value).lower() == system, path.value
    (tmp_path / "glimta-no-such-library.dll").write_bytes(b"MZ")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(FileNotFoundError):
        windll.system_dll("glimta-no-such-library")
