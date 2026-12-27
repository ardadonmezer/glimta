"""glimta/core/dirs.py: the one place that decides where Glimta keeps its files.

Both rules run on both platforms: ``dirs.is_windows`` and ``dirs._known_folder``
are the seams, so the Linux rule is checked on Windows and the Windows rule on
Linux. A Windows path is compared as a PureWindowsPath, which spells it the
same on either. One test at the end asks the real known-folder API and runs
on Windows only.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from glimta.core import dirs, xdg

WINDOWS = sys.platform == "win32"

DOCUMENTS = PureWindowsPath(r"C:\Users\someone\OneDrive\Documents")
LOCAL_APP_DATA = PureWindowsPath(r"C:\Users\someone\AppData\Local")


def win(path) -> PureWindowsPath:
    return PureWindowsPath(path)


@pytest.fixture
def as_linux(monkeypatch):
    monkeypatch.setattr(dirs, "is_windows", lambda: False)


@pytest.fixture
def as_windows(monkeypatch):
    """Windows, with Documents redirected to OneDrive as Windows reports it,
    and no override (conftest sets both per test on Windows)."""
    monkeypatch.setattr(dirs, "is_windows", lambda: True)
    folders = {dirs.FOLDERID_DOCUMENTS: Path(DOCUMENTS), dirs.FOLDERID_LOCAL_APP_DATA: Path(LOCAL_APP_DATA)}
    monkeypatch.setattr(dirs, "_known_folder", folders.get)
    monkeypatch.delenv(dirs.RECORDS_ENV, raising=False)
    monkeypatch.delenv(dirs.PRIVATE_ENV, raising=False)
    return folders


def _everything() -> dict:
    return {
        "records": dirs.records_root(),
        "private": dirs.private_root(),
        "scans": dirs.scans_dir(),
        "sites": dirs.sites_dir(),
        "hedy": dirs.hedy_dir(),
        "license": dirs.license_file(),
        "intro": dirs.intro_file(),
    }


# --- Linux: exactly today's paths, through xdg.py -----------------------------


def test_linux_paths_hang_off_the_xdg_homes_as_before(as_linux, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    assert _everything() == {
        "records": tmp_path / "data" / "glimta",
        "private": tmp_path / "config" / "glimta",
        "scans": tmp_path / "data" / "glimta" / "scans",
        "sites": tmp_path / "data" / "glimta" / "sites",
        "hedy": tmp_path / "data" / "glimta" / "hedy",
        "license": tmp_path / "config" / "glimta" / "license.json",
        "intro": tmp_path / "config" / "glimta" / "intro.json",
    }


def test_linux_falls_back_to_the_spec_defaults_under_home(as_linux, monkeypatch, fake_home):
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    found = _everything()
    assert found["scans"] == fake_home / ".local" / "share" / "glimta" / "scans"
    assert found["sites"] == fake_home / ".local" / "share" / "glimta" / "sites"
    assert found["hedy"] == fake_home / ".local" / "share" / "glimta" / "hedy"
    assert found["license"] == fake_home / ".config" / "glimta" / "license.json"
    assert found["intro"] == fake_home / ".config" / "glimta" / "intro.json"


def test_linux_paths_are_the_xdg_modules_own(as_linux):
    """Whatever the XDG homes are, dirs adds only the leaves it always had."""
    assert dirs.records_root() == xdg.data_home() / "glimta"
    assert dirs.private_root() == xdg.config_home() / "glimta"
    assert dirs.hedy_dir() == xdg.data_home() / "glimta" / "hedy"


def test_linux_ignores_the_two_glimta_variables(as_linux, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    before = _everything()
    monkeypatch.setenv(dirs.RECORDS_ENV, str(tmp_path / "records"))
    monkeypatch.setenv(dirs.PRIVATE_ENV, str(tmp_path / "private"))
    assert _everything() == before


# --- Windows: Documents and LocalAppData, two overrides ------------------------


def test_windows_defaults_are_the_folders_windows_reports(as_windows):
    found = {name: win(path) for name, path in _everything().items()}
    assert found == {
        "records": DOCUMENTS / "Glimta",
        "private": LOCAL_APP_DATA / "Glimta",
        "scans": DOCUMENTS / "Glimta" / "scans",
        "sites": DOCUMENTS / "Glimta" / "sites",
        "hedy": LOCAL_APP_DATA / "Glimta" / "hedy",
        "license": LOCAL_APP_DATA / "Glimta" / "license.json",
        "intro": LOCAL_APP_DATA / "Glimta" / "intro.json",
    }


def test_windows_records_override_moves_only_the_records(as_windows, monkeypatch):
    monkeypatch.setenv(dirs.RECORDS_ENV, r"D:\Glimta records")
    assert win(dirs.scans_dir()) == win(r"D:\Glimta records\scans")
    assert win(dirs.sites_dir()) == win(r"D:\Glimta records\sites")
    assert win(dirs.license_file()) == LOCAL_APP_DATA / "Glimta" / "license.json"
    assert win(dirs.hedy_dir()) == LOCAL_APP_DATA / "Glimta" / "hedy"


def test_windows_private_override_moves_only_the_private_files(as_windows, monkeypatch):
    monkeypatch.setenv(dirs.PRIVATE_ENV, r"E:\private\Glimta")
    assert win(dirs.license_file()) == win(r"E:\private\Glimta\license.json")
    assert win(dirs.intro_file()) == win(r"E:\private\Glimta\intro.json")
    assert win(dirs.hedy_dir()) == win(r"E:\private\Glimta\hedy")
    assert win(dirs.scans_dir()) == DOCUMENTS / "Glimta" / "scans"


def test_windows_both_overrides_at_once(as_windows, monkeypatch):
    monkeypatch.setenv(dirs.RECORDS_ENV, r"\\server\share\records")
    monkeypatch.setenv(dirs.PRIVATE_ENV, r"C:\ProgramData\x\private")
    assert win(dirs.records_root()) == win(r"\\server\share\records")
    assert win(dirs.private_root()) == win(r"C:\ProgramData\x\private")


@pytest.mark.parametrize("value", ["", "relative", r"relative\dir", "C:relative", r"\rooted-without-a-drive"])
@pytest.mark.parametrize("name", [dirs.RECORDS_ENV, dirs.PRIVATE_ENV])
def test_windows_ignores_an_empty_or_relative_override(as_windows, monkeypatch, name, value):
    """As xdg.py ignores an empty or relative XDG value: the default stands."""
    monkeypatch.setenv(name, value)
    assert win(dirs.records_root()) == DOCUMENTS / "Glimta"
    assert win(dirs.private_root()) == LOCAL_APP_DATA / "Glimta"


def test_windows_reads_no_xdg_variable(as_windows, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", r"C:\xdg\data")
    monkeypatch.setenv("XDG_CONFIG_HOME", r"C:\xdg\config")
    assert win(dirs.records_root()) == DOCUMENTS / "Glimta"
    assert win(dirs.private_root()) == LOCAL_APP_DATA / "Glimta"
    assert win(dirs.hedy_dir()) == LOCAL_APP_DATA / "Glimta" / "hedy"


# --- when Windows reports no known folder --------------------------------------


@pytest.fixture
def no_known_folders(as_windows, monkeypatch):
    monkeypatch.setattr(dirs, "_known_folder", lambda folder_id: None)
    monkeypatch.setattr(dirs, "_warned", set())


def test_without_a_known_folder_the_profile_defaults_are_used_and_logged(
        no_known_folders, monkeypatch, fake_home, caplog):
    monkeypatch.setenv("LOCALAPPDATA", str(LOCAL_APP_DATA))
    with caplog.at_level(logging.WARNING, logger="glimta.core.dirs"):
        assert win(dirs.records_root()) == win(fake_home / "Documents" / "Glimta")
        assert win(dirs.private_root()) == LOCAL_APP_DATA / "Glimta"
        dirs.scans_dir(), dirs.license_file()   # asked again: logged once per folder
    warnings = [r.getMessage() for r in caplog.records if r.name == "glimta.core.dirs"]
    assert len(warnings) == 2
    assert "Documents" in warnings[0] and "LocalAppData" in warnings[1]


@pytest.mark.parametrize("value", [None, "", "relative"])
def test_without_a_known_folder_or_localappdata_private_goes_under_the_profile(
        no_known_folders, monkeypatch, fake_home, value):
    if value is None:
        monkeypatch.delenv("LOCALAPPDATA", raising=False)
    else:
        monkeypatch.setenv("LOCALAPPDATA", value)
    assert win(dirs.private_root()) == win(fake_home / "AppData" / "Local" / "Glimta")


def test_an_override_needs_no_known_folder(no_known_folders, monkeypatch):
    monkeypatch.setenv(dirs.RECORDS_ENV, r"D:\r")
    monkeypatch.setenv(dirs.PRIVATE_ENV, r"D:\p")
    assert win(dirs.scans_dir()) == win(r"D:\r\scans")
    assert win(dirs.license_file()) == win(r"D:\p\license.json")
    assert dirs._warned == set()


# --- asking creates nothing ----------------------------------------------------


def _tree(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))


@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_resolving_creates_nothing(monkeypatch, tmp_path, platform):
    monkeypatch.setattr(dirs, "is_windows", lambda: platform == "windows")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    folders = {dirs.FOLDERID_DOCUMENTS: tmp_path / "Documents",
               dirs.FOLDERID_LOCAL_APP_DATA: tmp_path / "Local"}
    monkeypatch.setattr(dirs, "_known_folder", folders.get)
    monkeypatch.delenv(dirs.RECORDS_ENV, raising=False)
    monkeypatch.delenv(dirs.PRIVATE_ENV, raising=False)
    found = _everything()
    assert all(str(path).startswith(str(tmp_path)) for path in found.values()), found
    if WINDOWS:   # an override is an absolute path here, so it is honoured too
        monkeypatch.setenv(dirs.RECORDS_ENV, str(tmp_path / "records"))
        monkeypatch.setenv(dirs.PRIVATE_ENV, str(tmp_path / "private"))
        _everything()
    assert _tree(tmp_path) == []


# --- what the "Saved to" line shows --------------------------------------------


def test_windows_display_is_the_full_native_path_with_a_trailing_backslash(as_windows, monkeypatch):
    monkeypatch.setattr(dirs, "_home", lambda: Path(r"C:\Users\someone"))
    shown = dirs.display_dir(PureWindowsPath(r"C:\Users\someone\Documents\Glimta\scans"))
    assert shown == "C:\\Users\\someone\\Documents\\Glimta\\scans\\"
    assert "~" not in shown and "/" not in shown


def test_windows_display_outside_home_is_the_same_rule(as_windows, monkeypatch):
    monkeypatch.setattr(dirs, "_home", lambda: Path(r"C:\Users\someone"))
    assert dirs.display_dir(PureWindowsPath(r"D:\Data\Glimta\sites\kafe")) == "D:\\Data\\Glimta\\sites\\kafe\\"


def test_windows_display_never_mixes_separators(as_windows):
    assert dirs.display_dir(PureWindowsPath("C:/Users/someone/Glimta/scans")) == "C:\\Users\\someone\\Glimta\\scans\\"
    assert dirs.display_dir(PureWindowsPath("C:\\")) == "C:\\"


def test_windows_display_of_the_resolved_default(as_windows):
    assert dirs.display_dir(dirs.scans_dir()) == str(DOCUMENTS / "Glimta" / "scans") + "\\"


def test_linux_display_spells_home_as_tilde(as_linux, monkeypatch):
    monkeypatch.setattr(dirs, "_home", lambda: PurePosixPath("/home/someone"))
    assert dirs.display_dir(PurePosixPath("/home/someone/.local/share/glimta/scans")) == "~/.local/share/glimta/scans/"
    assert dirs.display_dir(PurePosixPath("/home/someone")) == "~/"


def test_linux_display_outside_home_stays_absolute(as_linux, monkeypatch):
    monkeypatch.setattr(dirs, "_home", lambda: PurePosixPath("/home/someone"))
    assert dirs.display_dir(PurePosixPath("/srv/data/glimta/scans")) == "/srv/data/glimta/scans/"


# --- the real known-folder API -------------------------------------------------


@pytest.mark.windows_only(reason="SHGetKnownFolderPath: the Windows known-folder API")
def test_windows_reports_documents_and_local_app_data_as_existing_absolute_folders():
    for folder_id in (dirs.FOLDERID_DOCUMENTS, dirs.FOLDERID_LOCAL_APP_DATA):
        folder = dirs._known_folder(folder_id)
        assert folder is not None, folder_id
        assert folder.is_absolute() and folder.is_dir(), folder
    assert dirs._known_folder("00000000-0000-0000-0000-000000000000") is None
