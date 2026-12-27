"""Noticing that the server is older than the code on disk.

Three times during development a running server was left through an edit, and
each time the symptom looked like a bug in the page: a 404 on an endpoint that
exists, a field that is suddenly missing, a picker that will not hold its value.
The page is re-read from disk on every request; the routes and payload shapes
are fixed when the process starts.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.web import freshness
from glimta.web.app import create_app
from glimta.web.serve import build_parser


@pytest.fixture()
def sources(tmp_path):
    """Two files, and the change time each is to be given by a stat function
    of the test's own - a real ctime cannot be set, the kernel owns it."""
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.py").write_text("y = 2\n")
    return tmp_path


def _fixed(times: dict[str, float]):
    """A stat substitute: the change time of a file, by name."""
    return lambda path: times[path.name]


_CTIMES = {"a.py": 1000, "b.py": 5000}


def test_the_newest_change_is_found_recursively(sources):
    """The deepest file is the newest one here, so a non-recursive scan misses it."""
    assert freshness.newest_change_time(sources, ctime=_fixed(_CTIMES)) == 5000


def test_a_server_started_after_the_last_change_is_fresh(sources):
    status = freshness.status(started_at=10_000, root=sources, ctime=_fixed(_CTIMES))
    assert status["stale"] is False
    assert status["newest_source_at"] < status["started_at"]


def test_a_server_started_before_the_last_change_is_stale(sources):
    """The case that bit three times: the process predates the code."""
    status = freshness.status(started_at=0, root=sources, ctime=_fixed(_CTIMES))
    assert status["stale"] is True


def test_no_watched_files_is_not_stale(tmp_path):
    """Absence of an answer is not an accusation."""
    status = freshness.status(started_at=0, root=tmp_path)
    assert (status["newest_source_at"], status["stale"]) == (None, False)


def test_an_unreadable_tree_is_not_stale():
    assert freshness.newest_change_time(Path("/no/such/directory")) is None


# --- the real stat: ctime, so a package install is seen ---------------------
#
# These use the kernel's own ctime. The process start is taken a moment
# BEFORE the file is written (the coarse filesystem clock could otherwise
# stamp a file written in the same tick with a time just under time.time()),
# and AFTER it in the fresh case, for the same reason.


def _started_before_writing() -> float:
    started = time.time()
    time.sleep(0.05)
    return started


def _started_after_writing() -> float:
    time.sleep(0.05)
    return time.time()


def test_a_package_install_is_seen_even_though_it_preserves_the_mtime(tmp_path):
    """The .deb case, measured 2026-09-23: dpkg writes every file with the
    mtime recorded at build time, months before the running process, so an
    mtime check saw nothing. The ctime is the install and cannot be set
    back - os.utime here does exactly what dpkg does to the mtime, and the
    kernel does to the ctime exactly what it did at install."""
    started = _started_before_writing()
    (tmp_path / "app.py").write_text("x = 1\n")
    old = 1_600_000_000  # 2020: "the build"
    os.utime(tmp_path / "app.py", (old, old))
    assert (tmp_path / "app.py").stat().st_mtime < started
    assert freshness.status(started_at=started, root=tmp_path)["stale"] is True


@pytest.mark.parametrize("mtime, ctime, windows, expected", [
    (200.0, 100.0, True, 200.0),    # Windows, an edit in place: the mtime moved
    (100.0, 200.0, True, 200.0),    # Windows, a new file: the ctime (creation)
    (200.0, 100.0, False, 100.0),   # elsewhere the ctime alone, as before
    (100.0, 200.0, False, 200.0),
])
def test_the_change_time_of_a_file_per_platform(mtime, ctime, windows, expected):
    """On Windows st_ctime is the creation time, which an edit in place does
    not move; there the newer of the two counts. Injected stat values, so
    the rule is tested on every platform."""
    st = SimpleNamespace(st_mtime=mtime, st_ctime=ctime)
    assert freshness.change_time(st, windows=windows) == expected


def test_an_edit_in_place_makes_the_server_stale(tmp_path):
    """The file was there before the process started and is written over in
    place after it - the same file, not a new one. On Windows its st_ctime
    (the creation time) stays before the start; the edit is seen anyway."""
    path = tmp_path / "app.py"
    path.write_text("x = 1\n")
    started = _started_after_writing()
    time.sleep(0.05)
    with open(path, "r+", encoding="utf-8") as fh:
        fh.write("x = 2\n")
    assert freshness.status(started_at=started, root=tmp_path)["stale"] is True


def test_a_delete_and_recreate_of_the_same_name_makes_the_server_stale(tmp_path):
    """Within 15 seconds Windows gives a re-created name its old creation
    time back; the new mtime still shows it."""
    path = tmp_path / "app.py"
    path.write_text("x = 1\n")
    started = _started_after_writing()
    time.sleep(0.05)
    path.unlink()
    path.write_text("x = 2\n")
    assert freshness.status(started_at=started, root=tmp_path)["stale"] is True


def test_a_newer_locale_alone_makes_the_server_stale(tmp_path):
    """The text is loaded once, at import (glimta/i18n.py), so a new en.json
    under an old process is the "new page, old sentences" case."""
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "locales").mkdir()
    started = _started_before_writing()
    (tmp_path / "locales" / "en.json").write_text("{}\n")
    assert freshness.status(started_at=started, root=tmp_path)["stale"] is True


def test_a_newer_vendor_table_alone_makes_the_server_stale(tmp_path):
    """glimta/core/vendor.py caches oui.tsv on first use, for the life of
    the process."""
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "core" / "data").mkdir(parents=True)
    started = _started_before_writing()
    (tmp_path / "core" / "data" / "oui.tsv").write_text("04:42:1a\tASUS\n")
    assert freshness.status(started_at=started, root=tmp_path)["stale"] is True


def test_nothing_changed_since_start_is_fresh(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "locales").mkdir()
    (tmp_path / "locales" / "en.json").write_text("{}\n")
    (tmp_path / "core" / "data").mkdir(parents=True)
    (tmp_path / "core" / "data" / "oui.tsv").write_text("04:42:1a\tASUS\n")
    started = _started_after_writing()
    assert freshness.status(started_at=started, root=tmp_path)["stale"] is False


def test_files_the_process_writes_itself_are_not_watched(tmp_path):
    """The interpreter writes __pycache__/*.pyc while running. A watched file
    the process writes itself would be newer than the process forever, and
    the notice would never go away - so the globs must not reach it."""
    (tmp_path / "app.py").write_text("x = 1\n")
    started = _started_after_writing()
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "app.cpython-314.pyc").write_bytes(b"\x00")
    assert freshness.status(started_at=started, root=tmp_path)["stale"] is False
    for pattern in freshness.WATCHED:
        assert "__pycache__" not in pattern and not pattern.endswith(".pyc")


def test_the_page_and_the_favicon_are_not_watched():
    """Both are served from disk on every request (glimta/web/app.py, the
    page routes), so a newer copy is simply what the next request gets."""
    from glimta.web.app import STATIC_DIR
    from glimta.web.freshness import WATCHED

    root = STATIC_DIR.parents[1]
    watched = {p for pattern in WATCHED for p in root.glob(pattern)}
    assert STATIC_DIR / "index.html" not in watched
    assert STATIC_DIR / "favicon.ico" not in watched


def test_the_api_reports_freshness():
    """The page reads this before every scan."""
    with TestClient(create_app(MockScanner())) as client:
        body = client.get("/api/interfaces").json()
    assert set(body["server"]) == {"started_at", "newest_source_at", "stale"}
    # This process started after the sources were last written.
    assert body["server"]["stale"] is False


def test_the_page_reads_the_freshness_report():
    from glimta.web.app import INDEX_HTML

    script = INDEX_HTML.read_text(encoding="utf-8")
    assert "server.stale" in script
    assert "web.notice_stale_server" in script


# --- --reload ---------------------------------------------------------------


def test_reload_is_off_unless_asked_for():
    """A server that restarts itself is a surprise on someone else's machine."""
    assert build_parser().parse_args([]).reload is False
    assert build_parser().parse_args(["--reload"]).reload is True


def test_reload_does_not_use_an_import_string():
    """uvicorn's own --reload would need one, and the options would then have to
    reach the child process through the environment - which mock mode is not
    allowed to do, since what is on screen has to be visible on the command
    line. Re-exec keeps argv as it was typed.
    """
    from glimta.web import serve

    source = Path(serve.__file__).read_text(encoding="utf-8")
    assert "os.execv" in source
    assert "reload=True" not in source
    assert "glimta.web.app:app" not in source
