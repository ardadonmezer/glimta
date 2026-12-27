"""glimta.core.inplace: a finished temporary file is put in place of its
target, and a record directory removed, the same on every platform - except
that on Windows a target someone has open is waited for, for a bounded time.

The retry loop is driven through its seam (an injected clock and sleep, and
the platform as a parameter), so both branches run on Linux and on Windows.
The real-file tests hold a file open the way Glimta's own readers do (Python's
open(), which on Windows does not let others replace or delete the file).

NEGATIVE CONTROLS: with the retry disabled (IN_USE_WINERRORS empty),
test_a_record_is_replaced_while_a_reader_holds_it_briefly fails on Windows
with PermissionError [WinError 5], and so does
tests/test_walktest_api.py::test_run_is_409_while_a_snapshot_is_running most
of the time. Plant ``os.replace(tmp, target)`` in any module under glimta/
and test_no_record_writer_calls_os_replace_itself names it.

The readers' side: with READ_RETRY_BUDGET_S set to 0 (no read is
tried again), test_a_record_read_while_it_is_being_replaced_is_never_broken
fails on Windows, naming the broken reads (record_unreadable). Plant
``shutil.rmtree(path)`` in a record module and the sweep below names it.
"""

from __future__ import annotations

import ast
import errno
import json
import logging
import os
import sys
import threading
import time
from pathlib import Path

import pytest

from glimta.core import inplace
from glimta.core.inplace import _open_retrying, _retry_while_in_use, put_in_place, read_bytes, read_text, remove_tree
from glimta.core.record_codes import load_meta
from glimta.core.recording import atomic_write_text

WINDOWS = sys.platform == "win32"
PACKAGE = Path(__file__).resolve().parents[1] / "glimta"

#: How long a real-file test's holder keeps the file open: well inside the
#: retry budget, long enough that a writer which did not wait would fail.
HOLD_S = 0.2


def _in_use(winerror: int = 5) -> PermissionError:
    exc = PermissionError(13, "in use")
    exc.winerror = winerror
    return exc


class _Clock:
    """A clock that only moves when the code under test sleeps."""

    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class _Op:
    """An operation that raises the given outcomes in turn (None = works)."""

    def __init__(self, *outcomes: BaseException | None, then: BaseException | None = None) -> None:
        self.outcomes = list(outcomes)
        self.then = then
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1
        outcome = self.outcomes.pop(0) if self.outcomes else self.then
        if outcome is not None:
            raise outcome


def _run(op, clock, *, windows=True, budget_s=1.0):
    _retry_while_in_use(op, "replacing x", windows=windows, sleep=clock.sleep, clock=clock.time, budget_s=budget_s)


# --- the loop, through its seam ---------------------------------------------


def test_the_first_attempt_that_works_is_the_only_call_and_nothing_waits():
    op, clock = _Op(None), _Clock()
    _run(op, clock)
    assert op.calls == 1
    assert clock.sleeps == []


def test_two_in_use_failures_then_success(caplog):
    op, clock = _Op(_in_use(5), _in_use(32), None), _Clock()
    with caplog.at_level(logging.WARNING, logger="glimta.core.inplace"):
        _run(op, clock)
    assert op.calls == 3
    assert len(clock.sleeps) == 2
    assert sum(clock.sleeps) <= 1.0
    assert [r.getMessage() for r in caplog.records] == ["replacing x needed 2 retries (3 ms): the file was in use"]


def test_one_retry_is_not_logged(caplog):
    op, clock = _Op(_in_use(5), None), _Clock()
    with caplog.at_level(logging.WARNING, logger="glimta.core.inplace"):
        _run(op, clock)
    assert op.calls == 2
    assert caplog.records == []


def test_in_use_for_longer_than_the_budget_raises_the_first_error_itself():
    first = _in_use(5)
    op, clock = _Op(first, then=_in_use(5)), _Clock()
    with pytest.raises(PermissionError) as raised:
        _run(op, clock, budget_s=1.0)
    assert raised.value is first
    assert raised.value.winerror == 5
    assert sum(clock.sleeps) <= 1.0
    # It did wait: everything but less than one more (capped) delay.
    assert sum(clock.sleeps) > 1.0 - inplace._MAX_DELAY_S
    assert op.calls == len(clock.sleeps) + 1


@pytest.mark.parametrize(
    "error",
    [OSError(28, "No space left on device"), PermissionError(13, "no winerror"), FileNotFoundError(2, "gone")],
    ids=["enospc", "permission-without-winerror", "not-found"],
)
def test_an_error_that_is_not_in_use_is_raised_at_once(error):
    op, clock = _Op(error), _Clock()
    with pytest.raises(type(error)) as raised:
        _run(op, clock)
    assert raised.value is error
    assert op.calls == 1
    assert clock.sleeps == []


def test_a_different_error_on_a_retry_is_raised_at_once():
    other = OSError(28, "No space left on device")
    op, clock = _Op(_in_use(32), other, then=None), _Clock()
    with pytest.raises(OSError) as raised:
        _run(op, clock)
    assert raised.value is other
    assert op.calls == 2


def test_off_windows_an_in_use_error_is_one_call_and_raised_as_it_is():
    first = _in_use(5)
    op, clock = _Op(first, then=None), _Clock()
    with pytest.raises(PermissionError) as raised:
        _run(op, clock, windows=False)
    assert raised.value is first
    assert op.calls == 1
    assert clock.sleeps == []


# --- the public functions ---------------------------------------------------


def test_put_in_place_passes_its_arguments_to_one_os_replace(tmp_path, monkeypatch):
    calls = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: calls.append((a, b)) or real(a, b))
    tmp, target = tmp_path / "x.json.tmp", tmp_path / "x.json"
    tmp.write_bytes(b"new")
    put_in_place(tmp, target)
    assert len(calls) == 1
    assert calls[0][0] is tmp and calls[0][1] is target
    assert target.read_bytes() == b"new"


def test_put_in_place_retries_an_in_use_error_on_windows_only(tmp_path, monkeypatch):
    calls = []
    real = os.replace
    first = _in_use(5)

    def flaky(a, b):
        calls.append((a, b))
        if len(calls) == 1:
            raise first
        return real(a, b)

    monkeypatch.setattr(os, "replace", flaky)
    tmp, target = tmp_path / "x.json.tmp", tmp_path / "x.json"
    tmp.write_bytes(b"new")
    if WINDOWS:
        put_in_place(tmp, target)
        assert len(calls) == 2
        assert target.read_bytes() == b"new"
    else:
        with pytest.raises(PermissionError) as raised:
            put_in_place(tmp, target)
        assert raised.value is first
        assert len(calls) == 1


# --- the readers' retry, through its seam -------------------------------------


def _refused() -> PermissionError:
    """What a reader's open() gets on Windows while a writer replaces the
    file: ERROR_SHARING_VIOLATION through the C runtime - errno 13, no
    winerror."""
    return PermissionError(errno.EACCES, "Permission denied")


class _Opener(_Op):
    """An open that raises the given outcomes in turn, then returns
    ``value``."""

    def __init__(self, *outcomes, then=None, value="opened") -> None:
        super().__init__(*outcomes, then=then)
        self.value = value

    def __call__(self):
        super().__call__()
        return self.value


def _read(op, clock, *, windows=True, budget_s=0.25):
    return _open_retrying(op, "reading x", windows=windows, sleep=clock.sleep, clock=clock.time, budget_s=budget_s)


def test_a_read_that_opens_at_once_is_one_call_and_nothing_waits():
    op, clock = _Opener(None), _Clock()
    assert _read(op, clock) == "opened"
    assert op.calls == 1
    assert clock.sleeps == []


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "elsewhere"])
def test_an_open_that_works_is_returned_as_it_is(windows):
    op, clock = _Opener(None, value=object()), _Clock()
    assert _read(op, clock, windows=windows) is op.value


def test_a_read_refused_twice_then_opened(caplog):
    op, clock = _Opener(_refused(), _refused(), None), _Clock()
    with caplog.at_level(logging.WARNING, logger="glimta.core.inplace"):
        assert _read(op, clock) == "opened"
    assert op.calls == 3
    assert len(clock.sleeps) == 2
    assert sum(clock.sleeps) <= 0.25
    assert [r.getMessage() for r in caplog.records] == ["reading x needed 2 retries (3 ms): the file was in use"]


@pytest.mark.parametrize("winerror", [5, 32])
def test_a_read_refused_with_a_windows_in_use_code_is_tried_again(winerror):
    op, clock = _Opener(_in_use(winerror), None), _Clock()
    assert _read(op, clock) == "opened"
    assert op.calls == 2


def test_a_read_refused_for_longer_than_the_budget_raises_the_first_error_itself():
    first = _refused()
    op, clock = _Opener(first, then=_refused()), _Clock()
    with pytest.raises(PermissionError) as raised:
        _read(op, clock, budget_s=0.25)
    assert raised.value is first
    assert sum(clock.sleeps) <= 0.25
    # It did wait: everything but less than one more (capped) delay.
    assert sum(clock.sleeps) > 0.25 - inplace._MAX_DELAY_S
    assert op.calls == len(clock.sleeps) + 1


def test_the_read_budget_is_the_module_constant_at_the_time_of_the_call(monkeypatch):
    monkeypatch.setattr(inplace, "READ_RETRY_BUDGET_S", 0.01)
    op, clock = _Opener(_refused(), then=_refused()), _Clock()
    with pytest.raises(PermissionError):
        _read(op, clock, budget_s=None)
    assert 0 < sum(clock.sleeps) <= 0.01


@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError(errno.ENOENT, "gone"),
        OSError(errno.EIO, "I/O error"),
        PermissionError(errno.EPERM, "not permitted, no winerror"),
        IsADirectoryError(errno.EISDIR, "a directory"),
    ],
    ids=["not-found", "eio", "eperm", "directory"],
)
def test_a_read_error_that_is_not_a_refusal_is_raised_at_once(error):
    op, clock = _Opener(error), _Clock()
    with pytest.raises(type(error)) as raised:
        _read(op, clock)
    assert raised.value is error
    assert op.calls == 1
    assert clock.sleeps == []


def test_a_read_refused_with_another_windows_code_is_raised_at_once():
    other = PermissionError(errno.EACCES, "privilege not held")
    other.winerror = 1314   # ERROR_PRIVILEGE_NOT_HELD
    op, clock = _Opener(other), _Clock()
    with pytest.raises(PermissionError) as raised:
        _read(op, clock)
    assert raised.value is other
    assert op.calls == 1


def test_a_different_error_on_a_read_retry_is_raised_at_once():
    gone = FileNotFoundError(errno.ENOENT, "gone")
    op, clock = _Opener(_refused(), gone, then=None), _Clock()
    with pytest.raises(FileNotFoundError) as raised:
        _read(op, clock)
    assert raised.value is gone
    assert op.calls == 2


def test_off_windows_a_refused_read_is_one_call_and_raised_as_it_is():
    first = _refused()
    op, clock = _Opener(first, then=None), _Clock()
    with pytest.raises(PermissionError) as raised:
        _read(op, clock, windows=False)
    assert raised.value is first
    assert op.calls == 1
    assert clock.sleeps == []


# --- read_text and read_bytes ---------------------------------------------------


def test_read_text_and_read_bytes_read_what_a_path_reads(tmp_path):
    record = tmp_path / "area.json"
    record.write_bytes(('{"name": "Salon ' + chr(0xE7) + '"}\r\n{}\n').encode("utf-8"))
    assert read_text(record) == record.read_text(encoding="utf-8")
    assert read_bytes(record) == record.read_bytes()


def _counting_open(monkeypatch, *, fail_first: BaseException | None = None) -> list:
    """Every open() inplace makes, as (args, kwargs); the first one raises
    ``fail_first`` when given."""
    calls, real = [], open

    def counted(*args, **kwargs):
        calls.append((args, kwargs))
        if fail_first is not None and len(calls) == 1:
            raise fail_first
        return real(*args, **kwargs)

    monkeypatch.setattr(inplace, "open", counted, raising=False)
    return calls


def test_read_text_and_read_bytes_each_make_the_one_open_a_path_makes(tmp_path, monkeypatch):
    record = tmp_path / "site.json"
    record.write_text("{}", encoding="utf-8")
    calls = _counting_open(monkeypatch)
    read_text(record)
    read_bytes(record)
    assert calls == [((record,), {"encoding": "utf-8"}), ((record, "rb"), {"buffering": 0})]


def test_a_missing_record_is_one_open_and_file_not_found_on_every_platform(tmp_path, monkeypatch):
    calls = _counting_open(monkeypatch)
    for reader in (read_text, read_bytes):
        with pytest.raises(FileNotFoundError):
            reader(tmp_path / "gone.json")
    assert len(calls) == 2


def test_a_refused_read_is_tried_again_on_windows_only(tmp_path, monkeypatch):
    record = tmp_path / "snapshot-meta.json"
    record.write_text('{"n": 1}', encoding="utf-8")
    first = _refused()
    calls = _counting_open(monkeypatch, fail_first=first)
    if WINDOWS:
        assert read_text(record) == '{"n": 1}'
        assert len(calls) == 2
    else:
        with pytest.raises(PermissionError) as raised:
            read_text(record)
        assert raised.value is first
        assert len(calls) == 1


def test_remove_tree_removes_the_whole_tree(tmp_path):
    tree = tmp_path / "2026-12-05_10-00-00"
    (tree / "sub").mkdir(parents=True)
    (tree / "snapshot-meta.json").write_text("{}", encoding="utf-8")
    (tree / "sub" / "scan_00.json").write_text("{}", encoding="utf-8")
    remove_tree(tree)
    assert not tree.exists()


# --- real files, a real holder ----------------------------------------------


def _hold(path: Path, opened: threading.Event, release: threading.Event | None, seconds: float) -> threading.Thread:
    """Open ``path`` for reading the way Glimta's readers do and keep it open
    for ``seconds`` (or until ``release`` is set)."""

    def run() -> None:
        with open(path, "rb"):
            opened.set()
            if release is not None:
                release.wait(10)
            else:
                time.sleep(seconds)

    thread = threading.Thread(target=run, name="test-holder", daemon=True)
    thread.start()
    assert opened.wait(5)
    return thread


def test_a_record_is_replaced_while_a_reader_holds_it_briefly(tmp_path):
    """On Linux the replace goes through at once; on Windows it waits for the
    reader to close the file, then goes through. Either way the new content
    is what a reader sees afterwards."""
    target = tmp_path / "snapshot-meta.json"
    atomic_write_text(target, "old\n")
    opened = threading.Event()
    holder = _hold(target, opened, None, HOLD_S)
    started = time.monotonic()
    try:
        atomic_write_text(target, "new\n")
        elapsed = time.monotonic() - started
    finally:
        holder.join(5)
    assert target.read_text(encoding="utf-8") == "new\n"
    if WINDOWS:
        # It really was held: the writer could only finish once the reader let go.
        assert elapsed >= HOLD_S / 2
        assert elapsed < inplace.RETRY_BUDGET_S


def test_a_record_directory_is_removed_while_a_reader_holds_a_file_in_it_briefly(tmp_path):
    """The clean-up of an ended snapshot (snapshots.delete_snapshot_dir) goes
    through remove_tree: on Windows it waits for a reader to close the meta."""
    tree = tmp_path / "2026-12-05_10-00-00"
    tree.mkdir()
    meta = tree / "snapshot-meta.json"
    meta.write_text("{}", encoding="utf-8")
    opened = threading.Event()
    holder = _hold(meta, opened, None, HOLD_S)
    started = time.monotonic()
    try:
        remove_tree(tree)
        elapsed = time.monotonic() - started
    finally:
        holder.join(5)
    assert not tree.exists()
    if WINDOWS:
        assert elapsed >= HOLD_S / 2


@pytest.mark.windows_only(reason="a file held open blocks a replace (os.replace over an open file)")
def test_a_record_held_past_the_budget_is_not_replaced_and_the_error_is_raised(tmp_path):
    target = tmp_path / "snapshot-meta.json"
    atomic_write_text(target, "old\n")
    opened, release = threading.Event(), threading.Event()
    holder = _hold(target, opened, release, 0)
    started = time.monotonic()
    try:
        with pytest.raises(PermissionError) as raised:
            atomic_write_text(target, "new\n")
        elapsed = time.monotonic() - started
    finally:
        release.set()
        holder.join(5)
    assert raised.value.winerror == 5
    assert inplace.RETRY_BUDGET_S - inplace._MAX_DELAY_S <= elapsed < inplace.RETRY_BUDGET_S + 1.0
    assert target.read_text(encoding="utf-8") == "old\n"


# --- real files: a reader meets a writer ----------------------------------------


class _Broken(Exception):
    def __init__(self, reason: str, code: str) -> None:
        super().__init__(reason)
        self.code = code


def _load(path: Path) -> dict:
    """A record read the way every listing reads one."""
    return load_meta(path, 1, lambda data: data, _Broken)


#: How many times the writer replaces the record and the reader reads it, and
#: the pauses between, in the test's own threads only (nothing under test
#: sleeps unless a read is refused). Close to the pace a running snapshot
#: rewrites its meta while a page polls it, compressed.
RACE_ROUNDS = 200
RACE_WRITER_PAUSE_S = 0.002
RACE_READER_PAUSE_S = 0.001


def test_a_record_read_while_it_is_being_replaced_is_never_broken(tmp_path):
    """One thread rewrites a record as the product does (atomic_write_text: a
    temporary sibling put in place) while another reads it through
    record_codes.load_meta. On Windows a read that met the replace came back
    broken (record_unreadable) - about one read in two hundred at this pace -
    and now waits for it. On Linux a replace never blocks a reader."""
    target = tmp_path / "snapshot-meta.json"
    atomic_write_text(target, json.dumps({"schema_version": 1, "n": 0}) + "\n")
    writer_errors: list[BaseException] = []

    def write() -> None:
        try:
            for n in range(1, RACE_ROUNDS + 1):
                atomic_write_text(target, json.dumps({"schema_version": 1, "n": n}) + "\n")
                time.sleep(RACE_WRITER_PAUSE_S)
        except BaseException as exc:  # noqa: BLE001 - reported below
            writer_errors.append(exc)

    writer = threading.Thread(target=write, name="test-writer", daemon=True)
    broken, seen = [], []
    writer.start()
    try:
        for _ in range(RACE_ROUNDS):
            try:
                seen.append(_load(target)["n"])
            except _Broken as exc:
                broken.append(f"{exc.code}: {exc}")
            time.sleep(RACE_READER_PAUSE_S)
    finally:
        writer.join(60)
    assert writer_errors == []
    assert broken == [], f"{len(broken)} of {RACE_ROUNDS} reads broken: {broken[:3]}"
    assert seen == sorted(seen)   # a reader never sees an older record after a newer one
    assert _load(target)["n"] == RACE_ROUNDS


def _hold_without_sharing(path: Path):
    """Open ``path`` with no sharing at all (CreateFileW, share mode 0), so
    every other open of it is refused as a replace in progress refuses one:
    ERROR_SHARING_VIOLATION. Returns a function that closes it."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                     wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    generic_read, open_existing, normal = 0x80000000, 3, 0x80
    handle = kernel32.CreateFileW(str(path), generic_read, 0, None, open_existing, normal, None)
    assert handle not in (None, wintypes.HANDLE(-1).value), ctypes.get_last_error()
    return lambda: kernel32.CloseHandle(handle)


@pytest.mark.windows_only(reason="a file held open without sharing refuses other readers (CreateFileW share mode)")
def test_a_record_refused_past_the_read_budget_is_broken_as_before(tmp_path):
    target = tmp_path / "area.json"
    atomic_write_text(target, json.dumps({"schema_version": 1}) + "\n")
    close = _hold_without_sharing(target)
    started = time.monotonic()
    try:
        with pytest.raises(_Broken) as raised:
            _load(target)
        elapsed = time.monotonic() - started
    finally:
        close()
    assert raised.value.code == "record_unreadable"
    cause = raised.value.__cause__
    assert isinstance(cause, PermissionError) and cause.errno == errno.EACCES and cause.winerror is None
    # After about the budget, and not much later.
    assert inplace.READ_RETRY_BUDGET_S - inplace._MAX_DELAY_S <= elapsed < inplace.READ_RETRY_BUDGET_S + 0.5
    assert _load(target) == {"schema_version": 1}


# --- the sweep ---------------------------------------------------------------

#: Modules allowed to call os.replace / os.rename themselves, each with why.
ALLOWED = {
    # The helper itself: the one place the call is made.
    "glimta/core/inplace.py": "the helper",
    # Not a record writer: the polkit rule writer, run as root through pkexec
    # on Linux only (polkit does not exist on Windows); no Glimta reader holds
    # that file, and on Linux put_in_place would be the same single call.
    "glimta/core/authorize.py": "Linux-only polkit rule, not a record",
}


def _direct_replace_calls(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and node.attr in ("replace", "rename")
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
        ):
            found.append(f"{node.lineno}: os.{node.attr}")
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            for alias in node.names:
                if alias.name in ("replace", "rename"):
                    found.append(f"{node.lineno}: from os import {alias.name}")
    return found


def test_no_record_writer_calls_os_replace_itself():
    """Every rename onto a record goes through inplace.put_in_place, so a
    writer added later gets the Windows retry too. str.replace and
    Path.replace look alike to a parser and are not checked; the product has
    no Path.replace/rename call (checked by reading)."""
    files = sorted(PACKAGE.rglob("*.py"))
    assert len(files) > 50, "the sweep found too few modules to mean anything"
    offenders = {}
    for path in files:
        rel = path.relative_to(PACKAGE.parent).as_posix()
        if rel in ALLOWED:
            continue
        calls = _direct_replace_calls(path)
        if calls:
            offenders[rel] = calls
    assert offenders == {}, f"call glimta.core.inplace.put_in_place instead: {offenders}"
    for rel in ALLOWED:
        assert (PACKAGE.parent / rel).is_file(), f"allowed module {rel} no longer exists"


#: Modules allowed to call shutil.rmtree themselves, each with why.
ALLOWED_RMTREE = {
    # The helper itself: the one place the call is made.
    "glimta/core/inplace.py": "the helper",
}

#: Modules allowed to delete a single file themselves (os.remove, os.unlink,
#: Path.unlink), each with why. The rule: every "unlink" and os.remove in
#: glimta/ is a record delete unless it is listed here, so a clean-up added
#: later is listed with its reason or goes through inplace.remove_file.
ALLOWED_UNLINK = {
    # The helper itself: the one place the call is made.
    "glimta/core/inplace.py": "the helper",
    # write_private removes a leftover temporary sibling of its own before an
    # O_EXCL create: a file no reader opens, never a record.
    "glimta/core/securefile.py": "the writer's own temporary sibling",
    # The polkit rule file, removed as root through pkexec on Linux only.
    "glimta/core/authorize.py": "Linux-only polkit rule, not a record",
}


def _direct_deletes(path: Path, kinds: set[str]) -> list[str]:
    """``kinds``: "rmtree" (shutil.rmtree, from shutil import rmtree) and/or
    "unlink" (any attribute named unlink - Path.unlink, os.unlink - and
    os.remove, from os import remove/unlink)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            owner = node.value.id if isinstance(node.value, ast.Name) else None
            if "rmtree" in kinds and node.attr == "rmtree" and owner == "shutil":
                found.append(f"{node.lineno}: shutil.rmtree")
            if "unlink" in kinds and (node.attr == "unlink" or (node.attr == "remove" and owner == "os")):
                found.append(f"{node.lineno}: {owner or '<path>'}.{node.attr}")
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if "rmtree" in kinds and node.module == "shutil" and alias.name == "rmtree":
                    found.append(f"{node.lineno}: from shutil import rmtree")
                if "unlink" in kinds and node.module == "os" and alias.name in ("remove", "unlink"):
                    found.append(f"{node.lineno}: from os import {alias.name}")
    return found


def _sweep(kind: str, allowed: dict) -> dict:
    files = sorted(PACKAGE.rglob("*.py"))
    assert len(files) > 50, "the sweep found too few modules to mean anything"
    for rel in allowed:
        assert (PACKAGE.parent / rel).is_file(), f"allowed module {rel} no longer exists"
    offenders = {}
    for path in files:
        rel = path.relative_to(PACKAGE.parent).as_posix()
        if rel not in allowed:
            calls = _direct_deletes(path, {kind})
            if calls:
                offenders[rel] = calls
    return offenders


def test_no_record_module_removes_a_tree_itself():
    """Every record directory is removed through inplace.remove_tree, so on
    Windows a delete waits for a reader of a file in it (a delete_area that
    met one answered 500)."""
    offenders = _sweep("rmtree", ALLOWED_RMTREE)
    assert offenders == {}, f"call glimta.core.inplace.remove_tree instead: {offenders}"


def test_no_record_module_deletes_a_file_itself():
    """Every record file is deleted through inplace.remove_file, for the same
    reason; the allowed modules delete files that are not records."""
    offenders = _sweep("unlink", ALLOWED_UNLINK)
    assert offenders == {}, f"call glimta.core.inplace.remove_file instead: {offenders}"


def test_the_delete_sweeps_see_the_calls_they_are_meant_to(tmp_path):
    source = tmp_path / "planted.py"
    source.write_text(
        "import os, shutil\nfrom shutil import rmtree\nfrom os import remove\n"
        "shutil.rmtree(a)\nos.remove(b)\nos.unlink(c)\nPath(d).unlink()\n"
        "'x'.remove('y')\nitems.remove(e)\nshutil.copy(f, g)\n",
        encoding="utf-8")
    assert _direct_deletes(source, {"rmtree"}) == ["2: from shutil import rmtree", "4: shutil.rmtree"]
    assert _direct_deletes(source, {"unlink"}) == [
        "3: from os import remove", "5: os.remove", "6: os.unlink", "7: <path>.unlink"]


# --- remove_file ---------------------------------------------------------------
#
# remove_file is _retry_while_in_use around one unlink: the seam, driven with
# what a delete gets - WinError 32 (ERROR_SHARING_VIOLATION) while a reader
# has the file open, FileNotFoundError when it is already gone.


def _delete(op, clock, *, windows=True, budget_s=1.0):
    _retry_while_in_use(op, "deleting x", windows=windows, sleep=clock.sleep, clock=clock.time, budget_s=budget_s)


def test_a_delete_that_works_at_once_is_one_call_and_nothing_waits():
    op, clock = _Op(None), _Clock()
    _delete(op, clock)
    assert (op.calls, clock.sleeps) == (1, [])


def test_a_delete_in_use_twice_then_done():
    op, clock = _Op(_in_use(32), _in_use(32), None), _Clock()
    _delete(op, clock)
    assert op.calls == 3
    assert sum(clock.sleeps) <= 1.0


def test_a_delete_in_use_past_the_budget_raises_the_first_error_itself():
    first = _in_use(32)
    op, clock = _Op(first, then=_in_use(32)), _Clock()
    with pytest.raises(PermissionError) as raised:
        _delete(op, clock, budget_s=1.0)
    assert raised.value is first
    assert 1.0 - inplace._MAX_DELAY_S < sum(clock.sleeps) <= 1.0


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "elsewhere"])
def test_a_delete_of_a_missing_file_raises_file_not_found_at_once(windows):
    gone = FileNotFoundError(errno.ENOENT, "gone")
    op, clock = _Op(gone), _Clock()
    with pytest.raises(FileNotFoundError) as raised:
        _delete(op, clock, windows=windows)
    assert raised.value is gone
    assert (op.calls, clock.sleeps) == (1, [])


def test_a_delete_that_fails_otherwise_is_raised_at_once():
    other = _in_use(1314)
    op, clock = _Op(other), _Clock()
    with pytest.raises(PermissionError) as raised:
        _delete(op, clock)
    assert raised.value is other
    assert op.calls == 1


def test_off_windows_a_delete_in_use_is_one_call_and_raised_as_it_is():
    first = _in_use(32)
    op, clock = _Op(first, then=None), _Clock()
    with pytest.raises(PermissionError) as raised:
        _delete(op, clock, windows=False)
    assert raised.value is first
    assert (op.calls, clock.sleeps) == (1, [])


def test_remove_file_deletes_the_file(tmp_path):
    record = tmp_path / "license.json"
    record.write_text("{}", encoding="utf-8")
    inplace.remove_file(record)
    assert not record.exists()


def test_remove_file_of_a_missing_file_is_one_call_and_file_not_found(tmp_path, monkeypatch):
    calls = []
    real = os.unlink
    monkeypatch.setattr(os, "unlink", lambda p, *a, **k: calls.append(p) or real(p, *a, **k))
    with pytest.raises(FileNotFoundError):
        inplace.remove_file(tmp_path / "gone.json")
    assert len(calls) == 1


def test_remove_file_retries_an_in_use_error_on_windows_only(tmp_path, monkeypatch):
    record = tmp_path / "conversation.json"
    record.write_text("{}", encoding="utf-8")
    calls, real, first = [], os.unlink, _in_use(32)

    def flaky(p, *args, **kwargs):
        calls.append(p)
        if len(calls) == 1:
            raise first
        return real(p, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", flaky)
    if WINDOWS:
        inplace.remove_file(record)
        assert len(calls) == 2
        assert not record.exists()
    else:
        with pytest.raises(PermissionError) as raised:
            inplace.remove_file(record)
        assert raised.value is first
        assert len(calls) == 1
        assert record.exists()


def test_a_file_is_deleted_while_a_reader_holds_it_briefly(tmp_path):
    """hedy_store.delete and license_state.clear go through remove_file: on
    Windows it waits for a reader to close the file."""
    record = tmp_path / "conversation.json"
    record.write_text("{}", encoding="utf-8")
    opened = threading.Event()
    holder = _hold(record, opened, None, HOLD_S)
    started = time.monotonic()
    try:
        inplace.remove_file(record)
        elapsed = time.monotonic() - started
    finally:
        holder.join(5)
    assert not record.exists()
    if WINDOWS:
        assert elapsed >= HOLD_S / 2
