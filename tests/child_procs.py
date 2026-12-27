"""Ending the processes a test starts - all of them, children included.

A child server left running outlives the suite: three `glimta.web.serve
--mock` servers from 2026-10-02 were still up six days later (G1b-M), left
by a stop() whose SIGINT was not answered in time - the wait raised, and
nothing killed the process. end() never leaves one behind: the polite
signal, a grace period, then SIGKILL to the whole process group when the
child leads its own (start_new_session=True), to the child alone otherwise.

Windows has neither /proc nor process groups that can be killed, and
SIGTERM there is TerminateProcess - not a request. The counterparts at the
end of this file (ctypes and kernel32 only) keep the same promise: alive()
asks the process itself, and end() ends the child and every process it
started, found by parent PID - a polite CTRL_BREAK_EVENT first only when the
caller asks for it, which a child started with CREATE_NEW_PROCESS_GROUP can
receive.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys


def alive(pid: int) -> bool:
    """Whether `pid` is a process that has not been reaped and is not a zombie."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            state = f.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return False
    return state not in ("Z", "X")


def _leads_its_group(pid: int) -> bool:
    try:
        return os.getpgid(pid) == pid
    except ProcessLookupError:
        return False


def _signal(proc: subprocess.Popen, sig: int) -> None:
    try:
        if _leads_its_group(proc.pid):
            os.killpg(proc.pid, sig)
        else:
            proc.send_signal(sig)
    except ProcessLookupError:
        pass


def end(proc: subprocess.Popen, sig: int = signal.SIGTERM, grace: float = 10.0) -> None:
    """Send `sig`, wait up to `grace` seconds, then SIGKILL. With its own
    process group the whole group gets both signals, grandchildren too -
    and gets the SIGKILL even when the child itself had already exited."""
    group = proc.pid if _leads_its_group(proc.pid) else None
    if proc.poll() is None:
        _signal(proc, sig)
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass
    if group is not None:
        try:
            os.killpg(group, signal.SIGKILL)
        except ProcessLookupError:
            pass
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


# --- Windows -------------------------------------------------------------------

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD
    _kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _kernel32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _kernel32.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)

    _SYNCHRONIZE = 0x00100000
    _PROCESS_TERMINATE = 0x0001
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _ERROR_ACCESS_DENIED = 5
    _WAIT_TIMEOUT = 0x102
    _TH32CS_SNAPPROCESS = 0x2
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

    _kernel32.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W))
    _kernel32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W))

    def _win_alive(pid: int) -> bool:
        """Whether `pid` is a process that has not exited. One this user may
        not open counts as alive: a test asking about its own child must not
        pass because the answer was unavailable."""
        handle = _kernel32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ctypes.get_last_error() == _ERROR_ACCESS_DENIED
        try:
            return _kernel32.WaitForSingleObject(handle, 0) == _WAIT_TIMEOUT
        finally:
            _kernel32.CloseHandle(handle)

    def _times(handle) -> tuple[int, int]:
        """(creation, exit) as FILETIME ticks; exit is 0 while it runs."""
        created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        if not _kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                         ctypes.byref(kernel), ctypes.byref(user)):
            return 0, 0
        def ticks(t):
            return (t.dwHighDateTime << 32) | t.dwLowDateTime
        return ticks(created), ticks(exited)

    def _parents() -> list[tuple[int, int]]:
        """Every process on the machine as (pid, parent pid)."""
        snap = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if snap == _INVALID_HANDLE_VALUE:
            return []
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)
            found = []
            ok = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                found.append((entry.th32ProcessID, entry.th32ParentProcessID))
                ok = _kernel32.Process32NextW(snap, ctypes.byref(entry))
            return found
        finally:
            _kernel32.CloseHandle(snap)

    def _descendants(proc: subprocess.Popen, held: dict) -> None:
        """Open every process `proc` started, and theirs, into `held`
        (pid -> handle). A parent PID alone is not proof - Windows reuses
        PIDs - so a process counts only if it was created while its parent
        was running: after the parent's creation, and before its exit when
        it has exited. Popen keeps the child's own handle open, so that
        holds for the child even once it is gone. Holding the handles keeps
        the PIDs from being reused until end() is done."""
        table = _parents()
        # The ones already held are searched again: one that has exited no
        # longer appears in the table, but its children still name it.
        pending = [(proc.pid, *_times(int(proc._handle)))]
        pending += [(pid, *_times(handle)) for pid, handle in held.items()]
        seen = {proc.pid, *held}
        while pending:
            parent, created, exited = pending.pop()
            for pid, ppid in table:
                if ppid != parent or pid in seen:
                    continue
                handle = _kernel32.OpenProcess(
                    _SYNCHRONIZE | _PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if not handle:
                    continue
                c_created, c_exited = _times(handle)
                if c_created < created or (exited and c_created > exited):
                    _kernel32.CloseHandle(handle)
                    continue
                held[pid] = handle
                seen.add(pid)
                pending.append((pid, c_created, c_exited))

    def _win_end(proc: subprocess.Popen, sig: int = signal.SIGTERM, grace: float = 10.0) -> None:
        """End `proc` and everything it started. With CTRL_BREAK_EVENT -
        only for a child started with CREATE_NEW_PROCESS_GROUP, whose PID is
        then its group's - the group is asked first and given `grace`
        seconds; with SIGTERM there is nothing polite to send. Then every
        process of the tree that is still running is terminated, the
        grandchildren even when the child itself had already exited."""
        if sig not in (signal.SIGTERM, signal.CTRL_BREAK_EVENT):
            raise ValueError(f"no Windows counterpart for signal {sig!r}: pass SIGTERM or CTRL_BREAK_EVENT")
        held: dict = {}
        try:
            _descendants(proc, held)
            if proc.poll() is None and sig == signal.CTRL_BREAK_EVENT:
                try:
                    os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
                except OSError:
                    pass
                else:
                    try:
                        proc.wait(timeout=grace)
                    except subprocess.TimeoutExpired:
                        pass
            for _round in range(3):
                if proc.poll() is None:
                    proc.kill()
                for handle in held.values():
                    _kernel32.TerminateProcess(handle, 1)
                for handle in held.values():
                    _kernel32.WaitForSingleObject(handle, 5000)
                before = len(held)
                _descendants(proc, held)    # started while the first ones ended
                if len(held) == before:
                    break
        finally:
            for handle in held.values():
                _kernel32.CloseHandle(handle)
        proc.wait(timeout=10)

    alive = _win_alive   # noqa: F811 - the Windows counterparts replace the two above
    end = _win_end       # noqa: F811
