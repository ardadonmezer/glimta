"""Ending the processes a test starts - all of them, children included.

A child server left running outlives the suite: three `glimta.web.serve
--mock` servers from 2026-10-02 were still up six days later (G1b-M), left
by a stop() whose SIGINT was not answered in time - the wait raised, and
nothing killed the process. end() never leaves one behind: the polite
signal, a grace period, then SIGKILL to the whole process group when the
child leads its own (start_new_session=True), to the child alone otherwise.
"""

from __future__ import annotations

import os
import signal
import subprocess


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
