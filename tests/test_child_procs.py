"""What a test starts does not outlive it (G1b-M): tests/child_procs.end()
and the suite-wide net in conftest.py (_children_ended)."""

from __future__ import annotations

import signal
import subprocess
import sys
import time

from child_procs import alive, end

#: A child that ignores SIGTERM and SIGINT and starts a grandchild that does
#: the same; it prints the grandchild's PID. Where there is a SIGBREAK
#: (Windows: what CTRL_BREAK_EVENT arrives as) both ignore that too.
_STUBBORN = (
    "import signal, subprocess, sys, time\n"
    "for s in (signal.SIGTERM, signal.SIGINT): signal.signal(s, signal.SIG_IGN)\n"
    "if hasattr(signal, 'SIGBREAK'): signal.signal(signal.SIGBREAK, signal.SIG_IGN)\n"
    "child = subprocess.Popen([sys.executable, '-c', 'import signal, time\\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\\nsignal.signal(signal.SIGINT, signal.SIG_IGN)\\n"
    "if hasattr(signal, \"SIGBREAK\"): signal.signal(signal.SIGBREAK, signal.SIG_IGN)\\ntime.sleep(600)'])\n"
    "print(child.pid, flush=True)\n"
    "time.sleep(600)\n"
)

WINDOWS = sys.platform == "win32"
#: The polite signal end() is asked to send: on Windows the one a process
#: group can receive (tests/child_procs.py).
POLITE = signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM


def _stubborn():
    # Its own process group: start_new_session on Linux; on Windows, where
    # that argument is ignored, CREATE_NEW_PROCESS_GROUP.
    group = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS
             else {"start_new_session": True})
    proc = subprocess.Popen([sys.executable, "-c", _STUBBORN], stdout=subprocess.PIPE, text=True, **group)
    grandchild = int(proc.stdout.readline())
    return proc, grandchild


def _gone(pid: int, within: float = 5.0) -> bool:
    """Whether `pid` stops being alive within `within` seconds. The child is
    reaped by end() itself, but the grandchild only gets the group's SIGKILL,
    which is delivered when the kernel next schedules it - a single look
    straight after the kill found it still running once, under the load of
    the full suite (2026-10-08)."""
    deadline = time.monotonic() + within
    while alive(pid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)
    return True


def test_end_kills_a_group_that_ignores_the_polite_signal():
    proc, grandchild = _stubborn()
    assert alive(proc.pid) and alive(grandchild)
    end(proc, POLITE, grace=0.5)
    assert not alive(proc.pid)
    assert _gone(grandchild), f"grandchild {grandchild} still alive 5 s after end()"


#: Left by the first test below on purpose, read by the second.
_LEFT_BEHIND: dict = {}


def test_a_test_that_leaves_a_process_running():
    proc, grandchild = _stubborn()
    _LEFT_BEHIND.update(child=proc.pid, grandchild=grandchild)
    assert alive(proc.pid)          # and not ended here: the suite's net does it


def test_the_suite_ended_what_the_previous_test_left_running():
    assert _LEFT_BEHIND, "runs after test_a_test_that_leaves_a_process_running"
    assert not alive(_LEFT_BEHIND["child"])
    assert _gone(_LEFT_BEHIND["grandchild"]), f"grandchild {_LEFT_BEHIND['grandchild']} still alive"
