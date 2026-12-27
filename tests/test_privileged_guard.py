"""The suite's own refusal of privileged and scan-starting programs
(tests/conftest.py, _privileged).

The guard had no test of its own. It grew three programs with the
NetworkManager scan route - busctl,
gdbus and nmcli - because NetworkManager's RequestScan asks for no password:
a test that reached the real D-Bus would start a real scan on the
development machine's card and nobody would see it happen. These tests ask
the matching function directly; nothing is started.

NEGATIVE CONTROL: take "busctl", "gdbus" or "nmcli" out of
_PRIVILEGED_PROGRAMS and the matching cases below fail.
"""

from __future__ import annotations

import pytest

from conftest import _argv_of, _privileged


@pytest.mark.parametrize("program", ["pkexec", "sudo", "busctl", "gdbus", "nmcli"])
def test_each_program_is_refused_by_name(program):
    assert _privileged([program, "--version"])


@pytest.mark.parametrize("path", [
    "/usr/bin/busctl", "/bin/busctl", "/usr/bin/gdbus", "/usr/bin/nmcli",
    "/usr/bin/pkexec", "/usr/bin/sudo",
])
def test_each_program_is_refused_by_absolute_path(path):
    assert _privileged([path, "call"])


def test_a_shell_string_is_split_before_it_is_matched():
    argv = _argv_of("busctl --system call org.freedesktop.NetworkManager")
    assert _privileged(argv)


def test_the_same_word_later_in_the_argv_is_not_a_launch():
    """Only the program itself counts: an argument that happens to name one
    of them (a grep for it, say) starts nothing."""
    assert not _privileged(["grep", "-c", "busctl", "notes.txt"])
    assert not _privileged(["iw", "dev"])


def test_the_installed_helpers_are_still_refused_wherever_they_appear():
    assert _privileged(["env", "/usr/libexec/glimta-scan-helper", "wlan0"])
