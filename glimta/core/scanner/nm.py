"""NetworkManager over D-Bus, through `busctl`: argv in, parsed values out.

The scan through NetworkManager (RealScanner with scan_via "auto" or "nm")
asks NM to scan rather than running `iw dev X scan` as root: NM triggers the
scan, its LastScan property changes when the scan is done, and the result is
read back from the kernel with no privilege. This module is the NM
half of that: it builds the `busctl` command lines and reads what busctl
printed. It starts no process itself - the caller hands it the runner
(RealScanner's own seam: ``runner(argv, timeout=...) -> (code, out, err)``),
so every test runs against recorded output and never the real bus.

`busctl` rather than a D-Bus library: it is part of systemd, on every
machine NM runs on, and it keeps the project free of a binding (dbus-python,
GLib introspection) that only this one feature would need.

Decisions rest on two things only: busctl's exit code and the values of NM's
properties. NM's own error text is NEVER parsed - busctl does not even
pass the D-Bus error NAME through, only "Call failed: <message>", and the
message is NM's prose, which is localised and changes between versions. It
travels as a diagnostic, verbatim (it may carry U+201C/U+201D quotes).

Output is read from ``--json=short`` only: get-property prints
``{"type": "<sig>", "data": <value>}``, call prints
``{"type": "<sig>", "data": [<value>, ...]}`` (measured with NM 1.54.3 and
systemd 259). Anything else - not JSON, another type, a missing field - is
NmOutputUnreadable, which the caller treats as "this route cannot be used"
and never lets escape as a traceback.

Imports nothing POSIX-only: the module loads on Windows, where there is no
NM and the scanner never gets here.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass

#: NetworkManager's bus name, its root object and the root's interface.
NM_BUS = "org.freedesktop.NetworkManager"
NM_PATH = "/org/freedesktop/NetworkManager"
NM_IFACE = "org.freedesktop.NetworkManager"
#: The interfaces of one device object.
DEVICE_IFACE = "org.freedesktop.NetworkManager.Device"
WIRELESS_IFACE = "org.freedesktop.NetworkManager.Device.Wireless"

#: NMDeviceState values the scanner acts on (NetworkManager's D-Bus API).
STATE_UNMANAGED = 10
STATE_UNAVAILABLE = 20

#: Where busctl is looked for before PATH: systemd puts it in /usr/bin, and
#: /bin is the same directory on a merged-/usr system but not on every one.
BUSCTL_CANDIDATES = ("/usr/bin/busctl", "/bin/busctl")

#: The option without which NM may answer RequestScan with an authorisation
#: prompt. A scan that suddenly asks for a password is exactly what this
#: route exists to avoid; with this option NM refuses instead, and the
#: refusal is a route decision (see RealScanner).
NO_INTERACTIVE_AUTH = "--allow-interactive-authorization=no"
REQUEST_SCAN = "RequestScan"


class NmOutputUnreadable(Exception):
    """busctl answered with exit code 0 and output this module cannot read:
    not JSON, a different D-Bus type, or no "data". Carries the output for
    the log; the caller decides what it means for the scan."""

    def __init__(self, output: str) -> None:
        self.output = output
        super().__init__(output[:200])


def find_busctl(candidates=BUSCTL_CANDIDATES, exists=os.path.exists, which=None) -> str | None:
    """The first candidate that is there, then "busctl" on PATH, or None.

    The shape of glimta.core.scanner.helper.find_iw, with PATH last: a
    busctl somewhere else (a non-merged /usr, a NixOS profile) still works.
    """
    for path in candidates:
        if exists(path):
            return path
    return (which or shutil.which)("busctl")


def valid_interface_name(name: object) -> bool:
    """Whether ``name`` may go into an argv as an interface name.

    Not empty; not starting with "-", which busctl would read as an option;
    no whitespace and no control character. It does not say the interface
    exists - NM answers that (GetDeviceByIpIface).
    """
    if not isinstance(name, str) or not name or name.startswith("-"):
        return False
    return all(ch.isprintable() and not ch.isspace() for ch in name)


def _options(busctl: str, timeout_s: float) -> list[str]:
    """What every busctl call carries: the system bus, JSON output, no
    auto-start of a service that is not running (an absent NM is an answer,
    not something to start), and busctl's own reply timeout."""
    return [busctl, "--system", "--json=short", "--auto-start=no", f"--timeout={int(timeout_s)}"]


def version_argv(busctl: str, timeout_s: float) -> list[str]:
    return [*_options(busctl, timeout_s), "get-property", NM_BUS, NM_PATH, NM_IFACE, "Version"]


def device_argv(busctl: str, timeout_s: float, interface: str) -> list[str]:
    """GetDeviceByIpIface: the object path of the device NM knows by this
    interface name. Refuses a name that could be read as an option."""
    if not valid_interface_name(interface):
        raise ValueError(f"not an interface name: {interface!r}")
    return [*_options(busctl, timeout_s), "call", NM_BUS, NM_PATH, NM_IFACE,
            "GetDeviceByIpIface", "s", interface]


def managed_argv(busctl: str, timeout_s: float, device: str) -> list[str]:
    return [*_options(busctl, timeout_s), "get-property", NM_BUS, device, DEVICE_IFACE, "Managed"]


def state_argv(busctl: str, timeout_s: float, device: str) -> list[str]:
    return [*_options(busctl, timeout_s), "get-property", NM_BUS, device, DEVICE_IFACE, "State"]


def last_scan_argv(busctl: str, timeout_s: float, device: str) -> list[str]:
    return [*_options(busctl, timeout_s), "get-property", NM_BUS, device, WIRELESS_IFACE, "LastScan"]


def request_scan_argv(busctl: str, timeout_s: float, device: str) -> list[str]:
    """RequestScan with an empty options dictionary (``a{sv} 0``), and the
    non-interactive option, always: see NO_INTERACTIVE_AUTH and
    require_non_interactive."""
    return require_non_interactive([*_options(busctl, timeout_s), NO_INTERACTIVE_AUTH, "call", NM_BUS,
                                    device, WIRELESS_IFACE, REQUEST_SCAN, "a{sv}", "0"])


def require_non_interactive(argv: list[str]) -> list[str]:
    """``argv`` unchanged, or ValueError when it calls RequestScan without
    NO_INTERACTIVE_AUTH. Checked where the argv is built AND where it is
    run (NmClient._run), so neither a new builder nor a hand-made argv can
    reach NM without it."""
    if REQUEST_SCAN in argv and NO_INTERACTIVE_AUTH not in argv:
        raise ValueError("RequestScan without " + NO_INTERACTIVE_AUTH)
    return argv


# --- reading what busctl printed ---------------------------------------------

#: What a value of each D-Bus type has to be in Python to be accepted.
_TYPE_CHECKS = {
    "s": lambda v: isinstance(v, str),
    "o": lambda v: isinstance(v, str) and v.startswith("/"),
    "b": lambda v: isinstance(v, bool),
    "u": lambda v: isinstance(v, int) and not isinstance(v, bool) and v >= 0,
    "x": lambda v: isinstance(v, int) and not isinstance(v, bool),
}


def _reply(output: str, signature: str) -> object:
    try:
        reply = json.loads(output)
    except ValueError:
        raise NmOutputUnreadable(output) from None
    if not isinstance(reply, dict) or reply.get("type") != signature or "data" not in reply:
        raise NmOutputUnreadable(output)
    return reply["data"]


def parse_property(output: str, signature: str) -> object:
    """The value of a get-property reply: ``{"type": sig, "data": value}``."""
    value = _reply(output, signature)
    if not _TYPE_CHECKS[signature](value):
        raise NmOutputUnreadable(output)
    return value


def parse_call(output: str, signature: str) -> object:
    """The first (only) value of a call reply: ``{"type": sig, "data": [value]}``."""
    data = _reply(output, signature)
    if not isinstance(data, list) or len(data) != 1 or not _TYPE_CHECKS[signature](data[0]):
        raise NmOutputUnreadable(output)
    return data[0]


# --- one call, as the scanner sees it ----------------------------------------


@dataclass(frozen=True)
class Answer:
    """One busctl call: whether it succeeded (exit code 0), the value it
    returned (None for a failure, or a call that returns nothing), and what
    busctl said on stderr - NM's message, verbatim, for the diagnostic."""

    ok: bool
    value: object = None
    diagnostic: str = ""


class NmClient:
    """The busctl calls the scanner makes, through a runner it is given.

    `run` raises FileNotFoundError when busctl cannot be started (the caller
    reads that as "no NM"); an expired timeout is a failed call, like a
    non-zero exit. A reply that cannot be read raises NmOutputUnreadable.
    """

    def __init__(self, runner, busctl: str, call_timeout_s: float, command_timeout_s: float) -> None:
        self._runner = runner
        self.busctl = busctl
        #: busctl's own --timeout, below the runner's so busctl gives up first.
        self.call_timeout_s = call_timeout_s
        self.command_timeout_s = command_timeout_s

    def _run(self, argv: list[str]) -> tuple[bool, str, str]:
        require_non_interactive(argv)
        try:
            code, out, err = self._runner(argv, timeout=self.command_timeout_s)
        except subprocess.TimeoutExpired:
            return False, "", ""
        return code == 0, out or "", (err or "").strip()

    def _property(self, argv: list[str], signature: str) -> Answer:
        ok, out, err = self._run(argv)
        if not ok:
            return Answer(False, None, err)
        return Answer(True, parse_property(out, signature), err)

    def version(self) -> Answer:
        return self._property(version_argv(self.busctl, self.call_timeout_s), "s")

    def device(self, interface: str) -> Answer:
        ok, out, err = self._run(device_argv(self.busctl, self.call_timeout_s, interface))
        if not ok:
            return Answer(False, None, err)
        return Answer(True, parse_call(out, "o"), err)

    def managed(self, device: str) -> Answer:
        return self._property(managed_argv(self.busctl, self.call_timeout_s, device), "b")

    def state(self, device: str) -> Answer:
        return self._property(state_argv(self.busctl, self.call_timeout_s, device), "u")

    def last_scan(self, device: str) -> Answer:
        return self._property(last_scan_argv(self.busctl, self.call_timeout_s, device), "x")

    def request_scan(self, device: str) -> Answer:
        """Accepted is exit code 0 and nothing else: the reply has no value
        (busctl prints nothing for it), and NM returns before the scan ends."""
        ok, _out, err = self._run(request_scan_argv(self.busctl, self.call_timeout_s, device))
        return Answer(ok, None, err)
