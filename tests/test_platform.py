"""The client's platform value: one place says it (glimta.core.platform),
and the three things that send it - the User-Agent, an activation and an
AI analysis request - send that value.

It is "windows" on Windows and "linux" everywhere else. On Linux the bytes
a licence server receives are what they were before the module existed:
the expected values below are spelled out, not taken from the module.

NEGATIVE CONTROLS: make client_platform() answer "linux" for "win32" and
test_the_value_per_platform fails; put a literal "linux" back in
license_client.py and test_no_other_module_names_the_platform fails.
"""

from __future__ import annotations

import ast
import json
import sys
import urllib.error
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pytest

from glimta.core import hedy_request, license_client, license_state, platform
from glimta.core.license_client import LicenseClient, LicenseError

GLIMTA = Path(__file__).resolve().parents[1] / "glimta"
#: The synthetic key tests/test_license_client.py activates with.
KEY = "GLM-ABCDE-FGHJK-MNPQR-STVWX"
TOKEN = "t" * 64
#: What this interpreter is, spelled here rather than taken from the module.
EXPECTED = "windows" if sys.platform == "win32" else "linux"


@pytest.mark.parametrize("sys_platform, value", [
    ("win32", "windows"),
    ("linux", "linux"),
    ("darwin", "linux"),
    ("cygwin", "linux"),
    ("freebsd14", "linux"),
])
def test_the_value_per_platform(sys_platform, value):
    assert platform.client_platform(sys_platform) == value


def test_this_client_is_what_its_interpreter_is():
    assert platform.client_platform() == EXPECTED
    assert platform.PLATFORM == EXPECTED
    # The name the senders import is the same value.
    assert license_client.PLATFORM == license_state.PLATFORM == hedy_request.PLATFORM == EXPECTED


class _FakeOpener:
    """Records each request and sends nothing."""

    def __init__(self):
        self.seen = []

    def open(self, request, timeout=None):
        self.seen.append({
            "user_agent": request.get_header("User-agent"),
            "body": json.loads(request.data) if request.data else None,
        })
        raise urllib.error.URLError("fake transport: nothing sent")


def _sent(monkeypatch, tmp_path, value: str) -> list[dict]:
    """The three requests as a transport receives them, with the platform
    value ``value`` in every module that sends it."""
    for module in (license_client, license_state, hedy_request):
        monkeypatch.setattr(module, "PLATFORM", value)
    monkeypatch.setattr(license_client, "version", lambda: "9.9.9")
    client = LicenseClient(base_url="http://127.0.0.1:9")
    fake = _FakeOpener()
    monkeypatch.setattr(license_client.urllib.request, "build_opener", lambda *_handlers: fake)
    state = license_state.LicenseState(device_id="00000000-0000-4000-8000-000000000001")
    license_state.activate(state, client, KEY, "Synthetic label", datetime(2026, 1, 2, tzinfo=timezone.utc),
                           tmp_path / "license.json")

    class Conversation:
        turns = [{"role": "user", "text": "synthetic question"}]

    body = hedy_request.build_request(Conversation(), {"capability": "synthetic"},
                                      {"app_version": "9.9.9", "locale": "en"})
    with pytest.raises(LicenseError):
        client.hedy_turn(TOKEN, body)
    return fake.seen


@pytest.mark.parametrize("value", ["linux", "windows"])
def test_the_three_places_send_the_value(monkeypatch, tmp_path, value):
    activation, hedy = _sent(monkeypatch, tmp_path, value)
    for request in (activation, hedy):
        assert request["user_agent"] == f"glimta/9.9.9 ({value})"
    assert activation["body"] == {"license_key": KEY, "device_id": "00000000-0000-4000-8000-000000000001",
                                  "device_label": "Synthetic label", "platform": value}
    assert hedy["body"]["client"] == {"platform": value, "app_version": "9.9.9", "locale": "en"}


def test_what_this_machine_sends(monkeypatch, tmp_path):
    """Unforced: the value this machine sends, in all three."""
    activation, hedy = _sent(monkeypatch, tmp_path, license_client.PLATFORM)
    assert activation["user_agent"] == hedy["user_agent"] == f"glimta/9.9.9 ({EXPECTED})"
    assert activation["body"]["platform"] == hedy["body"]["client"]["platform"] == EXPECTED


# --- no other module names the platform ---------------------------------------

#: Where glimta/ may spell a platform name as a string, and why: the
#: client's own value is said in glimta/core/platform.py only; the rest name
#: the platform a RECORD's scanner ran on (ScanResult.source_platform), a
#: different thing.
_ALLOWED_LITERALS = {
    # The client's platform value: the one place.
    "core/platform.py": Counter({"windows": 1, "linux": 1}),
    # The default device label looked up BY that value (DEVICE_LABELS keys).
    "core/license_state.py": Counter({"linux": 1, "windows": 1}),
    # PLATFORM_LINUX: the source_platform word of a Linux scanner's record,
    # spelled once - Scanner.platform's default and ScanResult's default.
    "core/models/network.py": Counter({"linux": 1}),
    # The source_platform values an imported record may carry.
    "core/scan_schema.py": Counter({"linux": 1, "windows": 1}),
    # The sys.platform value the iw scanner is registered under: which
    # scanner this process builds, not the client's platform value.
    "core/scanner/choice.py": Counter({"linux": 1}),
}


def platform_literals(source: str) -> Counter:
    """String constants in ``source`` that are a platform name ("linux",
    "windows", in any case) and nothing else - not a sentence or docstring
    that mentions one."""
    return Counter(
        node.value.lower()
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        and node.value.lower() in ("linux", "windows")
    )


def test_the_literal_sweep_sees_what_it_is_meant_to():
    assert platform_literals('PLATFORM = "linux"\n') == Counter({"linux": 1})
    assert platform_literals("x = 'Windows'\nf(platform='linux')\n") == Counter({"windows": 1, "linux": 1})
    assert platform_literals('"""Runs on Linux and Windows."""\nlabel = "Linux device"\n') == Counter()


def test_no_other_module_names_the_platform():
    found = {}
    for path in sorted(GLIMTA.rglob("*.py")):
        literals = platform_literals(path.read_text(encoding="utf-8"))
        if literals:
            found[path.relative_to(GLIMTA).as_posix()] = literals
    assert found == _ALLOWED_LITERALS
