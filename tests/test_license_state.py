"""The local licence state: the 0600 file, the third checker, refresh and
activate - the last two against the same real local server as
tests/test_license_client.py."""

from __future__ import annotations

import json
import os
import stat
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath

import pytest

import winacl
from glimta.core import license_state
from glimta.core.license import TIER_AI, TIER_COMMUNITY, LicenseChecker
from glimta.core.license_client import (
    ContractError,
    LicenseClient,
    NetworkUnavailable,
    ServerUnreachable,
)
from glimta.core.license_state import (
    CACHE_DAYS,
    DEFAULT_DEVICE_LABEL,
    DEVICE_LABELS,
    ActivatedLicense,
    LicenseState,
    activate,
    clear,
    ensure_device_id,
    load,
    refresh,
    save,
    state_path,
)
from glimta.core.platform import PLATFORM

from test_license_client import (  # noqa: F401  (the fixtures are used by name)
    DEVICE,
    KEY,
    LICENSE,
    RECORD,
    TOKEN,
    _no_proxy_from_the_environment,
    body,
    closed_port,
    error,
    licence_server,
)

NOW = datetime(2026, 9, 30, 12, 0, tzinfo=timezone.utc)
WINDOWS = sys.platform == "win32"


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def activated_state(status: str = "active", fetched: datetime = NOW) -> LicenseState:
    return LicenseState(
        device_id=DEVICE,
        device_token=TOKEN,
        device_label="Linux device",
        license={**LICENSE, "status": status},
        fetched_at=fetched.isoformat(),
    )


@pytest.fixture()
def client(licence_server):
    return LicenseClient(base_url=licence_server.url, timeout=2)


# --- where and how the file is written ---------------------------------------


@pytest.mark.linux_only(reason="the XDG config home: Windows reads no XDG variable (glimta/core/dirs.py)")
def test_the_file_lives_under_xdg_config_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    assert state_path() == tmp_path / "cfg" / "glimta" / "license.json"
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/ignored")
    assert state_path() == Path.home() / ".config" / "glimta" / "license.json"


def test_on_windows_the_file_lives_in_the_private_folder(windows_dirs, monkeypatch):
    """The Windows counterpart: GLIMTA_PRIVATE_DIR, a relative one ignored,
    and LocalAppData\\Glimta without it - per machine, the device id must
    not roam."""
    monkeypatch.setenv("GLIMTA_PRIVATE_DIR", r"E:\private")
    assert PureWindowsPath(state_path()) == PureWindowsPath(r"E:\private\license.json")
    monkeypatch.setenv("GLIMTA_PRIVATE_DIR", r"relative\ignored")
    assert PureWindowsPath(state_path()) == PureWindowsPath(windows_dirs.local_app_data / "Glimta" / "license.json")




@pytest.mark.linux_only(reason="POSIX permission bits: Windows decides who may open a file by its ACL "
                               "(the ACL counterpart is named in the test's docstring)")
def test_the_file_is_0600_on_create_and_after_a_rewrite():
    """Counterpart: test_the_licence_file_is_private_on_create_and_after_a_rewrite."""
    old = os.umask(0o000)  # the widest umask there is: nothing may leak through it
    try:
        path = save(activated_state())
        assert mode(path) == 0o600
        first = os.stat(path).st_ino
        save(activated_state("past_due"))
        assert mode(path) == 0o600
        assert os.stat(path).st_ino != first  # a new file, renamed over the old
    finally:
        os.umask(old)


def test_the_licence_file_is_private_on_create_and_after_a_rewrite(tmp_path, acl_grant):
    """The licence state holds the device token: only its owner may read it,
    when it is first written and after every rewrite, which is a new file
    renamed over the old one. Windows, under the per-test private root: the
    test's folder gives Users read on everything below it; the private
    folder save() creates does not inherit it, and the file names nobody
    else. Linux: 0600 under the widest umask."""
    if WINDOWS:
        acl_grant(tmp_path, winacl.USERS, "(OI)(CI)(RX)")
        path = save(activated_state())
        assert winacl.USERS in winacl.read_dacl(path.parent.parent).sids()  # the folder above IS wider
        winacl.assert_private_dir(path.parent)
        winacl.assert_private_file(path)
        first = os.stat(path).st_ino
        save(activated_state("past_due"))
        winacl.assert_private_file(path)
        assert os.stat(path).st_ino != first  # a new file, renamed over the old
        return
    old = os.umask(0o000)
    try:
        path = save(activated_state())
        assert mode(path) == 0o600
        first = os.stat(path).st_ino
        save(activated_state("past_due"))
        assert mode(path) == 0o600
        assert os.stat(path).st_ino != first
    finally:
        os.umask(old)


@pytest.mark.linux_only(reason="POSIX permission bits: Windows decides who may open a file by its ACL "
                               "(the ACL counterpart is named in the test's docstring)")
def test_a_leftover_temporary_file_does_not_lend_its_mode():
    """Counterpart: test_a_leftover_temporary_file_does_not_lend_its_access."""
    path = state_path()
    path.parent.mkdir(parents=True)
    leftover = path.with_name(path.name + ".tmp")
    leftover.write_text("half a write")
    leftover.chmod(0o644)
    save(activated_state())
    assert mode(path) == 0o600 and not leftover.exists()


def test_a_leftover_temporary_file_does_not_lend_its_access(acl_grant):
    """A licence write that crashed left its temporary file behind; the next
    save removes it rather than writing into it, so whoever it let in is not
    let into license.json. Windows: the leftover carries an explicit read
    entry for Everyone, license.json names nobody outside the owner set.
    Linux: a 0644 leftover, a 0600 file."""
    path = save(activated_state())  # the private folder, as Glimta makes it
    leftover = path.with_name(path.name + ".tmp")
    leftover.write_text("half a write")
    if WINDOWS:
        acl_grant(leftover, winacl.EVERYONE, "(R)")
        assert winacl.EVERYONE in winacl.read_dacl(leftover).sids()
    else:
        leftover.chmod(0o644)
    save(activated_state("past_due"))
    assert not leftover.exists()
    if WINDOWS:
        winacl.assert_private_file(path)
    else:
        assert mode(path) == 0o600


def test_the_write_is_atomic(monkeypatch):
    save(activated_state("active"))
    before = state_path().read_bytes()

    def crash(*args):
        raise OSError("power cut")

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(OSError):
        save(activated_state("inactive"))
    assert state_path().read_bytes() == before


def test_save_then_load_is_the_same_state():
    save(activated_state())
    loaded = load()
    assert loaded.problem is None and loaded.state == activated_state()
    on_disk = json.loads(state_path().read_text())
    assert on_disk["schema_version"] == 1
    assert set(on_disk) == {"schema_version", "device_id", "device_token", "device_label", "license", "fetched_at"}


def test_no_file_is_an_empty_state_without_a_problem():
    assert load() == license_state.LoadedState(LicenseState(), None)


@pytest.mark.parametrize("content, problem", [
    (b"{not json", "state_corrupt"),
    (b"\xff\xfe", "state_corrupt"),
    (b"[]", "state_corrupt"),
    (json.dumps({"schema_version": 1, "device_id": "not-a-uuid"}).encode(), "state_corrupt"),
    (json.dumps({"schema_version": 1, "device_id": DEVICE, "license": {"status": "gold"},
                 "fetched_at": NOW.isoformat(), "device_token": TOKEN}).encode(), "state_corrupt"),
    (json.dumps({"schema_version": 1, "device_id": DEVICE, "license": LICENSE}).encode(), "state_corrupt"),
    (json.dumps({"schema_version": 1, "device_id": DEVICE, "device_token": TOKEN,
                 "license": LICENSE, "fetched_at": "2026-09-30T12:00:00"}).encode(), "state_corrupt"),
    (json.dumps({"schema_version": 99, "device_id": DEVICE}).encode(), "state_schema_unknown"),
])
def test_a_file_that_makes_no_sense_is_no_state_with_a_reason(content, problem):
    state_path().parent.mkdir(parents=True)
    state_path().write_bytes(content)
    assert load() == license_state.LoadedState(LicenseState(), problem)


def test_an_unreadable_file_is_no_state_with_a_reason():
    state_path().mkdir(parents=True)  # a directory where the file should be
    assert load() == license_state.LoadedState(LicenseState(), "state_unreadable")


def test_clear_forgets_everything():
    save(activated_state())
    clear()
    assert not state_path().exists()
    clear()  # nothing there is not an error


def test_ensure_device_id_creates_once_and_saves():
    state = ensure_device_id(LicenseState())
    assert uuid.UUID(state.device_id).version == 4
    assert load().state.device_id == state.device_id
    assert ensure_device_id(state) is state


# --- tier and cache ------------------------------------------------------------


def test_the_checker_is_a_license_checker():
    assert isinstance(ActivatedLicense(LicenseState()), LicenseChecker)
    assert ActivatedLicense(activated_state()).to_dict() == {"tier": TIER_AI, "ai": True}


@pytest.mark.parametrize("status, tier", [
    ("active", TIER_AI), ("past_due", TIER_AI), ("inactive", TIER_COMMUNITY),
])
def test_tier_follows_the_stored_status(status, tier):
    assert ActivatedLicense(activated_state(status)).tier() == tier


def test_no_state_is_community():
    assert ActivatedLicense(LicenseState()).tier() == TIER_COMMUNITY
    assert ActivatedLicense(LicenseState(device_id=DEVICE)).tier() == TIER_COMMUNITY


@pytest.mark.parametrize("days, cache", [
    (0, "fresh"),
    (0.9, "fresh"),
    (1, "offline_ok"),
    (14.9, "offline_ok"),
    (15.0, "offline_ok"),
    (15.1, "expired"),
])
def test_cache_state_edges(days, cache):
    checker = ActivatedLicense(activated_state(fetched=NOW - timedelta(days=days)))
    assert checker.cache_state(NOW) == cache


def test_cache_boundary_is_the_contract_s_fifteen_days():
    assert CACHE_DAYS == 15
    just_over = ActivatedLicense(activated_state(fetched=NOW - timedelta(days=15, seconds=1)))
    assert just_over.cache_state(NOW) == "expired"


def test_tier_does_not_depend_on_the_cache_age():
    old = ActivatedLicense(activated_state("active", fetched=NOW - timedelta(days=40)))
    assert old.cache_state(NOW) == "expired" and old.tier() == TIER_AI


def test_never_fetched_and_a_future_stamp():
    assert ActivatedLicense(LicenseState(device_id=DEVICE)).cache_state(NOW) == "none"
    future = ActivatedLicense(activated_state(fetched=NOW + timedelta(hours=3)))
    assert future.cache_state(NOW) == "offline_ok"


# --- activate --------------------------------------------------------------------


def test_the_default_label_is_the_platform_name():
    """Contract section 2: the platform's name, never the host name. Spelled
    out here, not taken from the module."""
    assert DEVICE_LABELS == {"linux": "Linux device", "windows": "Windows device"}
    assert DEFAULT_DEVICE_LABEL == ("Windows device" if sys.platform == "win32" else "Linux device")
    assert DEFAULT_DEVICE_LABEL == DEVICE_LABELS[PLATFORM]


def test_activate_stores_token_and_licence_and_never_the_key(licence_server, client):
    licence_server.answer("POST", "/v1/activations", 200, body(device_token=TOKEN, license=LICENSE))
    outcome = activate(LicenseState(), client, KEY, None, NOW)
    assert outcome.error is None
    state = outcome.state
    assert state.device_token == TOKEN and state.license["status"] == "active"
    assert state.device_label == DEFAULT_DEVICE_LABEL and state.fetched_at == "2026-09-30T12:00:00+00:00"
    assert "server_version" not in state.license
    assert load().state == state
    raw = state_path().read_bytes()
    for spelling in (KEY, KEY.lower(), KEY.replace("-", ""), "license_key"):
        assert spelling.encode() not in raw
    sent = licence_server.last()["json"]
    assert sent == {"license_key": KEY, "device_id": state.device_id,
                    "device_label": DEFAULT_DEVICE_LABEL, "platform": PLATFORM}


def test_the_device_id_survives_failed_activations(licence_server, client):
    licence_server.answer("POST", "/v1/activations", 404, error("invalid_license_key"))
    first = activate(LicenseState(), client, KEY, "Desk", NOW)
    assert isinstance(first.error, ContractError) and first.error.code == "invalid_license_key"
    second = activate(load().state, client, KEY, "Desk", NOW)
    assert second.state.device_id == first.state.device_id
    sent = [r["json"]["device_id"] for r in licence_server.requests]
    assert sent == [first.state.device_id] * 2
    assert load().state.device_token is None


def test_activate_at_the_limit_returns_the_devices(licence_server, client):
    licence_server.answer("POST", "/v1/activations", 409,
                          error("device_limit_reached", activations=[RECORD, RECORD, RECORD]))
    outcome = activate(LicenseState(), client, KEY, None, NOW)
    assert outcome.error.code == "device_limit_reached"
    assert [a.device_id for a in outcome.activations] == [DEVICE] * 3
    assert outcome.state.device_token is None


def test_activate_offline_keeps_the_device_id_and_says_why():
    client = LicenseClient(base_url=f"http://127.0.0.1:{closed_port()}", timeout=2)
    outcome = activate(LicenseState(), client, KEY, None, NOW)
    assert isinstance(outcome.error, ServerUnreachable)
    assert load().state.device_id == outcome.state.device_id is not None


# --- refresh ---------------------------------------------------------------------


def test_refresh_saves_the_new_licence(licence_server, client):
    save(activated_state("active", fetched=NOW - timedelta(days=3)))
    licence_server.answer("GET", "/v1/license", 200, body(**{**LICENSE, "status": "past_due"}))
    outcome = refresh(load().state, client, NOW)
    assert outcome.error is None
    assert load().state.license["status"] == "past_due"
    assert load().state.fetched_at == "2026-09-30T12:00:00+00:00"
    seen = licence_server.last()
    assert seen["headers"]["authorization"] == f"Bearer {TOKEN}"
    assert KEY not in json.dumps(seen["headers"]) + seen["path"]


def test_refresh_unauthorized_forgets_the_token_and_keeps_the_device(licence_server, client):
    save(activated_state())
    licence_server.answer("GET", "/v1/license", 401, error("unauthorized"))
    outcome = refresh(load().state, client, NOW)
    assert outcome.error.code == "unauthorized"
    stored = load().state
    assert stored.device_token is None and stored.license is None and stored.fetched_at is None
    assert stored.device_id == DEVICE and stored.device_label == "Linux device"
    assert outcome.state == stored
    assert ActivatedLicense(stored).tier() == TIER_COMMUNITY


@pytest.mark.parametrize("failure", ["network", "server", "rate_limited"])
def test_refresh_failure_keeps_everything(licence_server, failure, monkeypatch):
    save(activated_state(fetched=NOW - timedelta(days=5)))
    before = state_path().read_bytes()
    if failure == "network":
        import socket

        def offline(*args, **kwargs):  # no resolver reachable: the usual offline case
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")

        monkeypatch.setattr(socket, "getaddrinfo", offline)
        client = LicenseClient(base_url="https://api.glimta.net", timeout=5)
        expected = NetworkUnavailable
    elif failure == "server":
        client = LicenseClient(base_url=f"http://127.0.0.1:{closed_port()}", timeout=2)
        expected = ServerUnreachable
    else:
        licence_server.answer("GET", "/v1/license", 429, error("rate_limited", retry_after_s=30))
        client = LicenseClient(base_url=licence_server.url, timeout=2)
        expected = ContractError
    outcome = refresh(load().state, client, NOW)
    assert isinstance(outcome.error, expected)
    assert state_path().read_bytes() == before
    assert outcome.state == load().state


def test_refresh_without_a_token_is_a_caller_error(client):
    with pytest.raises(ValueError):
        refresh(LicenseState(device_id=DEVICE), client, NOW)
