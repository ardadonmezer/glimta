"""The "Last heard" column of glimta-scan's table and its note on stderr about
a scan whose entries are mostly old."""

from __future__ import annotations

import json

import pytest

from glimta import cli, i18n
from glimta.core.models import ScanResult
from glimta.core.models.network import Network
from glimta.core.scanner.mock import MockScanner

NOTE = ("note: most of these networks were last heard more than 15 s before the scan was read; "
        "the card may not have scanned.")


@pytest.fixture(autouse=True)
def english():
    i18n.use("en")


def net(n: int, age_s: float | None, associated: bool = False) -> Network:
    return Network(bssid=f"02:00:00:00:00:{n:02x}", ssid=f"net-{n}", hidden=False, band="2.4", channel=1,
                   signal_dbm=-40.0 - n, age_s=age_s, associated=associated)


def run(monkeypatch, capsys, networks, *argv) -> tuple[str, list[str]]:
    """glimta-scan over a mock that heard `networks`: stdout, stderr's lines."""
    monkeypatch.setattr(MockScanner, "scan", lambda self, requested=None: ScanResult(
        networks=list(networks), interface="wlan0", source="mock:ages", scanned_at="2026-01-01T12:00:00+00:00"))
    assert cli.main(["--mock", "--lang", "en", *argv]) == 0
    out, err = capsys.readouterr()
    return out, err.splitlines()


@pytest.mark.parametrize("age_s, text", [
    (None, "-"), (0.0, "0 s"), (3.9, "3 s"), (59.999, "59 s"), (60.0, "1 min"), (3599.0, "59 min"),
])
def test_an_age_in_words(age_s, text):
    assert cli._age_text(age_s) == text


def test_the_table_ends_with_the_age_and_marks_no_entry():
    table = cli.render_table([net(1, 3.2), net(2, 45.0), net(3, 150.0), net(4, None)])
    header, _, *rows = table.splitlines()
    assert header.endswith("Generation  Last heard")
    at = header.index("Last heard")
    assert [row[at:] for row in rows] == ["3 s", "45 s", "2 min", "-"]


def test_a_mostly_old_scan_is_said_on_stderr_and_shown_whole(monkeypatch, capsys):
    networks = [net(1, 1.0), net(2, 45.0), net(3, 45.0), net(4, None), net(5, 90.0, associated=True)]
    out, err = run(monkeypatch, capsys, networks)
    assert err == [NOTE]
    assert NOTE not in out
    assert all(n.bssid in out for n in networks)


@pytest.mark.parametrize("networks", [
    [net(1, 1.0), net(2, 1.0), net(3, 45.0)],
    [net(1, 45.0), net(2, 45.0)],
    [net(1, 45.0), net(2, 45.0), net(3, 45.0, associated=True)],
    [net(1, None), net(2, None), net(3, None)],
], ids=["mostly young", "two", "two and the connected one", "unknown"])
def test_no_note_otherwise(monkeypatch, capsys, networks):
    assert run(monkeypatch, capsys, networks)[1] == []


def test_the_json_on_stdout_is_the_record_and_nothing_else(monkeypatch, capsys):
    networks = [net(n, 45.0) for n in range(1, 4)]
    out, err = run(monkeypatch, capsys, networks, "--json")
    assert json.loads(out)["networks"] == [n.to_dict() for n in networks]
    assert set(json.loads(out)) == {"schema_version", "scanned_at", "interface", "source", "source_platform", "networks"}
    assert err == [NOTE]  # like every other note about a scan
