"""Invented records for the package tests, written by the program's own
writers. Every name, address and time is made up; the addresses are locally
administered ones."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from glimta.core import snapshots, walktests
from glimta.core.models import Network, ScanResult
from glimta.core.recording import SessionMeta, SkippedTurn, scans_root, write_scan, write_session_meta

START = datetime(2026, 1, 10, 9, 0, 0, tzinfo=timezone.utc)
CARD = "wlp0demo"
SESSION = "2026-01-10_10-00-00_5min"
SNAPSHOT = "2026-01-10_10-00-00"
#: How long the invented machine had been running, in seconds.
UP = 81000.0


def address(number: int) -> str:
    return ":".join(f"{octet:02x}" for octet in (0x06, 0x5A, 0x4D, *number.to_bytes(3, "big")))


def at(seconds: float) -> str:
    return (START + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def networks(index: int, step: float) -> list[Network]:
    """The networks of scan `index`, each heard a little before it was read."""
    read = UP + index * step

    def heard(age: float) -> dict:
        return {"last_seen_boottime_s": round(read - age, 3), "age_s": age}

    security = dict(encrypted=True, group_cipher="CCMP-128", pairwise_ciphers=["CCMP-128"], wps=False,
                    rm_neighbor_report=True, bss_transition=True, ft=False)
    return [
        Network(bssid=address(0x11), ssid="example-home", freq_mhz=5180, band="5", channel=36, channel_source="ht",
                width_mhz=80, center_freq_mhz=5210, center_source="vht", signal_dbm=-52.0 - index % 3,
                security="WPA2/WPA3", mfp="capable", akm_suites=["PSK", "SAE"], generation=6,
                generation_basis={"ie": "he", "ignored": None}, station_count=3, channel_utilisation=41,
                vendor="Example Radio Works", vendor_basis="inferred-from-bssid", associated=True,
                **security, **heard(0.4)),
        Network(bssid=address(0x21), ssid="example-links", freq_mhz=6135, band="6", channel=37, channel_source="freq",
                width_mhz=160, center_freq_mhz=6185, center_source="he-6ghz-inferred", signal_dbm=-63.0,
                security="WPA3", mfp="required", akm_suites=["SAE"], generation=7,
                generation_basis={"ie": "eht", "ignored": None}, mld_address=address(0x20), mlo_link_id=2,
                mld_keys=("mld_address", "mlo_link_id"), not_applicable=("center_freq2_mhz",),
                **security, **heard(0.3)),
        Network(bssid=address(0x31), hidden=True, freq_mhz=5200, band="5", channel=40, channel_source="ht",
                signal_dbm=-70.0, **heard(0.9)),
        # a name that is not valid UTF-8, and no age
        Network(bssid=address(0x41), ssid="H\\xe4m", ssid_hex="48e46d", freq_mhz=2437, band="2.4", channel=6,
                channel_source="ds", signal_dbm=-66.0),
    ]


def scan(index: int, step: float) -> ScanResult:
    return ScanResult(networks=networks(index, step), interface=CARD, source=f"iw:{CARD}", scanned_at=at(index * step))


def session(name: str = SESSION, recorded: int = 6, **meta) -> Path:
    """A session of seven turns at five minutes; the fourth was skipped."""
    folder = scans_root() / name
    folder.mkdir(parents=True)
    turns = [turn for turn in range(7) if turn != 3][:recorded]
    for number, turn in enumerate(turns, 1):
        write_scan(folder, number, scan(turn, 300), ["json"])
    write_session_meta(folder, SessionMeta(**{
        "session_id": name, "started_at": at(0), "ended_at": at(1800), "interval_minutes": 5, "formats": ["json"],
        "interface": CARD, "planned_max": 7, "scan_count": recorded, "status": "completed",
        "skipped_turns": [SkippedTurn(4, at(900), "Another scan was running.", None, "scan_in_progress")], **meta}))
    return folder


def snapshot(site: str = "Sample Site", area: str = "Sample Area A", measured: int = 10, **meta) -> Path:
    """A snapshot of one warm-up scan and `measured` more."""
    site_id = snapshots.create_site(site).site_id
    area_id = snapshots.create_area(site_id, area).area_id
    folder = snapshots.create_snapshot_dir(site_id, area_id, datetime(2026, 1, 10, 10, 0, 0))
    for index in range(measured + 1):
        snapshots.write_snapshot_scan(folder, index, scan(index, 3), ["json"])
    snapshots.write_snapshot_meta(folder, snapshots.SnapshotMeta(**{
        "snapshot_id": folder.name, "site_id": site_id, "area_id": area_id, "area_name": area,
        "started_at": at(0), "ended_at": at(measured * 3), "status": "done", "abort_reason": None,
        "planned_scans": measured, "warmup_scans": 1, "scan_count": measured, "formats": ["json"],
        "interface": CARD, "source_platform": "linux", "device_label": "a device", **meta}))
    return folder


def ids(folder: Path) -> tuple[str, str, str]:
    """(site, area, snapshot) of a snapshot's folder."""
    return folder.parents[3].name, folder.parents[1].name, folder.name


# --- a walk-test --------------------------------------------------------------

#: How many seconds each area was walked, and the pause after it.
WALKED = (10, 8)
PAUSE = 20


def sample(second: float, begin: float = 0, **said) -> walktests.WalkSample:
    """One second of a walk. ``said`` changes what it says."""
    since = second - begin
    return walktests.WalkSample(**{
        "at_utc": (START + timedelta(seconds=second)).isoformat(timespec="milliseconds"), "connected": True,
        "bssid": address(0x11), "ssid": "example-home", "freq_mhz": 5180, "signal_dbm": -55.0 - since % 9,
        "signal_avg_dbm": -56.0, "tx_bitrate_mbps": 1200.9, "rx_bitrate_mbps": 960.7, "tx_mcs": 11, "rx_mcs": 9,
        "tx_retries": int(since) * 3, "tx_failed": 0, "beacon_loss": 0, "rx_bytes": 777000 + int(second),
        "tx_bytes": 888000 + int(second), "associated_at_boottime_s": UP + begin, **said})


def off(second: float, **said) -> walktests.WalkSample:
    return sample(second, **{**dict.fromkeys(
        ("bssid", "ssid", "freq_mhz", "signal_dbm", "signal_avg_dbm", "tx_bitrate_mbps", "rx_bitrate_mbps", "tx_mcs",
         "rx_mcs", "tx_retries", "tx_failed", "beacon_loss", "rx_bytes", "tx_bytes", "associated_at_boottime_s")),
        "connected": False, **said})


LINKS = dict(bssid=None, ssid="example-links", freq_mhz=None, mld_address=address(0x20),
             link_bssids=(address(0x21), address(0x22)), link_freqs_mhz=(6135, None))


def walks() -> list[list[walktests.WalkSample]]:
    """The samples of two areas: a drop and a new connection in the first, a
    roam, a connection of several links and a scan in the second."""
    first = [sample(s) for s in range(4)] + [off(4)] + [sample(s, 5) for s in range(5, 9)]
    first.append(sample(9, 5, tx_mcs=None, signal_dbm=None, rx_mark="approximate", retry_counter=41,
                        retry_counter_basis="card_phy_total"))
    start = WALKED[0] + PAUSE
    second = [sample(start + s, 5) for s in range(3)] + [
        sample(start + s, start + 3, bssid=address(0x51), ssid=None, hidden=True, freq_mhz=2437) for s in range(3, 5)]
    second += [off(start + 5, during_scan=True)] + [sample(start + s, start + 6, **LINKS) for s in range(6, 8)]
    return [first, second]


def walktest(site: str = "Sample Site", areas: tuple[str, ...] = ("Sample Area A", "Sample Area B", "Sample Area C"),
             samples=None, done: int = 2, **meta) -> Path:
    """A walk-test of the first ``done`` of its areas, each closed with a scan
    or, with ``capture_mode="snapshot"``, with a snapshot of three."""
    site_id = snapshots.create_site(site).site_id
    area_ids = [snapshots.create_area(site_id, area).area_id for area in areas]
    folder = walktests.create_walktest_dir(site_id, datetime(2026, 1, 10, 10, 0, 0))
    held = walktests.WalktestMeta(**{
        "walktest_id": folder.name, "site_id": site_id, "started_at": at(0), "ended_at": at(60), "status": "done",
        "interface": CARD, "planned_areas": area_ids, "area_status": {area: "done" for area in area_ids[:done]},
        "capture_mode": "single", "duration_cap_s": 1200.0, **meta})
    walktests.write_walktest_meta(folder, held)
    for number, walked in enumerate((samples or walks())[:done]):
        area_dir = walktests.create_walktest_area_dir(folder, area_ids[number])
        for one in walked:
            walktests.append_walk_sample(area_dir, one)
        begin = number * (WALKED[0] + PAUSE)
        end = begin + WALKED[number % len(WALKED)]
        snapshot_id = None
        if held.environment_scan and held.capture_mode == "single":
            walktests.write_walktest_scan(area_dir, 0, scan(end, 1), ["json"])
        elif held.environment_scan:
            closing = snapshots.create_snapshot_dir(site_id, area_ids[number], datetime(2026, 1, 10, 10, 1, number))
            for index in range(3):
                snapshots.write_snapshot_scan(closing, index, scan(end + 2 * index, 1), ["json"])
            snapshots.write_snapshot_meta(closing, snapshots.SnapshotMeta(
                snapshot_id=closing.name, site_id=site_id, area_id=area_ids[number], area_name=areas[number],
                started_at=at(end), ended_at=at(end + 5), status="done", abort_reason=None, planned_scans=3,
                warmup_scans=1, scan_count=2, formats=["json"], interface=CARD, source_platform="linux",
                device_label=None, origin={"kind": "walktest", "walktest_id": folder.name}))
            snapshot_id = closing.name
        walktests.write_walktest_area_meta(area_dir, walktests.WalktestAreaMeta(
            area_id=area_ids[number], area_name=areas[number], site_id=site_id, started_at=at(begin), ended_at=at(end),
            sample_count=len(walked), ended_by=("user", "ceiling")[number % 2],
            connection_segments=walktests.derive_connection_segments(walked), snapshot_id=snapshot_id))
    return folder


def walktest_ids(folder: Path) -> tuple[str, str]:
    """(site, walk-test) of a walk-test's folder."""
    return folder.parents[1].name, folder.name
