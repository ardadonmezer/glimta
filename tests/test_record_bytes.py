"""The bytes of a written record are the same on every platform.

Every JSON record and samples.jsonl ends its lines with "\\n" only; a saved
scan CSV ends each row with exactly "\\r\\n" (RFC 4180,
glimta.core.export._LINE_ENDING) and nothing else. Text mode would write
"\\r\\n" for each "\\n" on Windows - a JSON record that differs from the one
Linux writes, and "\\r\\r\\n" in a CSV, which csv.reader reads as an empty row
after every row. So every writer names ``newline="\\n"``, and these tests
look at the bytes each writer puts on disk, through the product's own
functions, on both platforms alike.

The sweep at the end refuses a text-mode write in glimta/ that does not say
which newline it writes.

NEGATIVE CONTROLS: drop ``newline="\\n"`` from any of the writers and the
test of that writer fails on Windows (on Linux text mode already writes
"\\n", which is why the sweep exists: it fails on both).
"""

from __future__ import annotations

import ast
import csv
import io
import json
import re
from pathlib import Path

from glimta.core import intro
from glimta.core.models import Network, ScanResult
from glimta.core.recording import (
    SessionMeta,
    atomic_write_text,
    write_scan,
    write_session_meta,
)
from glimta.core.snapshots import (
    SnapshotMeta,
    create_area,
    create_site,
    write_snapshot_meta,
)
from glimta.core.walktests import (
    WalkSample,
    WalktestAreaMeta,
    WalktestMeta,
    append_walk_sample,
    write_walktest_area_meta,
    write_walktest_meta,
)

GLIMTA = Path(__file__).resolve().parents[1] / "glimta"

# Synthetic values only: a locally administered address, a made-up card name.
IFACE = "wlan-test0"


def _result() -> ScanResult:
    return ScanResult(
        networks=[
            Network(bssid="02:00:00:00:00:01", ssid="synthetic, one", band="5", channel=36,
                    signal_dbm=-47.0, station_count=0),
            Network(bssid="02:00:00:00:00:02", hidden=True),
        ],
        interface=IFACE,
        source=f"iw:{IFACE}",
        scanned_at="2026-01-02T03:04:05+00:00",
    )


def _lf_only(data: bytes) -> None:
    assert b"\r" not in data, data[:120]
    assert data.endswith(b"\n")


def _csv_rows_end_in_crlf(data: bytes) -> list[list[str]]:
    assert b"\r\r\n" not in data
    assert data.endswith(b"\r\n")
    # Every LF is the end of a CRLF, and every CR the start of one.
    assert data.count(b"\n") == data.count(b"\r\n") == data.count(b"\r")
    rows = list(csv.reader(io.StringIO(data.decode("utf-8"), newline="")))
    assert rows and all(rows), "csv.reader saw an empty row"
    return rows


# --- one test per writer ------------------------------------------------------


def test_a_scan_written_as_json_csv_and_anon_json(tmp_path):
    written = write_scan(tmp_path, 1, _result(), ["json", "csv", "anon-json"])
    by_name = {p.name: p.read_bytes() for p in written}
    assert set(by_name) == {"scan_01.json", "scan_01.csv", "scan_01.anon.json"}
    _lf_only(by_name["scan_01.json"])
    _lf_only(by_name["scan_01.anon.json"])
    rows = _csv_rows_end_in_crlf(by_name["scan_01.csv"])
    assert len(rows) == 3  # the header and the two networks
    assert by_name["scan_01.csv"].count(b"\r\n") == 3


def test_atomic_write_text_writes_the_text_as_it_is(tmp_path):
    """The CSV case: a text that already carries "\\r\\n" keeps exactly that."""
    atomic_write_text(tmp_path / "a.json", "{\n}\n")
    atomic_write_text(tmp_path / "b.csv", "x,y\r\n1,2\r\n")
    assert (tmp_path / "a.json").read_bytes() == b"{\n}\n"
    assert (tmp_path / "b.csv").read_bytes() == b"x,y\r\n1,2\r\n"


def test_session_meta(tmp_path):
    meta = SessionMeta(session_id="2026-01-02_03-04-05_5min", started_at="2026-01-02T03:04:05+00:00",
                       interval_minutes=5, formats=["json", "csv"], interface=IFACE)
    _lf_only(write_session_meta(tmp_path, meta).read_bytes())


def test_snapshot_meta(tmp_path):
    meta = SnapshotMeta(
        snapshot_id="2026-01-02_03-04-05", site_id="site", area_id="area", area_name="Area",
        started_at="2026-01-02T03:04:05+00:00", ended_at=None, status="running", abort_reason=None,
        planned_scans=11, warmup_scans=1, scan_count=0, formats=["json"], interface=IFACE,
        source_platform="linux", device_label=None,
    )
    _lf_only(write_snapshot_meta(tmp_path, meta).read_bytes())


def test_walktest_meta_and_area_meta(tmp_path):
    meta = WalktestMeta(
        walktest_id="2026-01-02_03-04-05", site_id="site", started_at="2026-01-02T03:04:05+00:00",
        ended_at=None, status="running", interface=IFACE, planned_areas=["area"], area_status={},
        capture_mode="single", duration_cap_s=600.0,
    )
    area = WalktestAreaMeta(
        area_id="area", area_name="Area", site_id="site", started_at="2026-01-02T03:04:05+00:00",
        ended_at=None, sample_count=0, ended_by=None, connection_segments=[],
    )
    _lf_only(write_walktest_meta(tmp_path, meta).read_bytes())
    _lf_only(write_walktest_area_meta(tmp_path, area).read_bytes())


def test_walk_samples_are_one_lf_per_line(tmp_path):
    for n in range(3):
        append_walk_sample(tmp_path, WalkSample(
            at_utc=f"2026-01-02T03:04:0{n}+00:00", connected=True, bssid="02:00:00:00:00:01",
            signal_dbm=-55.0, signal_avg_dbm=-58.0, tx_bitrate_mbps=433.3, rx_bitrate_mbps=866.7,
            tx_retries=10, tx_failed=1, beacon_loss=0, rx_bytes=1000, tx_bytes=500,
            associated_at_boottime_s=100.0,
        ))
    data = (tmp_path / "samples.jsonl").read_bytes()
    _lf_only(data)
    assert data.count(b"\n") == 3
    assert [json.loads(line)["at_utc"][-8:-6] for line in data.splitlines()] == ["00", "01", "02"]


def test_site_and_area_records(tmp_path):
    site = create_site("Synthetic Site", root=tmp_path)
    area = create_area(site.site_id, "Synthetic Area", root=tmp_path)
    _lf_only((tmp_path / site.site_id / "site.json").read_bytes())
    _lf_only((tmp_path / site.site_id / "areas" / area.area_id / "area.json").read_bytes())


def test_the_bytes_are_the_ones_linux_writes(tmp_path):
    """Fixed expected bytes, the same on every platform: the opening's
    record (written by atomic_write_text, the writer of scans, sites and
    areas) and a CSV-shaped text through the same writer."""
    assert intro.mark_seen("1.2.3", tmp_path / "intro.json") is True
    assert (tmp_path / "intro.json").read_bytes() == b'{\n  "seen_version": "1.2.3"\n}\n'
    atomic_write_text(tmp_path / "t.csv", 'a,b\r\n"x, y",2\r\n')
    assert (tmp_path / "t.csv").read_bytes() == b'a,b\r\n"x, y",2\r\n'


# --- no text-mode write without a newline ---------------------------------------

#: Text-mode writes that may go without newline=, and why. (file relative to
#: glimta/, the function the write is in.)
_ALLOWED = {
    # The polkit rule under /etc/polkit-1: written by the authorisation
    # helper, which runs only on Linux, where text mode writes "\n". Not a
    # record.
    ("core/authorize.py", "write_rule"),
}

_WRITE_MODE_CHARS = set("wax+")
#: What a file mode looks like - so that a literal first argument of some
#: other .open() (a URL, a path) is not read as one.
_MODE = re.compile(r"[rwxabt+]{1,4}")


def _mode_of(call: ast.Call, position: int):
    """The mode argument of an open-like call: positional ``position`` or
    ``mode=``. None when absent (read, the default); "?" when it is not a
    literal."""
    node = call.args[position] if len(call.args) > position else next(
        (k.value for k in call.keywords if k.arg == "mode"), None)
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return "?"


def text_writes_without_newline(source: str) -> list[tuple[int, str]]:
    """(line, enclosing function) of every text-mode write in ``source``
    that does not pass ``newline=``: ``<x>.write_text(...)``; ``open(...)``
    / ``io.open(...)`` / ``os.fdopen(...)`` whose mode writes (w, a, x or
    +) without "b", or is not a literal; ``<x>.open(...)`` (Path.open)
    whose literal mode writes. Let through: binary modes, reads, and an
    ``<x>.open(...)`` whose first argument is not a literal - that is
    another kind of open (an urllib opener's), not a file's."""
    found = []

    def visit(node, function: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Call) and not any(k.arg == "newline" for k in node.keywords):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
            writes = False
            if name == "write_text":
                writes = True
            elif name in ("open", "fdopen"):
                # builtin open / io.open / os.fdopen: the mode is the second
                # argument; Path.open: the first. os.open takes flags, not
                # a mode, and writes bytes: it reads as an <x>.open here.
                module = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) else None
                plain = isinstance(func, ast.Name) or (name, module) in (
                    ("open", "io"), ("open", "builtins"), ("fdopen", "os"))
                mode = _mode_of(node, 1 if plain else 0)
                if mode == "?":
                    writes = plain
                elif mode is not None and _MODE.fullmatch(mode):
                    writes = "b" not in mode and bool(_WRITE_MODE_CHARS & set(mode))
            if writes:
                found.append((node.lineno, function))
        for child in ast.iter_child_nodes(node):
            visit(child, function)

    visit(ast.parse(source), "<module>")
    return found


#: Must be refused.
_REFUSED = [
    'p.write_text(text, encoding="utf-8")\n',
    'with open(path, "a", encoding="utf-8") as fh:\n    pass\n',
    'with open(path, "w") as fh:\n    pass\n',
    'with open(path, mode="x", encoding="utf-8") as fh:\n    pass\n',
    'with io.open(path, "r+", encoding="utf-8") as fh:\n    pass\n',
    'with path.open("w", encoding="utf-8") as fh:\n    pass\n',
    'with path.open(mode="a") as fh:\n    pass\n',
    'f = os.fdopen(fd, "w")\n',
    'with open(path, how) as fh:\n    pass\n',
]

#: Must be let through: binary writes, reads, and writes that name a newline.
_LET_THROUGH = [
    'p.write_text(text, encoding="utf-8", newline="\\n")\n',
    'with open(path, "a", encoding="utf-8", newline="\\n") as fh:\n    pass\n',
    'p.write_bytes(data)\n',
    'with open(path, "wb") as fh:\n    pass\n',
    'with open(path, "rb", buffering=0) as fh:\n    pass\n',
    'with open(path, encoding="utf-8") as fh:\n    pass\n',
    'with path.open() as fh:\n    pass\n',
    'with path.open("rb") as fh:\n    pass\n',
    'fd = os.open(tmp, os.O_WRONLY | os.O_CREAT)\n',
    'fd = os.open("/tmp/a.json", os.O_WRONLY | os.O_CREAT)\n',
    'webbrowser.open("http://127.0.0.1:8765/")\n',
    'with opener.open(request, timeout=3) as reply:\n    pass\n',
]


def test_the_newline_sweep_sees_what_it_is_meant_to():
    for source in _REFUSED:
        assert [line for line, _ in text_writes_without_newline(source)] == [1], source
    for source in _LET_THROUGH:
        assert text_writes_without_newline(source) == [], source


def test_every_text_write_in_glimta_names_its_newline():
    checked, found, allowed_seen = 0, [], set()
    for path in sorted(GLIMTA.rglob("*.py")):
        rel = path.relative_to(GLIMTA).as_posix()
        checked += 1
        for line, function in text_writes_without_newline(path.read_text(encoding="utf-8")):
            if (rel, function) in _ALLOWED:
                allowed_seen.add((rel, function))
            else:
                found.append(f"glimta/{rel}:{line} ({function})")
    assert checked > 50, "the sweep found too few modules to mean anything"
    assert found == [], f'a text-mode write without newline= - write newline="\\n": {found}'
    assert allowed_seen == _ALLOWED, f"an allowed write is gone; drop it from _ALLOWED: {_ALLOWED - allowed_seen}"
