#!/usr/bin/env bash
# The README's screenshots, reproducibly: docs/images/live.png, walktest.png
# and snapshot.png.
#
#   tools/screenshots.sh
#
# What it does: starts `glimta --mock --no-browser` on a free loopback port
# with a scratch home (nothing of this machine's recordings is read or
# written, no licence server is reached), writes a fictional site - "Home"
# with the areas "Kitchen" and "Living room", one snapshot per area and one
# walk-test - with the test suite's own writers, and captures three pages
# with the headless browser's --screenshot: a fixed window per page (1400
# CSS pixels wide, as high as that page's content), device scale factor 2,
# a fixed time zone and English. The walk-test and snapshot pages are
# captured twice each, at two virtual-time budgets, and the two files must
# be byte-identical: that is what says the page had settled - the opening
# the first page of a server plays, the header's logo, a chart drawn after
# its data arrives. The live page is captured last and once: it shows this
# computer's clock (the scan time, the link sample time, the last sixty
# seconds of signal), so two captures of it never match, and by then the
# server's first page, the one with the opening, has been served and
# checked. Then the server is stopped and the scratch removed.
#
# Nothing on a page names this machine. HOME is the scratch home and the XDG
# homes sit under it, so a data path reads as the default user path
# (~/.local/share/glimta/...). The mock recordings are copied into the scratch
# under neutral names (demo-scan.txt, demo-link.txt) and read from there by
# relative name, with every network name rewritten to an English made-up one;
# the site, the areas and the networks of the written records are English
# made-up names too. The MOCK badge stays: the README says the screenshots use
# demo data.
#
# The browser's full-page capture is not used on purpose: it stitches the
# page from parts and left a line across it. --screenshot takes the viewport
# at the window size, so the window is sized for the content to fit.
#
# Needs: the project installed into .venv (`pip install -e '.[dev]'`), and one
# of the browsers tests/browser_run.py knows on PATH. An image over the size
# limit is downscaled with Pillow from the system python3 when that is
# installed - a 256-colour palette first, which keeps the pixels, then a
# smaller image; otherwise it is kept as captured, and this script says so.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/docs/images"
PY="$ROOT/.venv/bin/python"
GLIMTA="$ROOT/.venv/bin/glimta"
WIDTH=1400               # CSS pixels; the PNG is SCALE times the window
HEIGHT_LIVE=1998         # the header, the auto-scan and connection panels, the band charts, the networks table
HEIGHT_WALKTEST=960      # a finished walk-test: the signal chart and the areas
HEIGHT_SNAPSHOT=620      # an area's merged table and its sources
SCALE=2
BUDGET_FIRST=12000       # virtual-time budgets, ms: the two captures of a page
BUDGET_SECOND=24000
LIMIT_KB=300             # an image over this is reduced (see fit)

for tool in "$PY" "$GLIMTA"; do
  [ -x "$tool" ] || { echo "screenshots: $tool is missing - install the project into .venv first" >&2; exit 2; }
done

# The same browser detection as tests/browser_run.py: the first on PATH.
browser=""
for name in chromium chromium-browser google-chrome google-chrome-stable microsoft-edge; do
  if command -v "$name" >/dev/null 2>&1; then
    browser=$(command -v "$name")
    break
  fi
done
[ -n "$browser" ] || { echo "screenshots: no headless browser found (chromium, chrome or edge)" >&2; exit 2; }

# A short path on purpose: the browser puts a Unix socket under its profile
# and temp directory, and a long path exceeds the socket name limit.
SCRATCH=$(mktemp -d /tmp/glimta-shots.XXXXXX)
server_pid=""
cleanup() {
  if [ -n "$server_pid" ] && kill -0 "$server_pid" 2>/dev/null; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

# HOME is the scratch home, so the page's "Saved to" lines read ~/.local/share/...
export HOME="$SCRATCH/home"
unset GLIMTA_REQUIRE_OWN_DIRS    # the default places of this scratch home are the ones wanted here
export XDG_DATA_HOME="$HOME/.local/share" XDG_CONFIG_HOME="$HOME/.config"
export XDG_CACHE_HOME="$HOME/.cache" XDG_STATE_HOME="$HOME/.local/state"
export GLIMTA_SERVER_URL=http://127.0.0.1:9    # refuses at once: no licence server is reached
export TZ=Europe/Stockholm                      # the suite's browser zone: the times on the pages are stable
export TMPDIR="$SCRATCH/tmp"                    # the browser's temp files go with the scratch
DEMO="$SCRATCH/demo"                            # the recordings the server reads, by relative name
mkdir -p "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME" "$TMPDIR" "$DEMO" "$OUT"

# The mock's default scan and link recordings (package data in
# glimta/core/scanner/mock_fixtures/), copied under neutral names with every
# network name replaced by an English made-up one (a hidden network stays
# hidden). The mapping is fixed, so the pages come out the same every time.
"$PY" - "$ROOT/glimta/core/scanner/mock_fixtures" "$DEMO" <<'EOF'
import sys
from pathlib import Path

NETWORK_NAMES = {
    "bvj": "Home WiFi",
    "HauMfqt": "Apartment 4B",
    "JnlqeItwt-786A": "Coffee Shop",
    "#Eephi-58E9D0": "Broadband Router",
}
fixtures, demo = Path(sys.argv[1]), Path(sys.argv[2])
for source, name in (("ax56-scan-2.4-5ghz-boottime.txt", "demo-scan.txt"),
                     ("ax56-link-ht-2.4ghz.txt", "demo-link.txt")):
    out = []
    for line in (fixtures / source).read_text(encoding="utf-8").splitlines():
        head, sep, value = line.partition("SSID: ")
        if sep and not head.strip():
            line = head + sep + NETWORK_NAMES.get(value, value)
        out.append(line)
    text = "\n".join(out) + "\n"
    for original in NETWORK_NAMES:
        assert f"SSID: {original}\n" not in text, (name, original)
    (demo / name).write_text(text, encoding="utf-8")
EOF

# The fictional site, through the suite's writers (tests/test_hedy_attach.py):
# fixed dates, synthetic networks. The suite's walk-test names its areas
# "(copy)" and takes no closing scan, so the areas get their names and one
# surroundings scan each here. The ids come back for the page routes.
read -r site kitchen living walktest < <(PYTHONPATH="$ROOT/tests" "$PY" - <<'EOF'
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from glimta.core.snapshots import create_area, create_site
from glimta.core.xdg import data_home
from glimta.core.walktests import read_walktest_area_meta, walktest_path, write_walktest_area_meta, write_walktest_scan
from test_hedy_attach import HOME_AP, NEIGHBOUR_AP, _net, _scan, write_snapshot, write_walktest

site = create_site("Home").site_id
areas = {create_area(site, name).area_id: name for name in ("Kitchen", "Living room")}
for area_id in areas:
    write_snapshot(site, area_id)
walktest = write_walktest(site, list(areas))
folder = walktest_path(site, walktest)
for n, (area_id, name) in enumerate(areas.items()):
    area_dir = folder / area_id
    write_walktest_area_meta(area_dir, replace(read_walktest_area_meta(area_dir), area_name=name))
    closing = datetime(2026, 9, 29, 12, 0, 40, tzinfo=timezone.utc) + timedelta(minutes=2 * n)
    write_walktest_scan(area_dir, 0, _scan(closing, [_net(HOME_AP, "Home WiFi", -58.0 - 3 * n),
                                                     _net(NEIGHBOUR_AP, "Neighbour 5G", -70.0)]), ["json"])

# The suite's writers name their networks in its own language; the names on
# the pages are these, by a fixed mapping over the written records.
RENAMED = {"Ev Agi": "Home WiFi", "Komsu 5G": "Neighbour 5G", "WARMUP-ONLY": "Guest Network"}
for path in data_home().rglob("*"):
    if path.is_file():
        text = path.read_text(encoding="utf-8")
        renamed = text
        for old, new in RENAMED.items():
            renamed = renamed.replace(old, new)
        if renamed != text:
            path.write_text(renamed, encoding="utf-8")
print(site, *areas, walktest)
EOF
)

# A free loopback port that is not the default one, so a server a person has
# running on 8765 is neither reached nor mistaken for this one.
port=8765
while [ "$port" = 8765 ]; do
  port=$("$PY" -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])')
done
base="http://127.0.0.1:$port"

# From the demo folder, by relative name: the page shows "mock:demo-link.txt",
# not a path on this machine.
(cd "$DEMO" && exec "$GLIMTA" --mock --fixture demo-scan.txt --link-fixture demo-link.txt \
  --no-browser --lang en --port "$port") >"$SCRATCH/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 60); do
  if "$PY" -c "import urllib.request, sys; urllib.request.urlopen('$base/api/scan', timeout=2)" 2>/dev/null; then
    break
  fi
  kill -0 "$server_pid" 2>/dev/null || { echo "screenshots: the server did not start:" >&2; cat "$SCRATCH/server.log" >&2; exit 1; }
  sleep 0.5
done
"$PY" -c "import urllib.request; urllib.request.urlopen('$base/api/scan', timeout=5)" \
  || { echo "screenshots: the server is not answering on $base" >&2; cat "$SCRATCH/server.log" >&2; exit 1; }

shoot() {  # url, output file, window height, virtual-time budget
  local profile="$SCRATCH/profile-$$-$RANDOM"
  "$browser" --headless --no-sandbox --disable-gpu --hide-scrollbars --lang=en \
    "--window-size=$WIDTH,$3" "--force-device-scale-factor=$SCALE" \
    "--user-data-dir=$profile" "--virtual-time-budget=$4" "--screenshot=$2" "$1" \
    >"$SCRATCH/browser.log" 2>&1 || { echo "screenshots: the browser failed on $1:" >&2; cat "$SCRATCH/browser.log" >&2; exit 1; }
  rm -rf "$profile"
  [ -s "$2" ] || { echo "screenshots: no image was written for $1" >&2; exit 1; }
}

fit() {  # image: a lossless re-encode, then a 256-colour palette and downscaling while over the limit - if Pillow is there
  local kb
  # The browser's PNG is re-encoded without changing a pixel (a smaller file,
  # and the same bytes every run). The export gate reads a PNG's compressed
  # bytes as text, and a short recorded value can turn up in them by chance;
  # it did in the browser's own encoding of the snapshot page.
  if python3 -c 'import PIL' 2>/dev/null; then
    python3 - "$1" <<'EOF'
import sys
from PIL import Image

image = Image.open(sys.argv[1])
image.load()
image.save(sys.argv[1], optimize=True)
EOF
  fi
  kb=$(( $(stat -c %s "$1") / 1024 ))
  if [ "$kb" -le "$LIMIT_KB" ]; then
    return
  fi
  if ! python3 -c 'import PIL' 2>/dev/null; then
    echo "screenshots: $(basename "$1") is ${kb} KB, over ${LIMIT_KB} KB, and Pillow is not installed for python3: kept as captured" >&2
    return
  fi
  python3 - "$1" "$LIMIT_KB" <<'EOF'
import sys
from pathlib import Path
from PIL import Image

path, limit = Path(sys.argv[1]), int(sys.argv[2]) * 1024
image = Image.open(path)
image.load()
width, height = image.size
# The pages are a dark, flat theme: 256 colours keep every pixel where it
# is and cut the file to under half, where a downscale of the same file
# would blur the text and, at three quarters, even grow it. Then smaller.
for factor in (1.0, 0.75, 0.5):
    scaled = image if factor == 1.0 else image.resize((round(width * factor), round(height * factor)), Image.LANCZOS)
    scaled.convert("RGB").quantize(256, method=Image.MEDIANCUT).save(path, optimize=True)
    if path.stat().st_size <= limit:
        break
print(f"screenshots: {path.name} saved with 256 colours at {scaled.size[0]}x{scaled.size[1]} ({path.stat().st_size // 1024} KB)")
EOF
}

capture() {  # name, url, window height: twice, and the two must match
  local first="$SCRATCH/$1-first.png" second="$SCRATCH/$1-second.png"
  shoot "$2" "$first" "$3" "$BUDGET_FIRST"
  shoot "$2" "$second" "$3" "$BUDGET_SECOND"
  cmp -s "$first" "$second" || {
    echo "screenshots: $1 differs between the two time budgets - the page had not settled, nothing written" >&2
    exit 1
  }
  finish "$1" "$second"
}

finish() {  # name, captured file
  mv "$2" "$OUT/$1.png"
  fit "$OUT/$1.png"
  echo "screenshots: $OUT/$1.png ($(( $(stat -c %s "$OUT/$1.png") / 1024 )) KB)"
}

capture walktest "$base/walktests#/walktests/$site/$walktest" "$HEIGHT_WALKTEST"
capture snapshot "$base/snapshots#/snapshots/$site/$kitchen" "$HEIGHT_SNAPSHOT"
# Last and once: the live page carries the clock (see the top of this file).
shoot "$base/" "$SCRATCH/live.png" "$HEIGHT_LIVE" "$BUDGET_SECOND"
finish live "$SCRATCH/live.png"
