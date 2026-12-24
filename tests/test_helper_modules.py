"""What the privileged scan helper loads.

The helper imports glimta.core.scanner, and that package loads both scanners
with it. Its module set is held here exactly, taken in a fresh interpreter
started in this checkout: a module that starts to load with it - the reader of
the kernel's scan table, the element parser - fails the test.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: Every glimta module `import glimta.core.scanner.helper` loads, exactly.
HELPER_MODULES = {
    "glimta",
    "glimta.core",
    "glimta.core.bounds",
    "glimta.core.mac",
    "glimta.core.models",
    "glimta.core.models.frequency",
    "glimta.core.models.link",
    "glimta.core.models.network",
    "glimta.core.scanner",
    "glimta.core.scanner.base",
    "glimta.core.scanner.errors",
    "glimta.core.scanner.generation",
    "glimta.core.scanner.helper",
    "glimta.core.scanner.iface",
    "glimta.core.scanner.iw_parser",
    "glimta.core.scanner.link_parser",
    "glimta.core.scanner.mock",
    "glimta.core.scanner.numbers",
    "glimta.core.scanner.phy_parser",
    "glimta.core.scanner.radio",
    "glimta.core.scanner.real",
    "glimta.core.scanner.ssid",
    "glimta.core.scanner.suites",
    "glimta.core.vendor",
}


def test_the_helper_loads_exactly_its_modules():
    code = ("import json, sys, glimta.core.scanner.helper, glimta\n"
            "print(json.dumps([glimta.__file__, sorted(m for m in sys.modules\n"
            "                  if m == 'glimta' or m.startswith('glimta.'))]))\n")
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    where, loaded = json.loads(done.stdout.strip().splitlines()[-1])
    assert Path(where).resolve().parent == ROOT / "glimta", where
    assert set(loaded) == HELPER_MODULES
