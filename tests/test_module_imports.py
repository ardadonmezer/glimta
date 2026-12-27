"""Every module of the package imports on its own, on every platform.

One `import pwd` at the top of glimta/core/authorize.py once kept every front
end from loading on Windows: glimta/messages.py imported that module then,
and the CLI, the web app and its runners import messages. A Linux-only module
is fine; a Linux-only import that the shared modules reach is not. Each
module is imported in a fresh interpreter, so one that only works because
another was imported first is found as well.

NEGATIVE CONTROL: put the bare `import pwd` back in glimta/core/authorize.py
and, on Windows, this fails naming glimta.core.authorize and the modules that
import it: glimta.cli_authorize, glimta.core.scanner.real and
glimta.core.polkit_flow.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "glimta"

#: The modules that are not expected to import everywhere, each with why.
#: The GTK window needs the system's GTK and WebKit bindings (python3-gi),
#: which do not come from pip (CONTRIBUTING.md) and are not installed on a
#: machine that only runs the web command; nothing else in the package
#: imports glimta.desktop.main (tests/test_desktop.py loads it with a
#: stand-in gi). glimta.desktop.__main__ imports it and starts the window.
NOT_EVERYWHERE = {
    "glimta.desktop.main": "imports gi (GTK4 + WebKitGTK), a system package",
    "glimta.desktop.__main__": "imports glimta.desktop.main and runs the window",
}


def _modules() -> list[str]:
    found = []
    for path in sorted(PACKAGE.rglob("*.py")):
        parts = list(path.relative_to(ROOT).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        found.append(".".join(parts))
    return found


def test_the_excluded_modules_exist():
    """An exclusion that names nothing would hide a renamed module."""
    assert set(NOT_EVERYWHERE) <= set(_modules())


def test_every_module_imports_in_a_fresh_interpreter():
    modules = [m for m in _modules() if m not in NOT_EVERYWHERE]
    assert len(modules) > 50, modules   # the walk found the package
    failed = {}
    batch = max(4, os.cpu_count() or 4)
    for start in range(0, len(modules), batch):
        running = [
            (name, subprocess.Popen([sys.executable, "-c", f"import {name}"], cwd=ROOT,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True))
            for name in modules[start:start + batch]
        ]
        for name, proc in running:
            _out, err = proc.communicate(timeout=120)
            if proc.returncode != 0:
                lines = err.strip().splitlines()
                failed[name] = lines[-1] if lines else f"exit code {proc.returncode}"
    assert failed == {}, "\n".join(f"{name}: {why}" for name, why in sorted(failed.items()))
