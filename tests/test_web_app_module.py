"""Importing glimta.web.app builds no application.

The web module offers create_app() and the services it is made of; an
entry point builds the application it serves itself, with the scanner it
chose. Importing the module builds none: no attribute named "app", no
attribute at all that holds an application object, and the iw scanner's
module is not loaded by the import.

Taken in a fresh interpreter (sys.executable -c, started in this checkout),
so a module another test imported earlier can neither hide nor add one.

NEGATIVE CONTROL: test_the_walk_finds_an_application_object runs the same
walk over a namespace that holds one, under a name other than "app".
"""

from __future__ import annotations

import inspect
import json
import subprocess
import sys
from pathlib import Path

from fastapi import FastAPI

ROOT = Path(__file__).resolve().parents[1]
#: The iw scanner's module: the scanner one platform registers.
IW_SCANNER = "glimta.core.scanner.real"


def application_objects(namespace):
    """The names in `namespace` whose value is an application object (a
    FastAPI application is a Starlette one). Run in the child as well."""
    from starlette.applications import Starlette

    return sorted(name for name, value in namespace.items() if isinstance(value, Starlette))


def _imported_web_app() -> dict:
    code = (
        "import json, sys\n"
        + inspect.getsource(application_objects)
        + "import glimta.web.app as module\n"
        "print(json.dumps({'file': module.__file__,\n"
        "                  'has_app': hasattr(module, 'app'),\n"
        "                  'applications': application_objects(vars(module)),\n"
        f"                  'iw_scanner_loaded': {IW_SCANNER!r} in sys.modules}}))\n"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    answer = json.loads(done.stdout.strip().splitlines()[-1])
    assert Path(answer["file"]).resolve() == ROOT / "glimta" / "web" / "app.py", answer["file"]
    return answer


def test_importing_the_web_module_builds_no_application():
    answer = _imported_web_app()
    assert answer["has_app"] is False
    assert answer["applications"] == []
    assert answer["iw_scanner_loaded"] is False


def test_the_walk_finds_an_application_object():
    assert application_objects({"synth_name": FastAPI(), "other": object(), "kind": FastAPI}) == ["synth_name"]
    assert application_objects({"other": object()}) == []
