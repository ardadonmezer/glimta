"""The scanner package loads the neutral contract only.

Importing glimta.core.scanner - which every `import glimta.core.scanner.<x>`
does first - loads the Scanner base, the errors and the interface model.
The seventeen names the package exports are all still there under the same
names; seven of them - the iw scanners, their parsers, the choice of a
card - are loaded the first time they are asked for (a module-level
__getattr__), then kept.

Module lists are taken in a fresh interpreter (sys.executable -c, started
in this checkout), so a module another test imported earlier can neither
hide nor add one.

The privileged scan helper imports this package too (through the card
choice over an `iw dev` listing). Its module set is held here exactly: a
module that starts to load with it fails test_the_helper_loads_exactly_its_modules.

NEGATIVE CONTROL: put `from glimta.core.scanner.real import RealScanner`
back at the top of glimta/core/scanner/__init__.py and the fresh-interpreter
tests below fail, naming the modules it drags in.
"""

from __future__ import annotations

import ast
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "glimta.core.scanner"

#: The eighteen exported names, in __all__'s order, and the module each
#: comes from.
EXPORTS = {
    "AmbiguousInterface": "glimta.core.scanner.errors",
    "AmbiguousLinkInterface": "glimta.core.scanner.errors",
    "LinkInterfaceUnread": "glimta.core.scanner.errors",
    "FixtureInterfaceMismatch": "glimta.core.scanner.errors",
    "InterfaceError": "glimta.core.scanner.errors",
    "MockScanner": "glimta.core.scanner.mock",
    "NoInterfaceFound": "glimta.core.scanner.errors",
    "RealScanner": "glimta.core.scanner.real",
    "ScanFailed": "glimta.core.scanner.errors",
    "Scanner": "glimta.core.scanner.base",
    "ScannerError": "glimta.core.scanner.errors",
    "UnknownInterface": "glimta.core.scanner.errors",
    "WirelessInterface": "glimta.core.models.interface",
    "parse_iw_dev": "glimta.core.scanner.iface",
    "parse_scan": "glimta.core.scanner.iw_parser",
    "scannable": "glimta.core.scanner.selection",
    "select_interface": "glimta.core.scanner.selection",
    "select_link_interface": "glimta.core.scanner.selection",
}

#: The names loaded on first access; the other ten are loaded with the package.
LAZY = frozenset({"parse_iw_dev", "scannable", "select_interface", "select_link_interface",
                  "parse_scan", "MockScanner", "RealScanner"})

#: What the neutral contract must not load: the iw text and its parsers, the
#: iw scanners, NetworkManager's client, the radio state, the privileged
#: helper, the reader of the kernel's scan table and what turns it into
#: models, the element parser, and the polkit module.
NOT_WITH_THE_CONTRACT = frozenset({
    *(f"{PACKAGE}.{m}" for m in ("iface", "iw_parser", "link_parser", "phy_parser", "station_parser",
                                 "iwtext", "real", "mock", "nm", "radio", "helper", "nl80211", "bss", "heard")),
    "glimta.core.authorize",
    "glimta.core.elements",
})

#: What the privileged helper must not load: neither scanner, NetworkManager's
#: client, the iw text scanner and its parsers, the reader of the kernel's
#: scan table and what turns it into models, the element parser, the polkit
#: module.
NOT_WITH_THE_HELPER = frozenset({
    *(f"{PACKAGE}.{m}" for m in ("real", "mock", "nm", "iwtext", "iw_parser", "link_parser",
                                 "phy_parser", "station_parser", "nl80211", "bss", "heard")),
    "glimta.core.authorize",
    "glimta.core.elements",
})

#: Every glimta module `import glimta.core.scanner.helper` loads, exactly.
HELPER_MODULES = frozenset({
    "glimta",
    "glimta.core",
    "glimta.core.bounds",
    "glimta.core.models",
    "glimta.core.models.frequency",
    "glimta.core.models.interface",
    "glimta.core.models.link",
    "glimta.core.models.network",
    "glimta.core.models.phy",
    "glimta.core.models.station",
    "glimta.core.scanner",
    "glimta.core.scanner.base",
    "glimta.core.scanner.errors",
    "glimta.core.scanner.helper",
    "glimta.core.scanner.iface",
    "glimta.core.scanner.selection",
    "glimta.core.scanner.ssid",
})


def glimta_modules_after(statement: str) -> set[str]:
    """The glimta modules a fresh interpreter has loaded after `statement`,
    run in this checkout (the child says where it imported glimta from)."""
    code = (
        "import json, sys\n"
        f"{statement}\n"
        "import glimta\n"
        "print(json.dumps({'file': glimta.__file__,\n"
        "                  'modules': sorted(m for m in sys.modules\n"
        "                                    if m == 'glimta' or m.startswith('glimta.'))}))\n"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    answer = json.loads(done.stdout.strip().splitlines()[-1])
    assert Path(answer["file"]).resolve().parent == ROOT / "glimta", answer["file"]
    return set(answer["modules"])


@pytest.mark.parametrize("module", [PACKAGE, f"{PACKAGE}.base", f"{PACKAGE}.errors"])
def test_the_neutral_contract_loads_no_iw_module(module):
    loaded = glimta_modules_after(f"import {module}")
    assert module in loaded
    assert loaded & NOT_WITH_THE_CONTRACT == set()


def test_the_helper_loads_exactly_its_modules():
    loaded = glimta_modules_after(f"import {PACKAGE}.helper")
    assert loaded & NOT_WITH_THE_HELPER == set()
    assert loaded == HELPER_MODULES, (sorted(loaded - HELPER_MODULES), sorted(HELPER_MODULES - loaded))


@pytest.mark.parametrize("name", ["scannable", "select_interface", "select_link_interface"])
def test_the_choice_of_a_card_loads_no_parser_and_is_one_object(name):
    loaded = glimta_modules_after(f"from {PACKAGE} import {name}")
    assert f"{PACKAGE}.selection" in loaded
    assert loaded & NOT_WITH_THE_CONTRACT == set()
    old, new = (importlib.import_module(f"{PACKAGE}.{module}") for module in ("iface", "selection"))
    assert getattr(old, name) is getattr(new, name)


def test_a_lazy_name_is_loaded_on_first_access_and_then_kept():
    loaded = glimta_modules_after(
        f"import {PACKAGE} as p\n"
        f"assert '{PACKAGE}.real' not in sys.modules\n"
        "assert 'RealScanner' not in vars(p)\n"
        "first = p.RealScanner\n"
        f"assert '{PACKAGE}.real' in sys.modules\n"
        "assert vars(p)['RealScanner'] is first is p.RealScanner\n"
    )
    assert f"{PACKAGE}.real" in loaded


def test_all_is_the_seventeen_names_in_the_same_order():
    package = importlib.import_module(PACKAGE)
    assert package.__all__ == list(EXPORTS)
    assert set(package._LAZY) == LAZY
    assert LAZY < set(EXPORTS)


@pytest.mark.parametrize("name", list(EXPORTS))
def test_every_name_is_importable_from_the_package_and_is_its_home_modules_object(name):
    namespace: dict = {}
    exec(f"from {PACKAGE} import {name}", namespace)
    assert namespace[name] is getattr(importlib.import_module(EXPORTS[name]), name)


def test_import_star_gives_exactly_all():
    namespace: dict = {}
    exec(f"from {PACKAGE} import *", namespace)
    assert sorted(k for k in namespace if k != "__builtins__") == sorted(EXPORTS)


def test_an_unknown_name_is_an_attribute_error():
    package = importlib.import_module(PACKAGE)
    with pytest.raises(AttributeError, match="no_such_name"):
        package.no_such_name  # noqa: B018
    assert not hasattr(package, "NoSuchScanner")


def test_a_submodule_still_imports_through_the_package():
    namespace: dict = {}
    exec(f"from {PACKAGE} import iwtext, errors", namespace)
    assert namespace["iwtext"] is sys.modules[f"{PACKAGE}.iwtext"]
    assert namespace["errors"] is sys.modules[f"{PACKAGE}.errors"]
    loaded = glimta_modules_after(f"from {PACKAGE} import nm")
    assert f"{PACKAGE}.nm" in loaded


def test_dir_lists_every_exported_name():
    assert set(EXPORTS) <= set(dir(importlib.import_module(PACKAGE)))


def test_the_type_checker_sees_each_lazy_name_from_its_module():
    """The `if TYPE_CHECKING:` block imports exactly the lazy names, each
    from the module __getattr__ loads it from."""
    source = (ROOT / "glimta" / "core" / "scanner" / "__init__.py").read_text(encoding="utf-8")
    blocks = [node for node in ast.parse(source).body
              if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING"]
    assert len(blocks) == 1
    seen = {alias.name: node.module for node in blocks[0].body if isinstance(node, ast.ImportFrom)
            for alias in node.names}
    assert seen == {name: EXPORTS[name] for name in LAZY}
