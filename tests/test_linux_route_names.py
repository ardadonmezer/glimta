"""The route names are the Linux scanner's, not the neutral contract's.

glimta/core/scanner/base.py holds ScanRoute as a plain record of its five
fields and NO_ROUTE, and names no route: the names ("nm", "pkexec", "sudo",
"direct", and the setting "auto"), the two that ask on every scan, and the
derivation of `authorisation` and `can_grant` from a name live in
glimta/core/scanner/real.py (ROUTES, _PER_SCAN, route_of). Here: every
route the Linux scanner builds is the value it always was, written out
field by field; the fixed routes are still the same objects every time;
the mock's route is the record it always was; and base.py names none of
the route or setting names outside its docstrings.

NEGATIVE CONTROL: put `ROUTES = ("nm", "pkexec", "sudo", "direct")` back in
base.py and test_the_base_module_names_no_route fails naming the line.
"""

from __future__ import annotations

import ast
import dataclasses
from pathlib import Path

import pytest

from glimta.core.scanner import base, real
from glimta.core.scanner.base import NO_ROUTE, ScanRoute
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import RealScanner
from test_nm_route import IFACE, FakeSystem

BASE = Path(base.__file__)
#: The route and setting names of the Linux scanner.
NAMES = ("nm", "pkexec", "sudo", "direct", "auto")

#: What each name derives, as it always did: (authorisation, can_grant).
DERIVED = {
    "nm": ("none", False),
    "pkexec": ("per_scan", True),
    "sudo": ("per_scan", False),
    "direct": ("none", False),
    None: ("none", False),
    "synth_route": ("none", False),
}


@pytest.mark.parametrize("blocked_by", [None, "synth_blocked"])
@pytest.mark.parametrize("reason", [None, "synth_reason"])
@pytest.mark.parametrize("route", list(DERIVED))
def test_every_route_is_the_value_it_was(route, reason, blocked_by):
    authorisation, can_grant = DERIVED[route]
    built = real.route_of(route, reason, blocked_by=blocked_by)
    assert type(built) is ScanRoute
    assert dataclasses.astuple(built) == (route, reason, authorisation, can_grant, blocked_by, False)
    assert built == ScanRoute(route, reason, authorisation, can_grant, blocked_by)


def test_the_names_and_the_per_scan_pair_are_the_scanners():
    assert real.ROUTES == ("nm", "pkexec", "sudo", "direct")
    assert real._PER_SCAN == ("pkexec", "sudo")


def test_the_fixed_routes_are_the_values_they_were():
    assert real._FIXED_ROUTES == {
        "pkexec": ScanRoute("pkexec", None, "per_scan", True, None),
        "sudo": ScanRoute("sudo", None, "per_scan", False, None),
        "direct": ScanRoute("direct", None, "none", False, None),
    }
    assert real._DIRECT_NEEDS_ROOT == ScanRoute("direct", None, "none", False, "needs_root")


def _scanner(scan_via, root):
    return RealScanner(runner=FakeSystem(), scan_via=scan_via, exists=lambda _p: True, iw_path="iw",
                       sysfs_net="/nonexistent/glimta-sysfs", process_triple=lambda: "4242,123456,1000",
                       running_as_root=lambda: root)


@pytest.mark.parametrize("card", [IFACE, None])
@pytest.mark.parametrize("scan_via", ["pkexec", "sudo"])
def test_a_fixed_route_is_the_same_object_every_time(scan_via, card):
    scanner = _scanner(scan_via, False)
    first, second = scanner.probe_route(card), scanner.probe_route(card)
    assert first is second is real._FIXED_ROUTES[scan_via]


@pytest.mark.parametrize("card", [IFACE, None])
def test_the_direct_route_is_one_of_its_two_objects(card):
    assert _scanner("direct", True).probe_route(card) is real._FIXED_ROUTES["direct"]
    assert _scanner("direct", False).probe_route(card) is real._DIRECT_NEEDS_ROOT


def test_the_mocks_route_is_the_record_it_was():
    scanner = MockScanner()
    scanner.raw_scan(None)
    assert scanner.last_route == ScanRoute(None, None, "none", False, None) == NO_ROUTE
    assert dataclasses.astuple(scanner.last_route) == (None, None, "none", False, None, False)


def test_scan_route_is_a_plain_record_of_six_fields():
    assert [f.name for f in dataclasses.fields(ScanRoute)] == \
        ["route", "reason", "authorisation", "can_grant", "blocked_by", "remembered"]
    assert not hasattr(ScanRoute, "of")
    assert dataclasses.astuple(NO_ROUTE) == (None, None, "none", False, None, False)
    assert not hasattr(base, "ROUTES") and not hasattr(base, "_PER_SCAN")


def _docstrings(tree: ast.AST) -> set[int]:
    """The ids of the string constants that are docstrings."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                found.add(id(body[0].value))
    return found


def named_routes(source: str) -> list[str]:
    """Each string constant of `source`, docstrings left out, that is one of
    the route or setting names, or holds one as a word: "line: value"."""
    tree = ast.parse(source)
    skip = _docstrings(tree)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
            words = set(node.value.replace('"', " ").replace("'", " ").split())
            if node.value in NAMES or words & set(NAMES):
                found.append(f"{node.lineno}: {node.value!r}")
    return sorted(found)


def test_the_base_module_names_no_route():
    assert named_routes(BASE.read_text(encoding="utf-8")) == []


def test_the_route_check_sees_a_name():
    """Negative controls: a tuple of names, a comparison, a name inside a
    longer string - and a docstring that names one is left alone."""
    assert named_routes('ROUTES = ("nm", "pkexec")\n') == ["1: 'nm'", "1: 'pkexec'"]
    assert named_routes('def f(r):\n    """Says "direct"."""\n    return r == "sudo"\n') == ["3: 'sudo'"]
    assert named_routes('X = "goes through auto here"\n') == ["1: 'goes through auto here'"]
    assert named_routes('"""On Linux: "nm", "pkexec"."""\n') == []
