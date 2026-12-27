"""Sweeps over the suite's own source, for the rules tests/conftest.py
cannot enforce from the inside.

1. A test of a feature that does not exist on Windows carries
   @pytest.mark.linux_only(reason=...), and the reason names the feature:
   it is what -rs prints there, and an empty one says nothing about why a
   test did not run. (conftest.py also refuses such a mark at collection,
   but only in the files a run collects.) A test of a feature that exists
   only on Windows carries @pytest.mark.windows_only(reason=...), the same
   way.
2. No other skip is about the platform: a skipif whose condition, or a skip
   inside an ``if`` whose test, reads the suite's WINDOWS constant,
   sys.platform, os.name or platform.system, or this client's own platform
   value (PLATFORM and client_platform of glimta.core.platform, PLATFORM of
   glimta.core.license_client) - also through a module imported under
   another name, or a value imported by name under any name, or a
   module-level name assigned from one of them, whatever it is called
   (_WINDOWS, IS_WIN) - is refused. So the two marks are
   the whole list of what a platform does not run, and -rs shows each by its
   feature. Skips about something missing on the machine - a tool, a
   browser, IPv6, root - are not about the platform and are not touched.
3. A test that fakes a home directory uses the fake_home fixture, which sets
   HOME and USERPROFILE together. One that set HOME alone wrote into the
   runner's profile on Windows (conftest.py, _real_locations).

NEGATIVE CONTROLS: a test file under tests/ with a bare
`@pytest.mark.linux_only` or `@pytest.mark.windows_only`, with
`@pytest.mark.skipif(sys.platform != "win32", reason=...)`, or with
`monkeypatch.setenv("HOME", ...)`, makes the matching test below fail,
naming the file and line.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def _sources():
    for path in sorted(TESTS.rglob("*.py")):
        yield path, path.read_text(encoding="utf-8")


def _is_mark(node, name: str) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == name
            and isinstance(node.value, ast.Attribute) and node.value.attr == "mark")


def _reason(call: ast.Call) -> str:
    for keyword in call.keywords:
        if keyword.arg == "reason":
            value = keyword.value
            break
    else:
        value = call.args[0] if call.args else None
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value.strip()
    return ""


def _marks_without_reason(name: str) -> tuple[int, list[str]]:
    """(how many uses of @pytest.mark.<name> the suite has, those without a
    reason as file:line)."""
    bare, uses = [], 0
    for path, text in _sources():
        tree = ast.parse(text, filename=str(path))
        called = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _is_mark(node.func, name):
                called.add(id(node.func))
                uses += 1
                if not _reason(node):
                    bare.append(f"{path.relative_to(TESTS)}:{node.lineno}")
        for node in ast.walk(tree):
            if _is_mark(node, name) and id(node) not in called:
                uses += 1
                bare.append(f"{path.relative_to(TESTS)}:{node.lineno}")
    return uses, bare


def test_every_linux_only_mark_names_the_feature():
    uses, bare = _marks_without_reason("linux_only")
    assert uses > 0      # the sweep sees the marks that exist
    assert bare == [], f"linux_only without a reason naming the feature: {bare}"


def test_every_windows_only_mark_names_the_feature():
    uses, bare = _marks_without_reason("windows_only")
    assert uses > 0      # the sweep sees the marks that exist
    assert bare == [], f"windows_only without a reason naming the feature: {bare}"


# --- no platform skip written by hand ----------------------------------------

#: (module, attribute) pairs that read the platform: the standard library's,
#: and this client's own platform value - glimta.core.platform's PLATFORM and
#: client_platform, and PLATFORM as glimta.core.license_client re-exports it.
_PLATFORM_ATTRIBUTES = {("sys", "platform"), ("os", "name"), ("platform", "system"),
                        ("glimta.core.platform", "PLATFORM"), ("glimta.core.platform", "client_platform"),
                        ("glimta.core.license_client", "PLATFORM")}
#: Names that are the platform: the suite's own constant WINDOWS, and
#: glimta.core.dirs.is_windows. A module's own constant under another name
#: is found by module_platform_names.
_PLATFORM_NAMES = {"WINDOWS", "is_windows"}
#: The same, spelled inside a string condition: skipif("sys.platform ...").
_PLATFORM_TEXT = re.compile(r"\b(sys\.platform|os\.name|platform\.system|WINDOWS|is_windows)\b")


def module_imports(tree: ast.Module) -> dict[str, str]:
    """Local name -> the dotted path it is bound to, from every import in
    ``tree``: ``import sys as _s`` binds _s to sys, ``import glimta.core.platform``
    binds glimta to glimta, ``from glimta.core import platform as P`` binds P
    to glimta.core.platform. ``from M import n`` binds n to M.n whether n is a
    module or a value; a value's path is simply never asked for."""
    bound: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    bound[alias.asname] = alias.name
                else:
                    head = alias.name.split(".")[0]
                    bound[head] = head
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                bound[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return bound


def _dotted(node) -> str | None:
    """``a.b.c`` for a chain of attributes on a name, else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return None if inner is None else f"{inner}.{node.attr}"
    return None


def _module_path(dotted: str, imports: dict[str, str]) -> str:
    """``dotted`` with its first name replaced by what that name is bound to."""
    head, _, rest = dotted.partition(".")
    full = imports.get(head, head)
    return f"{full}.{rest}" if rest else full


def _about_platform(node, names: frozenset[str] = frozenset(), imports: dict[str, str] | None = None) -> bool:
    """Does ``node`` read the platform - directly, through a module imported
    under another name (``imports``, from module_imports), or through one of
    ``names`` (the module's own platform constants)?"""
    platform_names = _PLATFORM_NAMES | names
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in platform_names:
            return True
        if isinstance(sub, ast.Attribute):
            if sub.attr in platform_names:
                return True
            where = _dotted(sub.value)
            if where is not None and ((where, sub.attr) in _PLATFORM_ATTRIBUTES
                                      or (_module_path(where, imports or {}), sub.attr) in _PLATFORM_ATTRIBUTES):
                return True
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and _PLATFORM_TEXT.search(sub.value):
            return True
    return False


def _skip_kind(call: ast.Call) -> str | None:
    """"skipif" for a conditional skip (pytest.mark.skipif, unittest's
    skipIf), "skip" for an unconditional one (pytest.skip, pytest.mark.skip,
    unittest's skip), else None."""
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
    if name in ("skipif", "skipIf"):
        return "skipif"
    if name == "skip":
        return "skip"
    return None


def module_platform_names(tree: ast.Module) -> frozenset[str]:
    """The names a module assigns, at its top level, from the platform -
    ``_WINDOWS = sys.platform == "win32"``, ``IS_WIN = os.name == "nt"``,
    whatever they are called - and the names assigned from those in turn,
    or imported under another name (``from conftest import WINDOWS as
    ON_WIN``). Also every name an import binds to the platform itself -
    ``from sys import platform``, ``from os import name as N``, ``from
    platform import system``, ``from glimta.core.platform import PLATFORM``
    or ``client_platform``, ``from glimta.core.license_client import
    PLATFORM`` - under whatever name, wherever in the module the import is."""
    imports = module_imports(tree)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.update(alias.asname or alias.name for alias in node.names
                         if (node.module, alias.name) in _PLATFORM_ATTRIBUTES)
    while True:
        before = len(names)
        for statement in tree.body:
            if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value is not None:
                if _about_platform(statement.value, frozenset(names), imports):
                    targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                    names.update(t.id for target in targets for t in ast.walk(target) if isinstance(t, ast.Name))
            elif isinstance(statement, ast.ImportFrom):
                names.update(alias.asname for alias in statement.names
                             if alias.asname and alias.name in _PLATFORM_NAMES | names)
        if len(names) == before:
            return frozenset(names)


def platform_skips(source: str, filename: str = "<source>") -> list[int]:
    """The lines of ``source`` that skip a test because of the platform
    without one of the two marks: a skipif whose condition is about the
    platform, or a skip anywhere under an ``if`` (or a conditional
    expression) whose test is - in its body or its else. "About the
    platform" includes reading a module-level name assigned from it or
    imported as it (module_platform_names), and reading sys, os, platform,
    glimta.core.platform or glimta.core.license_client through a name it was
    imported under (module_imports)."""
    found: list[int] = []
    tree = ast.parse(source, filename=filename)
    names = module_platform_names(tree)
    imports = module_imports(tree)

    def visit(node, under_platform_test: bool) -> None:
        if isinstance(node, ast.Call):
            kind = _skip_kind(node)
            condition = [*node.args[:1], *(k.value for k in node.keywords if k.arg == "condition")]
            if kind == "skipif" and any(_about_platform(arg, names, imports) for arg in condition):
                found.append(node.lineno)
            elif kind == "skip" and under_platform_test:
                found.append(node.lineno)
        if isinstance(node, (ast.If, ast.IfExp, ast.While)):
            inner = under_platform_test or _about_platform(node.test, names, imports)
            visit(node.test, under_platform_test)
            for part in (node.body, node.orelse):
                for child in part if isinstance(part, list) else [part]:
                    visit(child, inner)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, under_platform_test)

    visit(tree, False)
    return found


#: Must be refused: (source, the line refused).
_HAND_WRITTEN = [
    ('@pytest.mark.skipif(not WINDOWS, reason="x")\ndef test_a():\n    pass\n', 1),
    ('@pytest.mark.skipif(sys.platform != "win32", reason="x")\ndef test_a():\n    pass\n', 1),
    ('pytestmark = pytest.mark.skipif(os.name == "nt", reason="x")\n', 1),
    ('@pytest.mark.skipif(platform.system() == "Linux", reason="x")\ndef test_a():\n    pass\n', 1),
    ('@pytest.mark.skipif(condition=dirs.is_windows(), reason="x")\ndef test_a():\n    pass\n', 1),
    ("@pytest.mark.skipif(\"sys.platform == 'win32'\")\ndef test_a():\n    pass\n", 1),
    ('def test_a():\n    if not WINDOWS:\n        pytest.skip("x")\n', 3),
    ('def test_a():\n    if sys.platform.startswith("linux"):\n        pass\n    else:\n        pytest.skip("x")\n', 5),
    ('def f(item):\n    if WINDOWS:\n        item.add_marker(pytest.mark.skip(reason="x"))\n', 3),
    ('@unittest.skipIf(os.name == "nt", "x")\ndef test_a():\n    pass\n', 1),
    # A module-level constant read from the platform, whatever its name.
    ('_WINDOWS = sys.platform == "win32"\n'
     '@pytest.mark.skipif(not _WINDOWS, reason="x")\ndef test_a():\n    pass\n', 2),
    ('IS_WIN = os.name == "nt"\ndef test_a():\n    if IS_WIN:\n        pytest.skip("x")\n', 4),
    ('ON_NT: bool = platform.system() == "Windows"\npytestmark = pytest.mark.skipif(ON_NT, reason="x")\n', 2),
    ('_W = sys.platform.startswith("win")\nRUNS_HERE = not _W\n'
     '@pytest.mark.skipif(not RUNS_HERE, reason="x")\ndef test_a():\n    pass\n', 3),
    ('from conftest import WINDOWS as ON_WIN\n'
     '@pytest.mark.skipif(ON_WIN, reason="x")\ndef test_a():\n    pass\n', 2),
    # This client's own platform value, imported under any name.
    ('from glimta.core.platform import PLATFORM as P\n'
     '@pytest.mark.skipif(P != "windows", reason="x")\ndef test_a():\n    pass\n', 2),
    ('from glimta.core.platform import client_platform\n'
     'def test_a():\n    if client_platform() == "linux":\n        pytest.skip("x")\n', 4),
    ('from glimta.core.license_client import PLATFORM\n'
     '@pytest.mark.skipif(PLATFORM == "linux", reason="x")\ndef test_a():\n    pass\n', 2),
    ('from glimta.core import platform as plat\n'
     '@pytest.mark.skipif(plat.PLATFORM != "windows", reason="x")\ndef test_a():\n    pass\n', 2),
    ('import glimta.core.license_client as lc\n'
     'pytestmark = pytest.mark.skipif(lc.PLATFORM == "linux", reason="x")\n', 2),
    ('import glimta.core.platform\n'
     'def test_a():\n    if glimta.core.platform.client_platform() != "windows":\n        pytest.skip("x")\n', 4),
    # The standard library's platform values through an aliased module.
    ('import sys as _s\n'
     '@pytest.mark.skipif(_s.platform == "win32", reason="x")\ndef test_a():\n    pass\n', 2),
    ('import os as o\ndef test_a():\n    if o.name == "nt":\n        pytest.skip("x")\n', 4),
    ('import platform as p\n'
     '@pytest.mark.skipif(p.system() == "Windows", reason="x")\ndef test_a():\n    pass\n', 2),
    # ... and imported by name, with or without another name.
    ('from sys import platform\n'
     '@pytest.mark.skipif(platform == "win32", reason="x")\ndef test_a():\n    pass\n', 2),
    ('from os import name as os_name\ndef test_a():\n    if os_name != "nt":\n        pytest.skip("x")\n', 4),
    ('from platform import system\n'
     'pytestmark = pytest.mark.skipif(system() == "Linux", reason="x")\n', 2),
    ('from sys import platform as P\nON_WIN = P == "win32"\n'
     '@pytest.mark.skipif(ON_WIN, reason="x")\ndef test_a():\n    pass\n', 3),
]

#: Must be let through: skips about the machine, not the platform, and the marks.
_NOT_ABOUT_PLATFORM = [
    '@pytest.mark.skipif(getattr(os, "geteuid", lambda: None)() == 0, reason="root reads everything")\n'
    'def test_a():\n    pass\n',
    'def test_a():\n    if shutil.which("rpmspec") is None:\n        pytest.skip("rpmspec is not installed here")\n',
    'def test_a():\n    try:\n        bind()\n    except OSError as exc:\n        pytest.skip(f"no IPv6 loopback here: {exc}")\n',
    'def test_a():\n    pytest.importorskip("watchfiles", reason="--reload needs watchfiles")\n',
    'def test_a():\n    if browser() is None:\n        pytest.skip("no headless browser found")\n',
    'def test_a():\n    if not WINDOWS:\n        assert True\n',
    '@pytest.mark.windows_only(reason="x")\ndef test_a():\n    pass\n',
    '@pytest.mark.linux_only(reason="x")\ndef test_a():\n    pass\n',
    # A module-level constant about the machine, not the platform.
    'HAS_RPMSPEC = shutil.which("rpmspec") is not None\n'
    '@pytest.mark.skipif(not HAS_RPMSPEC, reason="rpmspec is not installed here")\ndef test_a():\n    pass\n',
    # A platform constant used for something other than a skip.
    '_WINDOWS = sys.platform == "win32"\ndef test_a():\n    if _WINDOWS:\n        assert True\n',
    # A constant named PLATFORM from another module, by name and as an attribute.
    'from build_info import PLATFORM\n'
    '@pytest.mark.skipif(PLATFORM == "ci", reason="x")\ndef test_a():\n    pass\n',
    'import build_info as bi\n'
    '@pytest.mark.skipif(bi.PLATFORM == "ci", reason="x")\ndef test_a():\n    pass\n',
    # sys under another name, read for something that is not the platform.
    'import sys as _s\n'
    '@pytest.mark.skipif(len(_s.argv) > 99, reason="x")\ndef test_a():\n    pass\n',
    # The client's platform value read outside a skip.
    'from glimta.core.platform import client_platform\n'
    'def test_a():\n    if client_platform() == "windows":\n        assert True\n',
    'from glimta.core import platform\n'
    'def test_a():\n    assert platform.client_platform("win32") == "windows"\n',
]


def test_the_platform_skip_sweep_sees_what_it_is_meant_to():
    """The sweep below refuses every shape a hand-written platform skip
    takes, and lets through the skips that are about the machine."""
    for source, line in _HAND_WRITTEN:
        assert platform_skips(source) == [line], source
    for source in _NOT_ABOUT_PLATFORM:
        assert platform_skips(source) == [], source


def test_no_platform_skip_is_written_by_hand():
    """Every test that one platform does not run says so with linux_only or
    windows_only. A conftest.py is let through: it is where those two marks
    are turned into skips, and where a whole directory is ruled out."""
    checked, found = 0, []
    for path, text in _sources():
        if path.name == "conftest.py":
            continue
        checked += 1
        found += [f"{path.relative_to(TESTS)}:{line}" for line in platform_skips(text, str(path))]
    assert checked > 50, "the sweep found too few test modules to mean anything"
    assert found == [], ("a platform skip written by hand - use @pytest.mark.linux_only(reason=...) "
                         f"or @pytest.mark.windows_only(reason=...): {found}")


# --- the fake home ------------------------------------------------------------

#: Setting HOME or USERPROFILE in a test, by monkeypatch or by hand.
_HOME_SET = re.compile(r"""(setenv|environ\s*\[|putenv)\s*\(?\s*["'](HOME|USERPROFILE)["']""")


def test_a_fake_home_is_set_only_by_the_fixture():
    found = [f"{path.relative_to(TESTS)}:{number}"
             for path, text in _sources() if path.name not in ("conftest.py", Path(__file__).name)
             for number, line in enumerate(text.splitlines(), 1) if _HOME_SET.search(line)]
    assert found == [], f"HOME or USERPROFILE set outside the fake_home fixture: {found}"


def test_the_home_sweep_sees_the_fixture_itself():
    """The pattern matches what it is meant to: the fixture's own lines."""
    conftest = (TESTS / "conftest.py").read_text(encoding="utf-8")
    assert len([line for line in conftest.splitlines() if _HOME_SET.search(line)]) == 2
