"""A comprehension's loop variable has a name of its own.

Python 3.12 runs a list, set or dict comprehension inside the scope that holds
it. Its first releases then lose a name of the module - a function, an import,
a builtin - that one comprehension of a function reads and another one of the
same function binds as its loop variable: UnboundLocalError, where 3.11, 3.13
and 3.14 run the same lines. Ubuntu 24.04 has such a 3.12, and a suite on a
newer Python does not see it. This one reads the source, so it sees it
everywhere.

The rule is wider than that fault, so that nobody has to remember its edges. In
every module under glimta/, the loop variable of a comprehension or generator
expression is refused when

- the same scope uses the name outside that comprehension too, whatever it is
  there: a function, an import, a builtin, a parameter, a local; or
- the module defines the name at its top level.

Two comprehensions may share the name of their loop variable.

NEGATIVE CONTROL: the two lines the fault was in, as they were, are among the
examples below; give one of the loop variables of
glimta/core/package_walktest.py the name _area and the first test fails, with
the file and line.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


class _Scope:
    """What one module, class body or function does with names: the loop
    variables of its comprehensions, and every name it has outside the
    comprehension that binds it."""

    def __init__(self) -> None:
        self.loops: dict[str, set[int]] = {}
        self.others: set[str] = set()


def _stored(target: ast.AST) -> set[str]:
    return {node.id for node in ast.walk(target) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}


def _said(node: ast.AST) -> list[str]:
    """The names a node has as plain text, not as a Name of its own."""
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [(alias.asname or alias.name).split(".")[0] for alias in node.names]
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return node.names
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return [node.name] if node.name else []
    if isinstance(node, ast.MatchMapping):
        return [node.rest] if node.rest else []
    return []


def _read(node: ast.AST, scope: _Scope, bound: frozenset[str], scopes: list[_Scope]) -> None:
    """``bound``: the loop variables of the comprehensions around ``node``."""
    if isinstance(node, _COMPREHENSIONS):
        mine: set[str] = set()
        for part in node.generators:
            mine |= _stored(part.target)
        for name in mine:
            scope.loops.setdefault(name, set()).add(node.lineno)
        # The first iterable is worked out before there is a loop variable.
        _read(node.generators[0].iter, scope, bound, scopes)
        inside = bound | mine
        for part in node.generators[1:]:
            _read(part.iter, scope, inside, scopes)
        for part in node.generators:
            for test in part.ifs:
                _read(test, scope, inside, scopes)
        for value in (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,):
            _read(value, scope, inside, scopes)
        return
    if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
        own = _Scope()
        scopes.append(own)
        if not isinstance(node, ast.Lambda):
            scope.others.add(node.name)
        body = node.body if isinstance(node.body, list) else [node.body]
        for child in ast.iter_child_nodes(node):
            # Defaults, decorators and bases belong to the scope around it.
            if child not in body and not isinstance(child, ast.arguments):
                _read(child, scope, bound, scopes)
        if isinstance(node, _FUNCTIONS):
            for argument in ast.walk(node.args):
                if isinstance(argument, ast.arg):
                    own.others.add(argument.arg)
            for default in (*node.args.defaults, *node.args.kw_defaults):
                if default is not None:
                    _read(default, scope, bound, scopes)
        for statement in body:
            _read(statement, own, frozenset(), scopes)
        return
    if isinstance(node, ast.NamedExpr):
        # It binds its name outside the comprehension it is written in.
        scope.others.add(node.target.id)
    elif isinstance(node, ast.Name) and node.id not in bound:
        scope.others.add(node.id)
    scope.others.update(_said(node))
    for child in ast.iter_child_nodes(node):
        _read(child, scope, bound, scopes)


def _top_level(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for statement in tree.body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found.add(statement.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            for target in statement.targets if isinstance(statement, ast.Assign) else [statement.target]:
                found |= _stored(target)
        else:
            found.update(_said(statement))
    return found


def shared_names(source: str) -> list[tuple[int, str]]:
    """(line of the comprehension, name of its loop variable) for each one
    whose name is not its own."""
    tree = ast.parse(source)
    module = _Scope()
    scopes = [module]
    for statement in tree.body:
        _read(statement, module, frozenset(), scopes)
    top = _top_level(tree)
    return sorted({(line, name) for scope in scopes for name, lines in scope.loops.items()
                   if name in scope.others | top for line in lines})


def test_every_loop_variable_of_a_comprehension_has_its_own_name():
    found = []
    files = sorted((ROOT / "glimta").rglob("*.py"))
    for path in files:
        found += [f"{path.relative_to(ROOT).as_posix()}:{line}: {name}"
                  for line, name in shared_names(path.read_text(encoding="utf-8"))]
    assert len(files) > 50, "the package was not read"
    assert not found, "another name for the loop variable of:\n" + "\n".join(found)


@pytest.mark.parametrize(("source", "expected"), [
    # As the fault was: the first binds the function that the second calls.
    ('def body(held):\n'
     '    return {"planned": [str(place) for place, _area in enumerate(held, 1)],\n'
     '            "areas": [_area(place, area) for place, area in enumerate(held, 1)]}\n'
     'def _area(place, area):\n    return place\n', [(2, "_area")]),
    ("import os\ndef f(a):\n    return [0 for os in a], [os.sep for _ in a]\n", [(3, "os")]),
    ("def f(a):\n    return {0 for len in a}, {len(x) for x in a}\n", [(2, "len")]),
    ("def f(a, g):\n    return [g for g in a]\n", [(2, "g")]),
    ("def f(a):\n    g = 3\n    return {g: 0 for g in a}\n", [(3, "g")]),
    ("def f(a):\n    for g in a:\n        pass\n    return list(g for g in a)\n", [(4, "g")]),
    ("def f(a):\n    try:\n        return [g for g in a]\n    except OSError as g:\n        return 0\n", [(3, "g")]),
    ("def f(a):\n    return [b for b in a if (c := b)], [c for c in a]\n", [(2, "c")]),
    ("class C:\n    x = [g for g in (1, 2)]\n    g = 1\n", [(2, "g")]),
    ("g = 1\nx = [g for g in (1, 2)]\n", [(2, "g")]),
    ("def g():\n    pass\ndef f(a):\n    return [g for g in a]\n", [(4, "g")]),
    ("def f(a):\n    return [x for x in x(a)]\n", [(2, "x")]),
], ids=["sibling", "import", "builtin", "parameter", "local", "loop", "except", "walrus", "class", "module", "hidden",
        "iterable"])
def test_a_shared_name_is_found(source, expected):
    assert shared_names(source) == expected


@pytest.mark.parametrize("source", [
    "def f(a):\n    return [g for g in a], [g for g in a if g]\n",
    "def f(a):\n    return [[h for h in g] for g in a]\n",
    "def f(a):\n    return [g.h for h in a for g in h if g]\n",
    "def f(a):\n    return [b for b in a]\ndef h(b):\n    return b\n",
], ids=["two", "nested", "chained", "other-scope"])
def test_a_name_of_its_own_passes(source):
    assert shared_names(source) == []
