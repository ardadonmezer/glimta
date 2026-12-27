"""The layers above core decide nothing by the NAME of a scan route.

A scanner reports its route as a ScanRoute (glimta.core.scanner.base):
`route` and `reason` are opaque text for everything above core - passed on
or turned into a message key, never compared - and the one field the web
page and the server read is `authorisation`, an open set of which only two
values may be compared: "none" (a scan asks nothing) and "per_scan". A
scanner on another platform brings route names this code has never seen,
and nothing above core may need to know them.

So the web layer's Python (glimta/web/), the page (index.html), the CLI
(glimta/cli.py) and the capability object (glimta/core/capability.py) are
read for a comparison with one of this platform's route or setting names -
"pkexec", "sudo", "nm", "direct", "auto" - in either quote, through ==, !=,
===, !==, in, includes() or a case label.

What blocks a scan on a route is the probe's to say (ScanRoute.blocked_by),
and the same files decide nothing from its value: the Python ones are read
for a blocked_by that is compared, looked up, tested for truth or called a
method on - only `is None` / `is not None` and passing it on are left - with
one exception, the capability object's table (BLOCKED_BY_REASONS); the page
is never sent the field and does not name it. Nor do they read this
process's user (geteuid, getuid): root-ness is the scanner's to read.

NEGATIVE CONTROL (made, the scan test failed naming the line, undone): a
line `if scanner.scan_via == "pkexec":` added to glimta/web/app.py.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("pkexec", "sudo", "nm", "direct", "auto")

_ALT = "|".join(NAMES)
_LIT = "(?:'(?:" + _ALT + ")'|\"(?:" + _ALT + ")\")"
#: Each way a name can be compared: an equality on either side, membership
#: (Python's in / not in, either side), JavaScript's includes(), a case label.
COMPARISONS = [re.compile(p) for p in (
    r"(?:===|!==|==|!=)\s*" + _LIT,
    _LIT + r"\s*(?:===|!==|==|!=)",
    _LIT + r"\s+(?:not\s+)?in\b",
    r"\bin\s*[\(\[\{][^\)\]\}]{0,200}?" + _LIT,
    r"\[[^\]]{0,200}?" + _LIT + r"[^\]]{0,200}?\]\s*\.includes\(",
    r"\.includes\(\s*" + _LIT,
    r"\bcase\s+" + _LIT,
)]


def comparisons(text: str) -> list[str]:
    """Every line of `text` that compares with a route or setting name."""
    found = []
    for pattern in COMPARISONS:
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            found.append(f"{line}: {match.group(0)}")
    return sorted(set(found))


def upper_layer_files() -> list[Path]:
    web = sorted((ROOT / "glimta" / "web").rglob("*.py"))
    return [*web, ROOT / "glimta" / "web" / "static" / "index.html", ROOT / "glimta" / "cli.py",
            ROOT / "glimta" / "core" / "capability.py"]


@pytest.mark.parametrize("path", upper_layer_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_no_route_name_is_compared_above_core(path):
    assert comparisons(path.read_text(encoding="utf-8")) == []


def test_the_files_read_include_the_three_surfaces():
    names = {str(p.relative_to(ROOT)).replace("\\", "/") for p in upper_layer_files()}
    assert {"glimta/web/app.py", "glimta/web/serve.py", "glimta/web/static/index.html", "glimta/cli.py"} <= names
    assert "glimta/core/capability.py" in names


@pytest.mark.parametrize("sample", [
    'if scanner.scan_via == "pkexec":',
    "if (route === 'nm') {",
    'if (body.route !== "sudo") return;',
    "ok = 'direct' != via",
    'if via in ("pkexec", "sudo"):',
    'if via not in ["auto"]:',
    'if "nm" in routes:',
    'if (["pkexec", "sudo"].includes(route)) {',
    "if (routes.includes('auto')) {",
    'case "nm":',
])
def test_the_scan_sees_each_form(sample):
    assert comparisons(sample), sample


@pytest.mark.parametrize("sample", [
    'choice = "auto"',                                    # an assignment, not a comparison
    'if (status.authorisation !== "none" && status.can_grant) {',
    'return route && route.authorisation === "per_scan";',
    'help=t("cli.help.scan_via", default=DEFAULT_SCAN_VIA)',
    'print("nm")',
    "scan_via = args.scan_via",
])
def test_the_scan_leaves_the_rest_alone(sample):
    assert comparisons(sample) == []


# --- blocked_by: only "is it None" above the scanner ---------------------------------

FIELD = "blocked_by"
#: The one place above the scanner where a blocked_by value is read: the
#: capability object's table, blocked_by -> reason code.
TABLE_FILE = "glimta/core/capability.py"
TABLE_READ = "BLOCKED_BY_REASONS.get(blocked_by"


def _is_field(node) -> bool:
    return (isinstance(node, ast.Name) and node.id == FIELD) or (
        isinstance(node, ast.Attribute) and node.attr == FIELD)


def _none_test(compare: ast.Compare) -> bool:
    operands = [compare.left, *compare.comparators]
    others = [o for o in operands if not _is_field(o)]
    return all(isinstance(op, (ast.Is, ast.IsNot)) for op in compare.ops) and all(
        isinstance(o, ast.Constant) and o.value is None for o in others)


def _how_read(node, parent) -> str | None:
    """How `parent` reads the value of the blocked_by `node`, or None when it
    only tests it against None or passes it on (a keyword argument, an
    assignment, a returned or stored value)."""
    if isinstance(parent, ast.Compare):
        return None if _none_test(parent) else "compared"
    if isinstance(parent, ast.Subscript):
        return "a lookup key" if parent.slice is node else "indexed"
    if isinstance(parent, ast.Call) and node in parent.args:
        return "a call argument"
    if isinstance(parent, ast.Attribute) and parent.value is node:
        return "an attribute or method of it"
    if isinstance(parent, (ast.If, ast.While, ast.IfExp, ast.Assert)) and parent.test is node:
        return "tested for truth"
    if isinstance(parent, (ast.BoolOp, ast.UnaryOp)):
        return "tested for truth"
    if isinstance(parent, ast.Match):
        return "matched"
    if isinstance(parent, ast.FormattedValue):
        return "formatted"
    if isinstance(parent, ast.Dict) and node in parent.keys:
        return "a lookup key"
    return None


def value_reads(source: str) -> list[str]:
    """Every place in Python `source` that reads a blocked_by's value."""
    tree = ast.parse(source)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    found = []
    for node in ast.walk(tree):
        if not _is_field(node) or isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del)):
            continue
        parent = parents.get(node)
        how = _how_read(node, parent)
        if how is not None:
            found.append(f"{node.lineno}: {how}: {ast.unparse(parent)[:100]}")
    return sorted(set(found))


def _python(paths) -> list[Path]:
    return [p for p in paths if p.suffix == ".py"]


def _rel(path: Path) -> str:
    return str(path.relative_to(ROOT)).replace("\\", "/")


@pytest.mark.parametrize("path", _python(upper_layer_files()), ids=_rel)
def test_no_blocked_by_value_is_read_above_the_scanner(path):
    found = value_reads(path.read_text(encoding="utf-8"))
    if _rel(path) == TABLE_FILE:
        found = [f for f in found if TABLE_READ not in f]
    assert found == []


def test_the_one_value_read_is_the_capability_objects_table():
    found = value_reads((ROOT / TABLE_FILE).read_text(encoding="utf-8"))
    assert len(found) == 1 and TABLE_READ in found[0], found


def test_the_page_does_not_name_blocked_by():
    """The replies do not carry the field (tests/test_scan_route_api.py
    pins their keys), so the page has nothing of it to read."""
    assert FIELD not in (ROOT / "glimta" / "web" / "static" / "index.html").read_text(encoding="utf-8")


def _statement(sample: str) -> str:
    """A sample line that opens a block gets a body, so that it parses."""
    return sample + "\n    pass" if sample.endswith(":") else sample


@pytest.mark.parametrize("sample", [
    'if probe.blocked_by == "needs_root":',
    'ok = "needs_root" != blocked_by',
    'if blocked_by in ("needs_root", "other"):',
    'if "root" in blocked_by:',
    "reason = TABLE[probe.blocked_by]",
    "reason = table.get(blocked_by)",
    "if blocked_by.startswith('needs'):",
    "if probe.blocked_by:",
    "if not blocked_by:",
    "x = blocked_by and 1",
    'x = 1 if blocked_by else 2',
    'match blocked_by:\n    case "needs_root":\n        pass',
    'text = f"{blocked_by}"',
    "if blocked_by is 'needs_root':",
    "x = {probe.blocked_by: 1}",
])
def test_the_blocked_by_scan_sees_each_form(sample):
    assert value_reads(_statement(sample)), sample


@pytest.mark.parametrize("sample", [
    "if blocked_by is None:",
    "while probe.blocked_by is not None:",
    "build(blocked_by=probe.blocked_by)",
    "blocked_by = probe.blocked_by",
    "return probe.blocked_by",
    "def f(blocked_by: str | None = None): pass",
    '"""blocked_by == "needs_root" in a docstring is text"""',
    "# if blocked_by == 'needs_root': a comment",
])
def test_the_blocked_by_scan_leaves_the_rest_alone(sample):
    assert value_reads(_statement(sample)) == []


# --- root-ness: the scanner's to read ----------------------------------------------

_USER_ID = re.compile(r"\bget(?:e)?uid\b")


@pytest.mark.parametrize("path", upper_layer_files(), ids=_rel)
def test_nothing_above_the_scanner_reads_the_processs_user(path):
    text = path.read_text(encoding="utf-8")
    assert [f"{text.count(chr(10), 0, m.start()) + 1}: {m.group(0)}" for m in _USER_ID.finditer(text)] == []
