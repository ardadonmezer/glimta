"""The scanner contract, seen from above: what the code outside
glimta/core/scanner/ may take from it.

The layers above the scanner (web, cli, messages, capability, the AI-analysis
payload, the rules) are to see models only: no iw text, no parser, no class
that only one platform's scanner has. Then a scanner with no raw_* method at
all can be plugged in. This file reads every module of glimta/ outside the
scanner package - by AST, importing none of them - and holds three rules:

RULE A  From glimta.core.scanner such a module imports only what ALLOWED
        names: the Scanner base class, ScanRoute and NO_ROUTE, and the error
        classes that are not one platform's by name.
RULE B  It calls no method whose name starts with raw_, on anything.
RULE C  It takes no name that moved to glimta.core.models (the phy and
        interface models, the closed vocabularies) through a scanner module.

What breaks A or B today and is the business of a later round is listed in
EXCEPTIONS, with the round that removes it. A violation not in the table
fails, and so does an entry that no longer matches anything: a round that
removes a use deletes its entry, and the table shrinks to nothing. RULE C
has no exceptions.

NEGATIVE CONTROLS: test_the_sweep_sees_what_it_is_meant_to plants each kind
of violation in a source string and checks that it is found.

One more rule is about the scanner package itself: glimta/core/scanner/base.py,
the module of the neutral contract, imports nothing from a parser module, from
iwtext (the iw text scanner) or from the two iw scanners, and names no raw_*
method (test_the_base_module_reads_no_text, with its own negative controls).
"""

from __future__ import annotations

import ast
from pathlib import Path

GLIMTA = Path(__file__).resolve().parents[1] / "glimta"
SCANNER_DIR = GLIMTA / "core" / "scanner"
SCANNER = "glimta.core.scanner"

#: RULE A: module -> the names a module above the scanner may import from it.
#: What stays legitimate once the scanner contract is structural.
_ERRORS = frozenset({
    # Not one platform's by name: any scanner can fail to find, choose or
    # read an interface, or fail or time out a scan.
    "ScannerError",
    "InterfaceError",
    "NoInterfaceFound",
    "NoScanInterface",
    "NoLinkInterface",
    "NoWirelessHardware",
    "AmbiguousInterface",
    "AmbiguousLinkInterface",
    "LinkInterfaceUnread",
    "UnknownInterface",
    "FixtureInterfaceMismatch",
    "ScanFailed",
    "FixtureUnreadable",
    "ScanTimedOut",
    # A card that did not answer.
    "ScanUnanswered",
    # A busy radio, a refused scan and a card that is gone, as any scanner
    # can meet them; a platform's own class sits under each.
    "ScanBusy",
    "ScanRefused",
    "InterfaceGone",
    # No scanner is registered for the platform: no platform's own class.
    "NoScannerForPlatform",
})
ALLOWED = {
    f"{SCANNER}.base": frozenset({"Scanner", "ScanRoute", "NO_ROUTE"}),
    f"{SCANNER}.errors": _ERRORS,
    # The choice of scanner: what an entry point was asked for, the factory,
    # the scan routes it offers and the mock's default recording.
    f"{SCANNER}.choice": frozenset({"ScannerSettings", "build_scanner", "scan_via_options", "mock_default_fixture"}),
    # Which of the listed cards can scan: one rule, of no platform.
    f"{SCANNER}.selection": frozenset({"scannable"}),
    # The package re-exports the base class and some of the errors.
    SCANNER: frozenset({"Scanner"}) | _ERRORS,
}

#: RULE C: the names that moved to glimta.core.models, and their home there.
MOVED = {
    **dict.fromkeys(("PhyBands", "PhyChannel"), "glimta.core.models.phy"),
    "WirelessInterface": "glimta.core.models.interface",
    **dict.fromkeys((
        "CHANNEL_SOURCE_DS", "CHANNEL_SOURCE_HT", "CHANNEL_SOURCE_FREQ", "CHANNEL_SOURCES",
        "CENTER_SOURCE_HT", "CENTER_SOURCE_VHT", "CENTER_SOURCE_PRIMARY", "CENTER_SOURCE_HE_6GHZ",
        "CENTER_SOURCE_HE_6GHZ_INFERRED", "CENTER_SOURCE_EHT_6GHZ", "CENTER_SOURCES",
        "SECURITY_OPEN", "SECURITY_WPA", "RSN_LABELS", "SECURITY_WPA2_WPA3", "SECURITY_WPA3",
        "SECURITY_OWE", "SECURITY_WPA2_ENTERPRISE", "SECURITY_WPA2", "SECURITY_LABELS",
        "NO_RSN", "MFP_REQUIRED", "MFP_CAPABLE", "MFP_NONE", "MFP_VALUES", "GENERATIONS",
        "VHT_ON_2_4", "VHT_BAND_UNKNOWN", "NO_GENERATION_IE", "LEGACY_RATES",
        "IE_EHT", "IE_HE", "IE_VHT", "IE_HT", "GENERATION_IES", "GENERATION_IGNORED",
        "RADIO_ON", "RADIO_OFF_SOFT", "RADIO_OFF_HARD", "RADIO_UNKNOWN", "RADIO_STATES",
    ), "glimta.core.models.vocabulary"),
}

#: The later rounds, and what each removes from above the scanner.
ROUNDS = {
    "W2-2": "bands: raw_phy, parse_iw_phy and phy_index above the scanner",
    "W2-3": "stations: raw_station_dump, parse_station_dump, parsed in the web layer",
    "W2-4": "the base split: the remaining raw_* callers, parsed",
    "W2-5": "error bases: done, messages words an authorisation failure from its id and imports no polkit module",
    "W2-6": "a card that is gone: done, the scanner raises InterfaceGone and nothing above it reads iw's words",
    "W2-7": "scanner choice: done, cli and serve choose through the factory and app builds no application at import",
    "W2-9": "authorisation: done, messages and the web layer import no polkit module; a scanner says its permission flow",
    "UNASSIGNED": "fits none of the rounds above; to be placed",
}

#: (file under glimta/, what) -> (round that removes it, why it is still here).
#: "what" is "import <module>:<name>", "import <module>" or "call .<method>".
EXCEPTIONS: dict[tuple[str, str], tuple[str, str]] = {}


# --- the sweep ---------------------------------------------------------------

def _module_of(path: Path) -> str:
    parts = list(path.relative_to(GLIMTA.parent).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _absolute(node: ast.ImportFrom, module: str, is_package: bool) -> str:
    """The absolute module an ImportFrom names, relative forms resolved."""
    if not node.level:
        return node.module or ""
    base = module.split(".")
    if not is_package:
        base = base[:-1]
    base = base[: len(base) - (node.level - 1)]
    return ".".join([*base, *([node.module] if node.module else [])])


def _in_scanner(name: str) -> bool:
    return name == SCANNER or name.startswith(SCANNER + ".")


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return None if inner is None else f"{inner}.{node.attr}"
    return None


def violations(source: str, module: str = "glimta.x", is_package: bool = False) -> set[tuple[str, str]]:
    """(rule, what) for every breach of RULE A, B or C in one module's source."""
    found: set[tuple[str, str]] = set()
    tree = ast.parse(source)
    # Local names bound to a scanner module, for attribute access to a moved name.
    bound: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _in_scanner(alias.name):
                    found.add(("A", f"import {alias.name}"))
                    if alias.asname:
                        bound[alias.asname] = alias.name
                    else:
                        bound[alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            source_module = _absolute(node, module, is_package)
            for alias in node.names:
                full = f"{source_module}.{alias.name}"
                if _in_scanner(source_module):
                    if alias.name in MOVED:
                        found.add(("C", f"import {source_module}:{alias.name}"))
                    elif alias.name not in ALLOWED.get(source_module, ()):
                        found.add(("A", f"import {source_module}:{alias.name}"))
                    if _in_scanner(full):
                        bound[alias.asname or alias.name] = full
                elif _in_scanner(full):  # from glimta.core import scanner
                    found.add(("A", f"import {full}"))
                    bound[alias.asname or alias.name] = full
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr.startswith("raw_"):
                found.add(("B", f"call .{node.func.attr}"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in MOVED:
            owner = _dotted(node.value)
            if owner is None:
                continue
            head, _, rest = owner.partition(".")
            resolved = bound.get(owner) or (bound[head] + ("." + rest if rest else "") if head in bound else owner)
            if _in_scanner(resolved):
                found.add(("C", f"attribute {resolved}.{node.attr}"))
    return found


def _modules_above() -> list[Path]:
    return sorted(p for p in GLIMTA.rglob("*.py") if SCANNER_DIR not in p.parents)


def _all_violations() -> dict[str, set[tuple[str, str]]]:
    """rule -> {(file, what)} over every module above the scanner."""
    out: dict[str, set[tuple[str, str]]] = {"A": set(), "B": set(), "C": set()}
    for path in _modules_above():
        rel = path.relative_to(GLIMTA.parent).as_posix()
        for rule, what in violations(path.read_text(encoding="utf-8"), _module_of(path),
                                     path.name == "__init__.py"):
            out[rule].add((rel, what))
    return out


# --- the tests ---------------------------------------------------------------

def test_there_are_modules_to_read():
    """Guards the rest: an empty glob would make every rule pass."""
    above = _modules_above()
    assert len(above) > 50
    assert not any(SCANNER_DIR in p.parents for p in above)
    assert GLIMTA / "web" / "app.py" in above and GLIMTA / "cli.py" in above


def test_rule_a_only_the_allowed_names_come_from_the_scanner():
    unexplained = sorted(_all_violations()["A"] - set(EXCEPTIONS))
    assert not unexplained, f"imports from the scanner package that ALLOWED does not name: {unexplained}"


def test_rule_b_no_raw_method_is_called_above_the_scanner():
    unexplained = sorted(_all_violations()["B"] - set(EXCEPTIONS))
    assert not unexplained, f"raw_* calls above the scanner: {unexplained}"


def test_rule_c_a_moved_name_comes_from_the_models():
    found = sorted(_all_violations()["C"])
    assert not found, f"moved names taken through the scanner package (import them from glimta.core.models): {found}"


def test_only_the_selection_and_the_text_scanner_ask_for_the_type_of_a_card():
    """Which cards can scan is scannable()'s answer (glimta.core.scanner.
    selection); a second place that compares the word would be a second rule.
    iwtext.py reads iw's own listing, where the word comes from."""
    def compares(path: Path) -> bool:
        return any(isinstance(side, ast.Constant) and side.value == "managed"
                   for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(node, ast.Compare)
                   for side in (node.left, *node.comparators))

    asking = {path.relative_to(GLIMTA).as_posix() for path in GLIMTA.rglob("*.py") if compares(path)}
    assert asking == {"core/scanner/selection.py", "core/scanner/iwtext.py"}


def test_every_exception_still_matches_something():
    """A round that removes a use deletes its entry."""
    seen = _all_violations()
    stale = sorted(set(EXCEPTIONS) - seen["A"] - seen["B"])
    assert not stale, f"EXCEPTIONS entries that match nothing any more: {stale}"


def test_every_exception_names_a_known_round_and_a_reason():
    for key, (round_, reason) in EXCEPTIONS.items():
        assert round_ in ROUNDS, key
        assert reason.strip(), key


def test_the_allowed_names_and_the_moved_names_exist():
    """ALLOWED and MOVED name real things: read from the scanner's and the
    models' own source, so a rename there cannot leave a rule that passes by
    matching nothing."""
    def defined(path: Path) -> set[str]:
        names: set[str] = set()
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.ClassDef):
                names.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    elts = target.elts if isinstance(target, ast.Tuple) else [target]
                    names.update(e.id for e in elts if isinstance(e, ast.Name))
        return names

    assert ALLOWED[f"{SCANNER}.base"] <= defined(SCANNER_DIR / "base.py")
    assert ALLOWED[f"{SCANNER}.errors"] <= defined(SCANNER_DIR / "errors.py")
    choice_source = ast.parse((SCANNER_DIR / "choice.py").read_text(encoding="utf-8"))
    functions = {node.name for node in choice_source.body if isinstance(node, ast.FunctionDef)}
    assert ALLOWED[f"{SCANNER}.choice"] <= defined(SCANNER_DIR / "choice.py") | functions
    for name, home in MOVED.items():
        path = GLIMTA.parent.joinpath(*home.split(".")).with_suffix(".py")
        assert name in defined(path), (name, home)


def test_the_sweep_sees_what_it_is_meant_to():
    """The negative controls, in miniature: each kind of breach, planted."""
    assert violations("from glimta.core.scanner.iw_parser import parse_scan\n") == {
        ("A", "import glimta.core.scanner.iw_parser:parse_scan")}
    assert violations("from glimta.core.scanner.base import Scanner, ScanRoute, NO_ROUTE\n"
                      "from glimta.core.scanner.errors import ScanFailed\n"
                      "from glimta.core.scanner import Scanner\n") == set()
    assert violations("from glimta.core.scanner.errors import IwFailed\n") == {
        ("A", "import glimta.core.scanner.errors:IwFailed")}
    assert violations("import glimta.core.scanner.real\n") == {("A", "import glimta.core.scanner.real")}
    assert violations("from glimta.core import scanner\n") == {("A", "import glimta.core.scanner")}
    assert violations("text = scanner.raw_scan(name)\n") == {("B", "call .raw_scan")}
    assert violations("text = self._scanner.raw_phy()\n") == {("B", "call .raw_phy")}
    assert violations("from glimta.core.scanner.phy_parser import PhyBands\n") == {
        ("C", "import glimta.core.scanner.phy_parser:PhyBands")}
    assert violations("from glimta.core.scanner import iw_parser\nx = iw_parser.SECURITY_LABELS\n") == {
        ("A", "import glimta.core.scanner:iw_parser"),
        ("C", "attribute glimta.core.scanner.iw_parser.SECURITY_LABELS")}
    assert violations("from .scanner.radio import RADIO_ON\n", "glimta.core.capability") == {
        ("C", "import glimta.core.scanner.radio:RADIO_ON")}
    assert violations("from glimta.core.models.phy import PhyBands\n"
                      "from glimta.core.models.vocabulary import RADIO_ON\n") == set()


# --- the neutral base module ---------------------------------------------------

#: What glimta/core/scanner/base.py may not import from: the parser modules,
#: the iw text scanner, and the two scanners built on it.
_NOT_FOR_BASE = frozenset(f"{SCANNER}.{name}" for name in (
    "iw_parser", "link_parser", "phy_parser", "station_parser", "iface", "iwtext", "real", "mock"))


def base_breaches(source: str) -> set[str]:
    """What in base.py's source would tie the neutral contract to iw text:
    an import from a module of _NOT_FOR_BASE, or a raw_* name."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if any(alias.name == m or alias.name.startswith(m + ".") for m in _NOT_FOR_BASE):
                    found.add(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = _absolute(node, f"{SCANNER}.base", False)
            for alias in node.names:
                if module in _NOT_FOR_BASE or f"{module}.{alias.name}" in _NOT_FOR_BASE:
                    found.add(f"import {module}:{alias.name}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("raw_"):
            found.add(f"def {node.name}")
        elif isinstance(node, ast.Attribute) and node.attr.startswith("raw_"):
            found.add(f"attribute .{node.attr}")
        elif isinstance(node, ast.Name) and node.id.startswith("raw_"):
            found.add(f"name {node.id}")
    return found


def test_the_base_module_reads_no_text():
    assert base_breaches((SCANNER_DIR / "base.py").read_text(encoding="utf-8")) == set()
    # Every parser module beside it is on the list.
    parsers = {f"{SCANNER}.{p.stem}" for p in SCANNER_DIR.glob("*_parser.py")}
    assert len(parsers) >= 4 and parsers <= _NOT_FOR_BASE


def test_the_base_rule_sees_what_it_is_meant_to():
    assert base_breaches("from glimta.core.scanner.iw_parser import parse_scan\n") == {
        "import glimta.core.scanner.iw_parser:parse_scan"}
    assert base_breaches("from .phy_parser import phy_index\n") == {
        "import glimta.core.scanner.phy_parser:phy_index"}
    assert base_breaches("from glimta.core.scanner import iwtext\n") == {"import glimta.core.scanner:iwtext"}
    assert base_breaches("from glimta.core.scanner.iwtext import parsed\n") == {
        "import glimta.core.scanner.iwtext:parsed"}
    assert base_breaches("import glimta.core.scanner.real\n") == {"import glimta.core.scanner.real"}
    assert base_breaches("from glimta.core.scanner.mock import MockScanner\n") == {
        "import glimta.core.scanner.mock:MockScanner"}
    assert base_breaches("class S:\n    def raw_phy(self):\n        return None\n") == {"def raw_phy"}
    assert base_breaches("text = self.raw_link(name)\n") == {"attribute .raw_link"}
    assert base_breaches("from glimta.core.scanner.errors import ScannerError\n"
                         "from glimta.core.models.link import Link\n") == set()
