"""The core/presentation boundary, enforced rather than described.

`glimta.core` holds what a second application would need: the data model, the
scanners that fill it, the spectrum geometry, the export formats. `glimta.web`,
`glimta.cli`, `glimta.messages` and `glimta.i18n` hold one particular way of
showing it - including which language it is shown in.

The dependency runs one way. Nothing in core may import a presentation module -
otherwise "core" is just a directory name, and the split has to be done again
later, against more code.

The check is by import graph rather than by convention, because a convention
survives exactly until someone needs one function from the other side.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "glimta"
CORE = PACKAGE / "core"

# Presentation modules. Core importing any of these is what this file is for.
# glimta.i18n is on the list for the same reason its predecessor glimta.strings
# was: a scanner that looks up a sentence is a scanner that has an opinion about
# the language, and core has no business having one.
FORBIDDEN_PREFIXES = ("glimta.web", "glimta.cli", "glimta.messages", "glimta.i18n")

# Closed in v1.2 step 2 and kept closed since. Core used to raise errors
# carrying their own English text, some of it naming command-line flags. Errors
# now carry data and glimta/messages.py writes the sentences from the locale
# files, which is what made translation possible at all.
#
# The set is empty and should stay that way.
TEXT_SEAM = "glimta.i18n"
MODULES_ALLOWED_TO_IMPORT_TEXT: set[str] = set()


def core_modules() -> list[Path]:
    return sorted(CORE.rglob("*.py"))


def imported_modules(path: Path) -> set[str]:
    """Every `glimta.*` name a module imports, however it spells the import."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return {name for name in found if name.startswith("glimta")}


def test_there_are_core_modules_to_check():
    """Guards the rest: an empty glob would make every check below pass."""
    assert len(core_modules()) > 10


@pytest.mark.parametrize("path", core_modules(), ids=lambda p: p.name)
def test_core_does_not_import_presentation(path):
    """The boundary itself. Core may not reach into the web or CLI layer."""
    offenders = [
        name
        for name in imported_modules(path)
        if name.startswith(FORBIDDEN_PREFIXES)
    ]
    assert not offenders, f"{path.name} imports presentation: {offenders}"


@pytest.mark.parametrize("path", core_modules(), ids=lambda p: p.name)
def test_only_the_known_modules_import_the_text_layer(path):
    """The seam does not reopen."""
    relative = path.relative_to(PACKAGE.parent).as_posix()
    if TEXT_SEAM not in imported_modules(path):
        return
    assert relative in MODULES_ALLOWED_TO_IMPORT_TEXT, (
        f"{relative} adds a new dependency on the string table; core errors "
        "should carry data instead"
    )


def test_no_core_module_looks_up_text():
    """The seam is closed: core carries data, the presentation layer writes
    the sentences."""
    still_importing = {
        path.relative_to(PACKAGE.parent).as_posix()
        for path in core_modules()
        if TEXT_SEAM in imported_modules(path)
    }
    assert still_importing == MODULES_ALLOWED_TO_IMPORT_TEXT


def test_presentation_may_depend_on_core():
    """The other direction is fine, and worth showing: this is a layering, not
    a wall."""
    app = PACKAGE / "web" / "app.py"
    assert any(name.startswith("glimta.core") for name in imported_modules(app))


def test_the_web_layer_no_longer_reaches_into_the_cli():
    """web/app.py used to import sort_networks from glimta.cli - one presentation
    module borrowing from another, for a function that was really about data."""
    for module in (PACKAGE / "web").rglob("*.py"):
        assert not any(
            name.startswith("glimta.cli") for name in imported_modules(module)
        ), f"{module.name} imports the CLI"
