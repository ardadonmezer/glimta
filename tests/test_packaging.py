"""What the package says about itself, checked against what ships with it.

Packaging metadata is the part of the project nobody reads until a distribution
build rejects it, and it is spread across files that have no reason to stay in
step: `LICENSE` is a text file, `pyproject.toml` names a licence twice - once as
a value and once as a classifier - and neither one is derived from the other.
This module grows with v1.4's packaging work; for now it pins the two things
that would be embarrassing to get wrong, and pins them where they can drift.

One test here, test_the_package_actually_builds, runs a real dpkg-buildpackage
and takes about twelve minutes - measured 2026-09-18 as 700 s of an 895 s suite.
It is marked `packaging` and the default `pytest` run leaves it out (addopts in
pyproject.toml). It is not optional: run `pytest -m packaging` before any
release or packaging work - a version bump, a change under debian/ or
packaging/, a new console script - and treat a red result there as a blocker.
The text tests in this file still run every time.
"""

from __future__ import annotations

import ast
import configparser
import importlib.util
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tomllib
from pathlib import Path
from xml.etree import ElementTree

import pytest

ROOT = Path(__file__).resolve().parents[1]
LICENSE = ROOT / "LICENSE"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
BUILD_HELPER = ROOT / "packaging" / "build-helper.sh"
# Two launchers since the packaging split: the base one (Exec=glimta, opens a
# browser) and the glimta-desktop package's window (Exec=glimta-desktop). The
# parametrised `desktop` fixture checks both; DESKTOP stays the base file for
# the handful of assertions that are about it in particular.
DESKTOP = ROOT / "packaging" / "net.glimta.Glimta.desktop"
DESKTOP_WINDOW = ROOT / "packaging" / "net.glimta.Glimta.Window.desktop"
DESKTOP_FILES = (DESKTOP, DESKTOP_WINDOW)
DEBIAN = ROOT / "debian"
SPEC = ROOT / "packaging" / "rpm" / "glimta.spec"
ICON_PNG = ROOT / "packaging" / "icons" / "png"
#: The one source of the vector icon: package data, and what the packagings install.
ICON_SVG = ROOT / "glimta" / "web" / "static" / "app-icon.svg"
PKGBUILD = ROOT / "packaging" / "aur" / "PKGBUILD"

# The name the .desktop entry asks the icon theme for, and therefore the name
# every installed file has to carry. It is the .desktop file's own basename.
ICON_NAME = "net.glimta.Glimta"

# The sizes every packaging installs. Written here as well as in debian/rules,
# glimta.spec and packaging/aur/PKGBUILD on purpose: this is the fourth copy,
# and it is the one that fails when the other three stop agreeing with each
# other.
ICON_SIZES = (16, 22, 24, 32, 48, 64, 128, 256, 512)


def _console_scripts():
    """[project.scripts] split into the ordinary user-facing commands and the
    privileged -helper shims.

    Every packaging does two different things with these. The ordinary commands
    (`glimta`, `glimta-scan`, `glimta-scan-authorize`, `glimta-desktop`) are
    installed into $bindir and shipped from there - Fedora names each one in a
    %files section by hand, because %pyproject_save_files classifies modules and
    not executables; Debian and Arch have no per-file manifest and ship whatever
    the wheel installer left behind. Each -helper is the opposite: its real shim
    goes under /usr/libexec, where its polkit action names it and pkexec will
    accept it, and every packaging DELETES the /usr/bin console-script copy so a
    second, unauthorised copy is not sitting in PATH looking runnable.

    The split is by the "-helper" name suffix rather than a hardcoded pair, so a
    third helper added to pyproject.toml is covered by the tests below the day
    it is declared. glimta-scan-authorize was missing from glimta.spec's %files
    for a long time; dh_install only warns, so the .deb never
    showed it, and the first Fedora 44 rpmbuild aborted at check-files."""
    scripts = set(PYPROJECT["project"]["scripts"])
    helpers = {name for name in scripts if name.endswith("-helper")}
    return scripts - helpers, helpers


def test_the_licence_file_is_the_apache_2_text():
    """Not "a LICENSE exists" - which an empty file would satisfy - but that it
    opens the way the upstream text does. The first line is blank in the
    published file, so the heading is looked for rather than the first byte."""
    assert LICENSE.is_file(), "LICENSE is missing from the repository root"
    text = LICENSE.read_text(encoding="utf-8")
    assert text.lstrip().startswith("Apache License")
    assert "Version 2.0" in text


def test_the_declared_licence_and_the_classifier_name_the_same_licence():
    """`license` and the `License ::` classifier are two independent strings
    saying one thing. Changing the licence means changing both, and this is
    what fails if only one of them is changed."""
    project = PYPROJECT["project"]
    declared = project["license"]["text"]
    classifiers = [c for c in project["classifiers"] if c.startswith("License ::")]
    assert len(classifiers) == 1, f"expected exactly one licence classifier: {classifiers}"
    assert "Apache" in declared, declared
    assert "Apache" in classifiers[0], classifiers[0]


# --- the generated helper shim ----------------------------------------------
#
# The shim used to be a heredoc inside install-helper.sh, which meant it only
# ever existed on a machine where somebody had already run the installer as
# root - nowhere a test could reach it. Generating it with a script makes it
# something that can be produced in a tmp directory and read, so these tests
# check the actual artefact rather than the script that writes it.


@pytest.fixture
def shim(tmp_path):
    """The shim as build-helper.sh writes it with no interpreter argument."""

    def build(*args):
        out = tmp_path / "glimta-scan-helper"
        subprocess.run(
            ["sh", str(BUILD_HELPER), str(out), *args],
            check=True,
            capture_output=True,
            text=True,
        )
        return out

    return build


@pytest.mark.linux_only(reason="the packaging scripts: packaging/build-helper.sh generates the privileged shim under sh")
def test_the_default_interpreter_is_the_system_python(shim):
    """No argument means a packaged installation, where glimta is importable by
    /usr/bin/python3. Pinned exactly: a shebang is one string that either names
    an interpreter that exists or silently makes the helper unrunnable."""
    first_line = shim().read_text(encoding="utf-8").splitlines()[0]
    assert first_line == "#!/usr/bin/python3 -I"


@pytest.mark.linux_only(reason="the packaging scripts: the two privileged shims are generated under sh")
@pytest.mark.parametrize("script", ["build-helper.sh", "build-authorize-helper.sh"])
def test_both_helpers_start_the_interpreter_in_isolated_mode(tmp_path, script):
    """-I: no PYTHON* variable, no per-user site directory and not the
    directory of the script decide what a helper imports. Run, not only read:
    the shim's own interpreter says what it was started with."""
    out = tmp_path / "helper"
    subprocess.run(["sh", str(BUILD_HELPER.parent / script), str(out), sys.executable], check=True)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == f"#!{sys.executable} -I"
    out.write_text(lines[0] + "\nimport sys\nprint(sys.flags.isolated, sys.path[0])\n", encoding="utf-8")
    (tmp_path / "glimta.py").write_text("", encoding="utf-8")
    said = subprocess.run([str(out)], check=True, capture_output=True, text=True, cwd=tmp_path,
                          env={**os.environ, "PYTHONPATH": str(tmp_path)}).stdout
    assert said.startswith("1 ") and str(tmp_path) not in said


@pytest.mark.linux_only(reason="the packaging scripts: packaging/build-helper.sh generates the privileged shim under sh")
def test_the_generated_shim_is_valid_python(shim):
    """The template is not Python until the placeholder is gone, so this fails
    on a substitution that did not happen as well as on a mangled body."""
    ast.parse(shim().read_text(encoding="utf-8"))


@pytest.mark.linux_only(reason="the packaging scripts: packaging/build-helper.sh generates the privileged shim under sh")
def test_the_shim_calls_the_helper_module_that_exists(shim):
    """Two halves of one claim: the shim names this module, and this module is
    real. Either alone would pass while the helper failed at run time - which
    is the moment it is running as root under pkexec."""
    body = shim().read_text(encoding="utf-8")
    assert "glimta.core.scanner.helper" in body
    assert "main" in body
    assert importlib.util.find_spec("glimta.core.scanner.helper") is not None


@pytest.mark.linux_only(reason="the packaging scripts: packaging/build-helper.sh generates the privileged shim under sh")
def test_no_placeholder_survives_the_substitution(shim):
    """`@` appears in the template only as `@PYTHON@`. A leftover one means sed
    matched nothing, and the file would still look plausible."""
    assert "@" not in shim().read_text(encoding="utf-8")


@pytest.mark.linux_only(reason="the packaging scripts: packaging/build-helper.sh generates the privileged shim under sh")
def test_a_given_interpreter_reaches_the_shebang(shim):
    """The other direction of the first test: a development install passes its
    virtualenv, and the shim has to carry that instead of the default."""
    interpreter = "/opt/glimta/.venv/bin/python"
    assert shim(interpreter).read_text(encoding="utf-8").splitlines()[0] == f"#!{interpreter} -I"


@pytest.mark.linux_only(reason="the packaging scripts: packaging/build-helper.sh generates the privileged shim under sh")
def test_the_shim_is_executable(shim):
    """0755, not 0775 or 0777: pkexec refuses a program others can write to, so
    the exact mode is part of whether the helper works at all."""
    assert stat.S_IMODE(shim().stat().st_mode) == 0o755


# --- dependency bounds ------------------------------------------------------


def test_every_runtime_dependency_carries_a_lower_bound():
    """A bare "fastapi" is a claim that every version ever published works, and
    nobody checked that. The bounds here were measured against Ubuntu 24.04's
    archive; this test is what notices a new dependency
    added without measuring one. Upper bounds are deliberately absent, so only
    the lower half is required."""
    for requirement in PYPROJECT["project"]["dependencies"]:
        name, sep, floor = requirement.partition(">=")
        assert sep, f"{requirement!r} has no lower bound"
        assert name.strip(), f"{requirement!r} has no package name"
        assert floor.strip()[:1].isdigit(), f"{requirement!r} has no version after >="


def test_every_optional_dependency_carries_a_lower_bound():
    """The optional groups are installed by the same pip and pin nothing less
    than the runtime ones do. [reload]'s floor is the version uvicorn[standard]
    itself asked for, so `pip install -e '.[reload]'` gives what dropping the
    extra took away."""
    for group, requirements in PYPROJECT["project"]["optional-dependencies"].items():
        for requirement in requirements:
            name, sep, floor = requirement.partition(">=")
            assert sep, f"{group}: {requirement!r} has no lower bound"
            assert name.strip(), f"{group}: {requirement!r} has no package name"
            assert floor.strip()[:1].isdigit(), (
                f"{group}: {requirement!r} has no version after >="
            )


def test_no_runtime_dependency_asks_for_an_extra():
    """"uvicorn[standard]" was measured, on Fedora, to cost five packages the
    application never calls: RPM turns the extra into a real Requires, which
    also silently overrode the spec's Recommends: python3-watchfiles. Debian
    ignores extras, so the .deb never showed it. Restoring an extra here would
    bring the mandatory five back on one distribution and not the other."""
    for requirement in PYPROJECT["project"]["dependencies"]:
        assert "[" not in requirement, (
            f"{requirement!r} asks for an extra; put what is needed in its own "
            "optional-dependencies group instead"
        )


# --- the desktop entry ------------------------------------------------------
#
# A .desktop file fails quietly by design: a malformed key, a missing trailing
# semicolon or a command that is not on PATH does not raise anything, it just
# means the launcher never appears - or appears and does nothing when clicked.
# Nobody notices until somebody opens their application menu, which is after
# the package shipped. These tests are the noise it does not make on its own.


# What each launcher is expected to say for the keys that differ between them.
# Everything else (Categories, the icon being a bare theme name) is asserted
# identically for both by the parametrised tests.
DESKTOP_EXPECT = {
    "net.glimta.Glimta.desktop": {"Name": "Glimta", "Exec": "glimta --detached"},
    "net.glimta.Glimta.Window.desktop": {
        "Name": "Glimta (Window)",
        "Exec": "glimta-desktop",
    },
}


@pytest.fixture(params=DESKTOP_FILES, ids=lambda p: p.name)
def desktop(request):
    """(path, parsed entry) for each launcher the packaging ships."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(request.param, encoding="utf-8")
    return request.param, parser


def test_the_desktop_entry_parses(desktop):
    path, cfg = desktop
    assert path.is_file(), f"{path.name} is missing"
    assert cfg.has_section("Desktop Entry")


def test_the_launcher_runs_a_command_the_package_installs(desktop):
    """Exec's first word has to name a console script from pyproject.toml. A
    launcher pointing at a command that does not exist is the failure this file
    is most likely to have and least likely to show: the menu entry appears,
    and clicking it does nothing at all. The base entry then adds --detached;
    the whole Exec line is pinned against DESKTOP_EXPECT."""
    path, cfg = desktop
    scripts = PYPROJECT["project"]["scripts"]
    exec_ = cfg["Desktop Entry"]["Exec"]
    assert exec_.split()[0] in scripts
    assert exec_ == DESKTOP_EXPECT[path.name]["Exec"]


def test_the_two_launchers_aim_at_the_two_right_entry_points():
    """glimta-scan prints a table and exits, so neither launcher aims at it.
    `glimta` serves the page and opens a browser; `glimta-desktop` is the GTK4
    window. One decision, in a file that knows nothing about either module."""
    scripts = PYPROJECT["project"]["scripts"]
    assert scripts["glimta"] == "glimta.web.serve:main"
    assert scripts["glimta-desktop"] == "glimta.desktop.main:main"


def test_categories_are_a_terminated_list_including_network(desktop):
    """The trailing semicolon is not decoration - Categories is a list type,
    and an unterminated one is malformed. Some environments drop the entry from
    the menu rather than complain."""
    path, cfg = desktop
    categories = cfg["Desktop Entry"]["Categories"]
    assert categories.endswith(";"), categories
    assert "Network" in categories.split(";")


def test_the_name_is_the_application_name(desktop):
    """What appears under the icon. The base entry is the plain "Glimta" the
    majority sees; the glimta-desktop package's is "Glimta (Window)" so the
    menu does not carry two identical names."""
    path, cfg = desktop
    assert cfg["Desktop Entry"]["Name"] == DESKTOP_EXPECT[path.name]["Name"]


def test_the_icon_is_a_theme_name_and_not_a_path(desktop):
    """Icon takes either an absolute path or a name to be looked up in the icon
    theme, and the two behave nothing alike: a path pins the file to one
    location and opts out of sizes, themes and the scalable render entirely.

    The extension half of this is caught by desktop-file-validate as an error;
    the path half is not, because a path is perfectly valid - just not what was
    decided here."""
    path, cfg = desktop
    icon = cfg["Desktop Entry"]["Icon"]
    assert "/" not in icon, f"Icon is a path, not a theme name: {icon}"
    assert not icon.endswith((".png", ".svg", ".xpm")), (
        f"Icon carries an extension: {icon}"
    )


def test_both_launchers_name_the_one_installed_icon(desktop):
    """One set of renders, installed by the base package. The window launcher
    names the same theme icon rather than shipping its own - which is why
    glimta-desktop depends on glimta and carries no hicolor files."""
    path, cfg = desktop
    assert cfg["Desktop Entry"]["Icon"] == ICON_NAME


def test_the_base_icon_name_is_its_own_basename_and_the_window_is_not():
    """The base launcher's Icon= equals its stem, which is what makes the nine
    install paths derivable from it. The window launcher cannot share the name
    net.glimta.Glimta.desktop - both land in /usr/share/applications and dpkg
    and rpm each reject a duplicate - so it borrows the Icon and takes its own
    basename."""
    base = configparser.ConfigParser(interpolation=None)
    base.read(DESKTOP, encoding="utf-8")
    assert base["Desktop Entry"]["Icon"] == ICON_NAME == DESKTOP.stem
    assert DESKTOP_WINDOW.stem != DESKTOP.stem


def test_desktop_file_validate_accepts_them():
    """The external opinion, for every launcher. Hints are tolerated - style
    advice, not validity - but anything the validator calls an error fails."""
    validator = shutil.which("desktop-file-validate")
    if validator is None:  # pragma: no cover - machine without desktop-file-utils
        pytest.skip("desktop-file-validate is not installed here")
    for path in DESKTOP_FILES:
        result = subprocess.run(
            [validator, str(path)], capture_output=True, text=True
        )
        output = result.stdout + result.stderr
        assert result.returncode == 0, f"{path.name}: {output}"
        assert "error:" not in output, f"{path.name}: {output}"


# --- the application icon ---------------------------------------------------
#
# The icons are the one part of the packaging that is not text. Nothing in a
# build reads them - install(1) copies bytes and does not care what they are -
# so a truncated export, a file resized to the wrong dimensions or a name that
# no longer matches the .desktop entry all survive the whole pipeline and show
# up as a blank space in somebody's application menu. These tests look at the
# files themselves.


METAINFO = ROOT / "packaging" / "net.glimta.Glimta.metainfo.xml"


def _metainfo():
    return ElementTree.parse(METAINFO).getroot()


def _words(text):
    return " ".join(text.split())


def test_the_metainfo_names_the_launcher_it_describes():
    """AppStream finds the application through its .desktop file: the
    component id, the file's own name and the launchable all have to say
    net.glimta.Glimta, and the launcher has to be the one the base package
    installs."""
    root = _metainfo()
    assert (root.tag, root.get("type")) == ("component", "desktop-application")
    component_id = root.findtext("id")
    assert METAINFO.name == f"{component_id}.metainfo.xml"
    launchable = root.find("launchable")
    assert launchable.get("type") == "desktop-id"
    assert launchable.text == f"{component_id}.desktop" == DESKTOP.name


def test_the_metainfo_says_what_the_packages_already_say():
    """No sentence of its own: the summary is pyproject.toml's description and
    the description is the spec's %description, paragraph by paragraph."""
    root = _metainfo()
    assert root.findtext("summary") == PYPROJECT["project"]["description"]
    paragraphs = [_words(p.text) for p in root.find("description").findall("p")]
    body = "\n".join(
        line for line in _spec_sections()["%description"].splitlines()
        if not line.startswith("#")
    )
    spec_paragraphs = [_words(part) for part in body.split("\n\n") if part.strip()]
    assert paragraphs == spec_paragraphs


def test_the_metainfo_provides_commands_the_package_installs():
    provided = {b.text for b in _metainfo().find("provides").findall("binary")}
    ordinary, _helpers = _console_scripts()
    assert provided == {"glimta", "glimta-scan", "glimta-scan-authorize"}
    assert provided <= set(ordinary)


def _png_size(path):
    """The dimensions a PNG actually has, read from its IHDR chunk.

    By hand rather than with Pillow, which is not a dependency of this project
    and is not installed on the development machine - a whole imaging library
    would be a lot to add for eight bytes at a fixed offset. The layout is
    defined by the format: an 8-byte signature, then IHDR's length and type,
    then width and height as big-endian uint32.
    """
    header = path.read_bytes()[:24]
    assert header[:8] == b"\x89PNG\r\n\x1a\n", f"{path.name} is not a PNG"
    assert header[12:16] == b"IHDR", f"{path.name} has no IHDR where one must be"
    return struct.unpack(">II", header[16:24])


@pytest.mark.parametrize(
    "png", sorted(ICON_PNG.glob("icon-*-*.png")), ids=lambda path: path.name
)
def test_every_icon_png_is_the_size_its_name_claims(png):
    """The filename is what decides which hicolor directory a render is
    installed into, and it is the only thing that decides it - nothing in
    either packaging opens the file. A 64x64 image exported into icon-teal-48
    would be installed as the 48x48 icon and quietly scaled by every desktop
    that loaded it.

    Squareness is checked with it. hicolor's directories name one number, and
    a non-square image in a 48x48 directory is a claim the file does not meet.
    """
    expected = int(png.stem.rsplit("-", 1)[1])
    assert _png_size(png) == (expected, expected)


def test_every_installed_size_has_a_render_to_install():
    """The other direction: the packagings loop over a list of sizes, and a
    size with no source file fails the build - on the test machine, minutes in,
    rather than here. Cheap to check, and it is the failure most likely to be
    introduced by editing a list rather than by touching the icons."""
    missing = [
        size for size in ICON_SIZES if not (ICON_PNG / f"icon-teal-{size}.png").is_file()
    ]
    assert not missing, f"no icon-teal render for: {missing}"


def test_the_scalable_icon_is_xml_with_a_square_viewbox():
    """The SVG is installed into hicolor's scalable/apps, where it is rendered
    at whatever size is asked for. Two things have to hold and neither is
    visible in a diff.

    That it parses: an SVG is served to a renderer, not to a validator, and a
    malformed one fails by drawing nothing.

    That its viewBox is square: everything in scalable/apps is drawn into a
    square box. This file was non-square once - 381.415 by 361.389 - which
    rendered as an icon with the plate touching the left and right edges and
    transparent bands above and below it. That is invisible until it is on a
    dock, so it is pinned here."""
    root = ElementTree.parse(ICON_SVG).getroot()
    assert root.tag.endswith("svg"), root.tag
    box = root.get("viewBox")
    assert box, "the scalable icon has no viewBox and cannot be scaled"
    _, _, width, height = (float(value) for value in box.replace(",", " ").split())
    assert width == height, f"viewBox is not square: {width} x {height}"


def test_the_vector_icon_is_plain_filled_shapes():
    """Another package draws its pictures from the installed file with a simple
    renderer: paths and circles, each filled with one colour, and nothing else."""
    root = ElementTree.parse(ICON_SVG).getroot()
    shapes = list(root)
    assert shapes and root.attrib.keys() == {"viewBox"}
    for shape in shapes:
        geometry = {"path": {"d"}, "circle": {"cx", "cy", "r"}}[shape.tag.rpartition("}")[2]]
        assert len(shape) == 0 and shape.attrib.keys() == geometry | {"fill"}
        assert re.fullmatch(r"#(?:[0-9a-f]{3}|[0-9a-f]{6})", shape.get("fill"))


def test_the_vector_icon_is_package_data_and_has_no_second_copy():
    """What a wheel holds of glimta.web, and the file every packaging installs
    as the scalable icon."""
    name = ICON_SVG.relative_to(ROOT).as_posix()
    patterns = PYPROJECT["tool"]["setuptools"]["package-data"]["glimta.web"]
    assert any(ICON_SVG in (ROOT / "glimta" / "web").glob(pattern) for pattern in patterns)
    for text in (_read("rules"), _spec(), _pkgbuild()):
        assert text.count(name) == 1 and "icon-teal.svg" not in text
    drawing = ICON_SVG.read_bytes()
    copies = [path for folder in ("glimta", "packaging") for path in (ROOT / folder).rglob("*.svg")
              if path != ICON_SVG and path.read_bytes() == drawing]
    assert copies == []


def test_every_packaging_installs_the_same_sizes():
    """One decision written in four files. debian/rules, glimta.spec and the
    AUR PKGBUILD each carry their own list, because no build system can read
    another's, and this is what notices when a size is added to one of them
    alone - a package that ships eight icons and one that ships nine, with
    nothing failing on either side.

    The PKGBUILD joined the comparison late and is the reason this test was
    renamed: it was written while the list already existed in three places,
    and until it was read here a size dropped from it would have shipped an
    Arch package with a hole in it and a green suite.

    The same shape as the tests below that check the /usr/bin helper removal
    in each packaging: one decision, tested once per place it has to be made."""
    in_rules = re.search(r"^ICON_SIZES\s*=\s*(.+)$", _read("rules"), re.M)
    assert in_rules, "no ICON_SIZES in debian/rules"
    in_spec = re.search(r"^for size in ([\d ]+);", _spec(), re.M)
    assert in_spec, "no icon size loop in the spec"
    # Indented, unlike the spec's - it sits inside package(). Anchored on the
    # loop rather than on the install line so that a list edited without the
    # loop being touched cannot slip past.
    in_pkgbuild = re.search(r"^\s*for size in ([\d ]+);", _pkgbuild(), re.M)
    assert in_pkgbuild, "no icon size loop in packaging/aur/PKGBUILD"

    debian = tuple(int(size) for size in in_rules.group(1).split())
    fedora = tuple(int(size) for size in in_spec.group(1).split())
    arch = tuple(int(size) for size in in_pkgbuild.group(1).split())
    assert debian == fedora == arch == ICON_SIZES


# --- the debian package -----------------------------------------------------
#
# Most of these are text assertions about the files rather than a build: they
# cannot tell you the package builds, but they hold the handful of decisions
# that are invisible in a diff and expensive to rediscover - which paths things
# land in, and the two lines whose absence would produce a package that
# installs cleanly and does not work. They were the whole story while the
# development machine was WSL2, which has no debhelper or dh-python, so
# test_the_package_actually_builds below skipped. Since the move to the
# Ubuntu 26 test machine that test runs a real dpkg-buildpackage, and these now
# back it up rather than stand in for it.


def _read(name):
    return (DEBIAN / name).read_text(encoding="utf-8")


def _field(control, name):
    """One field of debian/control, with its continuation lines joined."""
    lines = control.splitlines()
    for index, line in enumerate(lines):
        if line.startswith(f"{name}:"):
            value = [line.partition(":")[2]]
            for following in lines[index + 1 :]:
                if not following.startswith((" ", "\t")):
                    break
                value.append(following)
            return " ".join(value)
    raise AssertionError(f"no {name}: field in debian/control")


def test_the_helper_is_installed_under_libexec():
    """The path real.py's HELPER_PATH names and the polkit action authorises.
    Anywhere else and pkexec is asked to run a file that is not there."""
    line = _read("glimta.install")
    assert "usr/libexec" in line
    assert "glimta-scan-helper" in line


def test_the_authorize_helper_is_installed_under_libexec():
    """The second privileged program, at the path authorize.py's HELPER_PATH
    names and net.glimta.authorize authorises."""
    line = _read("glimta.install")
    assert "glimta-scan-authorize-helper" in line


def test_the_polkit_action_is_installed_where_polkit_looks():
    line = _read("glimta.install")
    assert "usr/share/polkit-1/actions" in line
    assert "net.glimta.scan.policy" in line


def test_the_authorize_polkit_action_is_installed_where_polkit_looks():
    line = _read("glimta.install")
    assert "net.glimta.authorize.policy" in line


def test_the_desktop_entry_is_installed_where_menus_look():
    line = _read("glimta.install")
    assert "usr/share/applications" in line
    assert "net.glimta.Glimta.desktop" in line


def test_the_metainfo_is_installed_where_software_centres_look():
    """By the base package, beside the launcher it names."""
    lines = _read("glimta.install").splitlines()
    assert "packaging/net.glimta.Glimta.metainfo.xml usr/share/metainfo" in lines


def test_the_debian_build_stages_the_icons_under_hicolor():
    """dh_install copies a file under its own basename and cannot rename one,
    so the nine renders - all called icon-teal-<size>.png - cannot be listed in
    debian/glimta.install at all: a glob there would install nine differently
    named files into a single directory. They are assembled into a finished
    tree in debian/rules instead, and that tree is installed in one line.

    This checks the staging half. Without it the .install line below copies a
    directory that was never built, and dh_install fails with a missing-file
    error that says nothing about icons."""
    rules = _read("rules")
    assert "icons/hicolor" in rules
    assert f"{ICON_NAME}.png" in rules, "the staged PNGs are not given the theme name"
    assert f"{ICON_NAME}.svg" in rules, "the scalable icon is not staged"


def test_the_staged_icon_tree_is_installed():
    """The other half. The tree can be built perfectly and go nowhere: nothing
    in debian/rules installs it, and a staged directory that is not named in
    the .install file is simply left behind in the build directory."""
    assert "debian/generated/icons usr/share" in _read("glimta.install")


def test_the_pyproject_build_plugin_is_a_build_dependency():
    """Found by the first real dpkg-buildpackage on the test machine, which
    stopped at configure: "PEP517 plugin dependencies are not available.
    Please Build-Depend on pybuild-plugin-pyproject." --buildsystem=pybuild
    reads pyproject.toml only when that plugin is installed; without it the
    build fails before it compiles anything, and nothing in this repository
    said the package was needed."""
    build_depends = _field(_read("control"), "Build-Depends")
    assert "pybuild-plugin-pyproject" in build_depends
    # Its partner, for the same reason - the buildsystem is useless alone.
    assert "dh-python" in build_depends


def test_every_python_runtime_dependency_is_also_a_build_dependency():
    """The test suite runs during the build and imports what the application
    imports, so anything in Depends is needed at build time too. Found the hard
    way: the first real dpkg-buildpackage collected eight test files straight
    into ModuleNotFoundError: No module named 'fastapi'.

    Written as a subset check rather than naming fastapi and uvicorn, so the
    next runtime dependency added to Depends is caught here instead of on the
    next machine that runs a build. Only python3-* entries are compared - iw
    and pkexec are not Python packages and nothing imports them."""
    control = _read("control")
    depends = {
        part.strip()
        for part in _field(control, "Depends").split(",")
        if part.strip().startswith("python3-")
    }
    build_depends = {part.strip() for part in _field(control, "Build-Depends").split(",")}
    missing = depends - build_depends
    assert not missing, f"in Depends but not Build-Depends: {sorted(missing)}"


def test_the_package_depends_on_iw_and_pkexec():
    """Neither is a Python dependency, so ${python3:Depends} will not find
    them, and neither failure is obvious: without iw there is nothing to scan
    with, without pkexec there is no way to be allowed to."""
    depends = _field(_read("control"), "Depends")
    assert "iw" in [part.strip() for part in depends.replace(",", " ").split()]
    assert "pkexec" in depends


def test_watchfiles_is_recommended_and_not_required():
    """Measured in step 4: it is imported inside watch_and_restart, reached
    only from --reload, and its absence is already handled. A Depends here
    would pull a package the application does not need to run."""
    control = _read("control")
    assert "watchfiles" in _field(control, "Recommends")
    assert "watchfiles" not in _field(control, "Depends")


def test_watchfiles_is_a_build_dependency_even_though_it_is_only_recommended():
    """The exception to the rule above, and the reason it is written down: a
    package can be optional to run and mandatory to build. The suite has a test
    that starts --reload for real and asserts the watcher thread comes up, and
    with watchfiles absent that code warns, continues, and fails the test -
    which is exactly what the second real dpkg-buildpackage did, because
    watchfiles was only ever in Recommends. (That test now skips, with a reason,
    where watchfiles is missing - Build-Depends is what makes the build run it.)

    Both halves are asserted together so neither drifts: dropping it from
    Build-Depends loses that test in the build, and promoting it to Depends makes every
    user install a package they need only for --reload."""
    control = _read("control")
    assert "python3-watchfiles" in _field(control, "Build-Depends")
    assert "watchfiles" not in _field(control, "Depends")

    spec = _spec()
    assert "python3-watchfiles" in _tag(spec, "BuildRequires")
    assert "python3-watchfiles" not in _tag(spec, "Requires")
    assert "python3-watchfiles" in _tag(spec, "Recommends")


def test_the_shim_is_generated_by_the_same_script_as_everything_else():
    """Not a heredoc in debian/rules. The point of build-helper.sh is that the
    packaged helper and the hand-installed one are one file with one history."""
    assert "packaging/build-helper.sh" in _read("rules")


def test_the_unprivileged_copy_of_the_helper_is_deleted():
    """pybuild makes a console script for every [project.scripts] entry,
    including the helper, and drops it in /usr/bin. That copy is not the one
    polkit authorises. Deleting it is one line in debian/rules that looks like
    housekeeping and is not, so it gets a test naming what it prevents."""
    rules = _read("rules")
    assert "rm -f debian/glimta/usr/bin/glimta-scan-helper" in rules


def test_the_authorize_helper_is_also_generated_and_its_unprivileged_copy_deleted():
    """The second privileged helper gets the same two-line treatment as the
    first: built by its own script, and its /usr/bin console-script copy
    deleted for the same reason."""
    rules = _read("rules")
    assert "packaging/build-authorize-helper.sh" in rules
    assert "rm -f debian/glimta/usr/bin/glimta-scan-authorize-helper" in rules


def test_every_console_script_is_shipped_or_a_deleted_helper_in_debian():
    """The Debian side of the check that would have caught glimta-scan-authorize
    here too. pybuild installs every [project.scripts] entry into
    debian/glimta/usr/bin; the ordinary commands ship from there, each -helper's
    copy is removed in debian/rules, and glimta-desktop is moved into its own
    binary package. Nothing fails a Debian build when an ordinary script is
    missing from a manifest - there is no per-file manifest for what pybuild
    installs - so this holds the two rules that do matter: every -helper is
    deleted, and no ordinary command is swept up by that deletion."""
    ordinary, helpers = _console_scripts()
    rules = _read("rules")
    deleted = set(re.findall(r"rm -f debian/glimta/usr/bin/([\w.-]+)", rules))
    moved = set(re.findall(r"mv debian/glimta/usr/bin/([\w.-]+)\b", rules))

    unremoved = helpers - deleted
    assert not unremoved, (
        f"-helper console scripts not deleted from debian/glimta/usr/bin: "
        f"{sorted(unremoved)}"
    )
    # An ordinary command stays in the base package unless it is deliberately
    # moved elsewhere (glimta-desktop -> glimta-desktop). One that is deleted
    # without being re-packaged would simply vanish from every .deb.
    vanished = (ordinary & deleted) - moved
    assert not vanished, (
        f"ordinary console scripts deleted from debian/glimta/usr/bin and not "
        f"moved into another package: {sorted(vanished)}"
    )


def test_the_postrm_removes_the_runtime_rule_only_on_remove_or_purge():
    """debian/glimta.postrm is this package's first maintainer script, and it
    exists for one file dpkg never installed: the polkit rule
    glimta-scan-authorize writes at runtime. Gated so an upgrade - not a
    removal - leaves a user's grant alone."""
    postrm = _read("glimta.postrm")
    assert "case \"$1\" in" in postrm
    assert "remove|purge)" in postrm
    assert "rm -f /etc/polkit-1/rules.d/45-glimta-scan.rules" in postrm


def test_the_postrm_matches_where_authorize_py_actually_writes():
    """The drift that would only show up on a machine that removes the
    package: the path a maintainer script deletes has to be the exact path
    the runtime code wrote."""
    from glimta.core.authorize import RULES_PATH

    assert RULES_PATH in _read("glimta.postrm")


# --- the glimta-desktop binary package -------------------------------------
#
# The window ships separately so the GUI stack - python3-gi, gir1.2-webkit-6.0
# and the WebKitGTK/GTK/libsoup libraries - never lands on a headless install.
# A Recommends would not do: APT installs Recommends by default.


def _control_stanzas():
    """debian/control split into paragraphs, keyed by the Source: or Package:
    value in each. Comment lines stay put - _field reads only continuation
    lines, so they do not interfere."""
    out, name = {}, None
    for para in _read("control").split("\n\n"):
        for line in para.splitlines():
            if line.startswith(("Source:", "Package:")):
                name = line.partition(":")[2].strip()
        if name is not None:
            out[name] = para
    return out


def test_debian_ships_glimta_desktop_as_its_own_binary_package():
    assert "glimta-desktop" in _control_stanzas(), (
        "no Package: glimta-desktop stanza in debian/control"
    )


def test_the_window_launcher_is_installed_by_the_desktop_package():
    line = _read("glimta-desktop.install")
    assert "usr/share/applications" in line
    assert "net.glimta.Glimta.Window.desktop" in line


def test_the_desktop_package_depends_on_the_base_package_and_the_gui_stack():
    depends = _field(_control_stanzas()["glimta-desktop"], "Depends")
    assert "glimta (= ${binary:Version})" in depends
    assert "python3-gi" in depends
    assert "gir1.2-webkit-6.0" in depends
    # /usr/bin/glimta-desktop is a python3 script; lintian's
    # python3-script-but-no-python3-dep was this line missing.
    assert "${python3:Depends}" in depends


def test_the_desktop_package_does_not_name_what_webkit_already_pulls():
    """glimta/desktop/main.py imports Gtk 4.0, but gir1.2-webkit-6.0 depends on
    gir1.2-gtk-4.0 - so the same call the uvicorn[standard] decision made: do
    not write a dependency another one already carries. gir1.2-glib-2.0 (Gio)
    is left out for the same reason, via python3-gi."""
    depends = _field(_control_stanzas()["glimta-desktop"], "Depends")
    assert "gir1.2-gtk-4.0" not in depends


def test_pybuild_installs_into_the_named_package_dir_not_debian_tmp():
    """With a second binary package present, pybuild's default flips to
    debian/tmp + a phantom debian/python3-glimta, and the carve-out below - and
    debian/glimta.install, which lists only extras - would both miss. Pinning
    --destdir keeps the single-package layout the rest of this file assumes."""
    assert "dh_auto_install --destdir=debian/glimta" in _read("rules")


def test_the_desktop_script_is_moved_into_its_own_package():
    """pybuild installs every [project.scripts] entry into debian/glimta/.
    Without this move glimta-desktop ships in the base package, drags no GUI
    stack behind it, and the split silently does nothing. `mv` and not `cp` so
    a renamed or absent script fails the build rather than mis-packaging; the
    two `test` lines then confirm both ends."""
    rules = _read("rules")
    assert (
        "mv debian/glimta/usr/bin/glimta-desktop "
        "debian/glimta-desktop/usr/bin/glimta-desktop" in rules
    )
    assert "test ! -e debian/glimta/usr/bin/glimta-desktop" in rules


def test_dh_missing_is_set_to_fail_the_build_on_an_unclaimed_file():
    """dh_missing only warns by default. --fail-missing turns a file no package
    picked up - a mistyped move above, a script renamed upstream - into a build
    failure instead of a silent mis-package. The packaging half of "no silent
    failures"."""
    assert "dh_missing --fail-missing" in _read("rules")


def test_the_copyright_file_names_the_licence():
    copyright_file = _read("copyright")
    assert "Apache-2.0" in copyright_file
    # Debian's rule: point at the common copy, do not paste the text again.
    assert "/usr/share/common-licenses/Apache-2.0" in copyright_file


def test_the_changelog_version_is_the_one_the_project_declares():
    """Two version numbers that must agree and are edited in different files.
    Parsed with dpkg's own tool rather than a regular expression, so a
    changelog that is malformed in some other way fails here too."""
    parser = shutil.which("dpkg-parsechangelog")
    if parser is None:  # pragma: no cover - machine without dpkg-dev
        pytest.skip("dpkg-parsechangelog is not installed here")
    result = subprocess.run(
        [parser, "-l", str(DEBIAN / "changelog"), "-S", "Version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == PYPROJECT["project"]["version"]


def _environ_without_venv():
    """A copy of os.environ with this project's virtualenv taken back out.

    dpkg-buildpackage inherits the environment it is called from, and pybuild
    then runs `python3.X -m build`. If a developer venv is active - PATH
    carrying its bin/, or VIRTUAL_ENV exported - that resolves to
    .venv/bin/python3.X, which has no `build` module, and the build fails at
    configure. The same build from a clean shell succeeds. A package build must
    not depend on whether a venv is active, so the test runs it the way CI
    would: without one.

    sys.prefix rather than VIRTUAL_ENV alone, because `.venv/bin/pytest` run
    directly does not export that variable but still puts sys.prefix inside the
    venv. PYTHONHOME goes too: it would point a subprocess Python at the wrong
    stdlib just as surely.
    """
    env = dict(os.environ)
    env.pop("VIRTUAL_ENV", None)
    env.pop("PYTHONHOME", None)
    if sys.prefix != sys.base_prefix:
        venv_bin = os.path.realpath(os.path.join(sys.prefix, "bin"))
        env["PATH"] = os.pathsep.join(
            entry
            for entry in env.get("PATH", "").split(os.pathsep)
            if entry and os.path.realpath(entry) != venv_bin
        )
    return env


#: pytest's closing line, "==== 850 passed, 2 skipped in 61.20s ====".
_PYTEST_SUMMARY = re.compile(r"^=+ (.*\b(?:passed|failed|errors?|skipped|deselected)\b.*) =+$", re.MULTILINE)


def _inner_summary(build_output: str) -> str:
    """The suite dh_auto_test ran inside the build, as its own closing line
    says it: the last such line in the output, or a sentence saying there
    was none."""
    found = _PYTEST_SUMMARY.findall(build_output)
    return found[-1] if found else "no pytest summary line in the build output"


#: A skip's reason as `pytest -rs` prints it (debian/rules passes -rs).
_PYTEST_SKIP = re.compile(r"^SKIPPED \[\d+\] .*$", re.MULTILINE)


def _inner_skips(build_output: str) -> list[str]:
    """Every skip reason the build's suite printed (-rs), in order."""
    return _PYTEST_SKIP.findall(build_output)


def test_the_inner_summary_is_the_last_pytest_closing_line():
    output = ("I: pybuild base:311: cd /src && python3.14 -m pytest /src/tests\n"
              "........s.\n"
              "=========================== short test summary info ============================\n"
              "SKIPPED [1] tests/test_packaging.py:900: rpmspec not installed\n"
              "============ 4022 passed, 1 skipped, 1 deselected in 1201.33s (0:20:01) ============\n"
              "   dh_auto_install -O--buildsystem=pybuild\n")
    assert _inner_summary(output) == "4022 passed, 1 skipped, 1 deselected in 1201.33s (0:20:01)"
    assert _inner_summary("dh_auto_test\n") == "no pytest summary line in the build output"
    assert _inner_skips(output) == ["SKIPPED [1] tests/test_packaging.py:900: rpmspec not installed"]
    assert _inner_skips("dh_auto_test\n") == []


def test_the_build_suite_reports_its_skip_reasons():
    """The suite dh_auto_test runs is given -rs, so the build log says why
    each test skipped, not only how many did."""
    rules = _read("rules")
    assert re.search(r"--test-args=\"[^\"]*-m pytest -rs ", rules), rules


@pytest.mark.packaging
def test_the_package_actually_builds(capsys):
    """The only test here that would prove anything, and since the move from
    WSL2 to the Ubuntu 26 test machine it can: WSL2 had no debhelper or
    dh-python and this skipped, saying what was missing rather than passing
    quietly and implying a build nobody ran. Where the tools exist it runs a
    real dpkg-buildpackage.

    Run with the developer virtualenv stripped from the environment (see
    _environ_without_venv): left in, pybuild's `python3.X -m build` finds
    .venv/bin/python3.X, which has no build module, and whether the suite is
    green comes down to whether somebody ran `source .venv/bin/activate`
    first."""
    if os.environ.get("DEB_BUILD_ARCH"):  # pragma: no cover - inside a build
        # dpkg-buildpackage runs the suite, and the build tools are present by
        # definition while it does. Without this the test would start a second
        # build inside the first one.
        pytest.skip("already running inside dpkg-buildpackage")
    missing = [tool for tool in ("dpkg-buildpackage", "dh", "dh_python3") if not shutil.which(tool)]
    if missing:  # pragma: no cover - machine without the Debian build tools
        pytest.skip(f"cannot build: {', '.join(missing)} not installed")
    # dpkg drops the .deb, .changes and .buildinfo in the parent directory,
    # which on the test machine is the root of a shared partition. Remove only
    # the ones this build creates, not anything already sitting there. The
    # glob is glimta[-_]* now, not glimta_*: there is also a
    # glimta-desktop_<version>_all.deb, and glimta_* does not match a hyphen.
    parent = ROOT.parent
    before = set(parent.glob("glimta[-_]*"))
    try:
        result = subprocess.run(
            ["dpkg-buildpackage", "-us", "-uc", "-b"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=_environ_without_venv(),
        )
        assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-4000:]
        # The build's output is captured, so a passing build used to say
        # nothing of the suite it ran inside it: the count is printed past
        # pytest's capture, into this run's own output.
        with capsys.disabled():
            print(f"\ninner suite (dh_auto_test): {_inner_summary(result.stdout + result.stderr)}")
            for line in _inner_skips(result.stdout + result.stderr):
                print(f"inner suite (dh_auto_test): {line}")

        # The carve-out in debian/rules really happened: the window script is
        # in the glimta-desktop .deb and NOT in the base one. A text test
        # cannot see a mis-package; this is what the `mv` and dh_missing
        # --fail-missing are ultimately guarding.
        dpkg_deb = shutil.which("dpkg-deb")
        if dpkg_deb:  # pragma: no branch - dpkg-deb ships with dpkg
            # By the names this build wrote down: an older .deb can lie beside them.
            built = [line.split()[0] for line in _read("files").splitlines()]
            desktop_deb, = [parent / name for name in built if name.startswith("glimta-desktop_") and name.endswith(".deb")]
            base_deb, = [parent / name for name in built if name.startswith("glimta_") and name.endswith(".deb")]
            listing = {
                deb: subprocess.run(
                    [dpkg_deb, "-c", str(deb)], capture_output=True, text=True
                ).stdout
                for deb in (desktop_deb, base_deb)
            }
            assert "usr/bin/glimta-desktop" in listing[desktop_deb], listing[desktop_deb]
            assert "usr/bin/glimta-desktop" not in listing[base_deb], listing[base_deb]
            # The one drawing arrives twice: for the program, and for the theme.
            for place in ("glimta/web/static/app-icon.svg", f"icons/hicolor/scalable/apps/{ICON_NAME}.svg"):
                assert place in listing[base_deb], listing[base_deb]
    finally:
        for artefact in parent.glob("glimta[-_]*"):
            if artefact not in before:
                artefact.unlink()


# --- the fedora package -----------------------------------------------------
#
# Same shape as the debian tests above and the same caveat: no rpmbuild here,
# so these read the file rather than building it. What they are for is the
# places where the .spec has to agree with something outside itself - the
# licence, the version, the two filenames it installs - because those are the
# disagreements that survive review.


def _spec():
    return SPEC.read_text(encoding="utf-8")


def _pkgbuild():
    return PKGBUILD.read_text(encoding="utf-8")


def _tag(spec, name):
    """Every value of a spec tag, e.g. all the Requires: lines."""
    return [
        line.partition(":")[2].strip()
        for line in spec.splitlines()
        if line.startswith(f"{name}:")
    ]


def test_the_spec_installs_the_helper_under_libexec():
    """As a macro, not a literal path: %{_libexecdir} is what makes the file
    land where HELPER_PATH says it is on a distribution that might move it."""
    assert "%{_libexecdir}/glimta-scan-helper" in _spec()


def test_the_spec_installs_the_authorize_helper_under_libexec():
    assert "%{_libexecdir}/glimta-scan-authorize-helper" in _spec()


def test_the_spec_installs_the_polkit_action():
    assert "net.glimta.scan.policy" in _spec()


def test_the_spec_installs_the_authorize_polkit_action():
    assert "net.glimta.authorize.policy" in _spec()


def test_the_spec_installs_the_desktop_entry():
    assert "net.glimta.Glimta.desktop" in _spec()


def test_the_spec_installs_the_window_launcher():
    assert "net.glimta.Glimta.Window.desktop" in _spec_sections()["%install"]


def test_the_spec_has_a_desktop_subpackage():
    """The Fedora side of the desktop split. dnf installs weak deps by
    default, so a Recommends would pull the GUI stack onto headless installs;
    a subpackage is opt-in. Mirrors debian/control's second Package: stanza.

    Checked against the parsed sections, not a substring: the spec's own
    comments mention "%files desktop", and `%%files` would match `%files`."""
    sections = _spec_sections()
    assert "%package desktop" in sections, "no %package desktop in the spec"
    assert "%files desktop" in sections, "no %files desktop in the spec"


def test_the_desktop_subpackage_requires_the_base_and_the_gui_stack():
    block = _spec_sections()["%package desktop"]
    assert "%{name} = %{version}-%{release}" in block
    assert "python3-gobject" in block
    assert "webkitgtk6.0" in block
    # gtk4 is pulled by webkitgtk6.0 and deliberately not named - the same rule
    # debian/control follows.
    assert "gtk4" not in block


def test_the_files_desktop_section_carries_the_script_and_its_launcher():
    """The mirror of the .deb's move. %pyproject_save_files classifies modules
    and not executables, so glimta-desktop is claimed here by hand. Drop this
    block and the build fails with an unpackaged file - or someone moves the
    line into the main %files and the window ships on headless servers."""
    sections = _spec_sections()
    assert "%files desktop" in sections, "the spec has no %files desktop section"
    block = sections["%files desktop"]
    assert "%{_bindir}/glimta-desktop" in block
    assert "net.glimta.Glimta.Window.desktop" in block
    # A real %files line, not a comment mentioning the path (the spec's own
    # notes escape it as %%{_bindir}/... which would substring-match).
    main_files = {
        line.strip()
        for line in _spec_sections()["%files"].splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert "%{_bindir}/glimta-desktop" not in main_files


def _spec_sections():
    """The spec split into its %-sections, keyed by the section name.

    Needed because the icon paths have to appear in two different places and
    mean different things there: a path in %install puts a file in the build
    root, a path in %files puts it in the package. Searching the whole file
    would let either one satisfy a test meant for the other.

    A header with a bare subpackage name - `%files desktop`, `%package desktop`
    - gets its own key. A header with a flag - `%files -f %{pyproject_files}` -
    stays the main section.
    """
    names = ("%description", "%package", "%prep", "%generate_buildrequires", "%build",
             "%install", "%check", "%postun", "%files", "%changelog")
    sections, current = {}, None
    for line in _spec().splitlines():
        head = line.split(" ", 1)[0]
        if head in names:
            rest = line[len(head):].strip()
            current = f"{head} {rest}" if rest and not rest.startswith("-") else head
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    return {name: "\n".join(body) for name, body in sections.items()}


def _spec_preamble():
    """The spec up to the first %package - where the MAIN package's tags live.
    A subpackage's Requires: sit in its own %package block; they are not the
    main package's, and not build-time either (%check does not import the
    desktop module)."""
    return _spec().split("\n%package", 1)[0]


def test_the_spec_both_installs_and_packages_the_icons():
    """Two sections, two different failures, and each one is a build error
    rather than a bad package - which is the good case, but only if both lines
    are there. A file installed into the build root and left out of %files
    fails the build as an unpackaged file; a %files entry with nothing behind
    it fails it as a missing file. Neither is caught by the other's test."""
    sections = _spec_sections()
    assert "icons/hicolor" in sections["%install"]
    assert f"{ICON_NAME}.png" in sections["%install"]
    assert f"{ICON_NAME}.svg" in sections["%install"]
    assert (
        f"%{{_datadir}}/icons/hicolor/*/apps/{ICON_NAME}.*" in sections["%files"]
    ), "the icons are installed but not packaged"


def test_the_rpm_requires_the_theme_that_owns_the_icon_directories():
    """rpm requires every directory in a payload to have an owning package,
    and /usr/share/icons/hicolor/<size>/apps belongs to hicolor-icon-theme.
    Not a runtime dependency in any real sense - the theme lookup needs no
    package to find a file - which is exactly why it is easy to leave out and
    worth a test naming the reason.

    debian/control deliberately has no counterpart; dpkg has no concept of
    directory ownership, and says so in a comment where somebody would
    otherwise add one to match this."""
    assert "hicolor-icon-theme" in _tag(_spec(), "Requires")


def test_the_rpm_requires_iw_and_polkit():
    """polkit rather than pkexec: on Fedora the binary is assumed to come from
    that package. Assumed - the spec says so in a comment, and the check
    belongs on the Fedora machine, since this one has no rpm at all."""
    requires = _tag(_spec(), "Requires")
    assert "iw" in requires
    assert "polkit" in requires


def test_every_python_requirement_is_also_a_build_requirement():
    """The Fedora half of the same rule. %check runs the suite in a minimal
    buildroot, so what Requires lists, BuildRequires needs too. The .rpm has
    never been built; this is here because the .deb failed exactly this way,
    and the two packagings should not have to learn it separately.

    Scoped to the main package's preamble: the glimta-desktop subpackage's
    python3-gobject is a runtime Requires only - %check does not import the
    desktop module - so it is deliberately not a BuildRequires and must not be
    read as one here."""
    requires = {r for r in _tag(_spec_preamble(), "Requires") if r.startswith("python3-")}
    build_requires = set(_tag(_spec(), "BuildRequires")) | _generated_build_requires()
    missing = requires - build_requires
    assert not missing, f"in Requires but not BuildRequires: {sorted(missing)}"


def _generated_build_requires():
    """What %pyproject_buildrequires adds, by its python3- name: the build
    backend and the runtime dependencies of pyproject.toml. Empty when the spec
    does not generate them, so the tests that use this then fall back to the
    BuildRequires written out by hand."""
    generate = _spec_sections().get("%generate_buildrequires", "")
    if "%pyproject_buildrequires" not in generate:
        return set()
    names = [re.split(r"[<>=!~\[; ]", dep, maxsplit=1)[0]
             for dep in [*PYPROJECT["build-system"]["requires"], *PYPROJECT["project"]["dependencies"]]]
    return {f"python3-{name.lower().replace('_', '-')}" for name in names}


def test_the_spec_generates_its_python_build_requirements():
    """%generate_buildrequires asks pyproject.toml rather than a copy of it:
    the build backend, whatever that backend asks for itself (wheel, on
    Enterprise Linux 10's setuptools), and the runtime dependencies %check
    imports. -R would drop the runtime ones, and the suite would not collect."""
    generate = _spec_sections()["%generate_buildrequires"]
    assert "%pyproject_buildrequires" in generate
    assert "-R" not in generate


def test_the_build_backend_is_a_build_requirement_in_both_packagings():
    """The build dependency neither packaging file explains, because neither
    one names the thing that needs it: pyproject.toml's [build-system] points
    build-backend at setuptools.build_meta, and %pyproject_wheel and pybuild
    call whatever it names. Both files therefore carry a bare
    python3-setuptools with nothing pointing back at the reason, which is what
    makes it the one build dependency that can be deleted and read as tidying.

    It was missing from exactly one of them. The hardware test recorded the
    spec without it, and the fix never landed - the Fedora machine had the
    package installed by hand, so the omission could not fail there again, and
    the test above does not reach it either: setuptools is not in Requires, and
    Requires is what that one compares against.

    Derived from pyproject.toml rather than spelled out, so replacing the build
    system fails here instead of leaving both packagings asking for the backend
    of a build nobody runs any more."""
    backend = PYPROJECT["build-system"]["build-backend"]
    # "setuptools.build_meta" -> the distribution is the part before the dot,
    # and Debian and Fedora happen to agree on the python3- prefix for it.
    package = f"python3-{backend.partition('.')[0].replace('_', '-')}"

    assert package in set(_tag(_spec(), "BuildRequires")) | _generated_build_requires(), (
        f"{package} is neither a BuildRequires in {SPEC.name} nor generated from pyproject.toml"
    )
    build_depends = {part.strip() for part in _field(_read("control"), "Build-Depends").split(",")}
    assert package in build_depends, f"{package} is not a Build-Depends in debian/control"


def test_the_desktop_validator_is_a_build_dependency_in_both_packagings():
    """The other build dependency that exists for a test rather than for the
    build, and the one whose absence is invisible:
    test_desktop_file_validate_accepts_it skips when desktop-file-validate is
    not installed, so a packaging that forgets the tool still builds green
    while the only external opinion on the .desktop file quietly goes
    unasked. The spec listed it from the start and debian/control did not,
    which meant one file was validated on Fedora and not on Debian.

    Deliberately this pair and not "the two packagings ask for the same test
    tools": the suite reaches for dpkg-parsechangelog and rpmspec too, and
    those are exactly the tools each side is right not to have."""
    tool = "desktop-file-utils"
    assert tool in _tag(_spec(), "BuildRequires"), f"{tool} is not a BuildRequires in {SPEC.name}"
    build_depends = {part.strip() for part in _field(_read("control"), "Build-Depends").split(",")}
    assert tool in build_depends, f"{tool} is not a Build-Depends in debian/control"


def test_the_spec_installs_packages_and_validates_the_metainfo():
    """Fedora's guidelines: an application that ships AppStream metadata runs
    appstream-util validate-relax on it, with libappstream-glib to build, and
    validates its .desktop files with desktop-file-validate - here explicitly
    in %check, not only through the suite's own test, which skips without the
    tool."""
    sections = _spec_sections()
    path = "%{_metainfodir}/net.glimta.Glimta.metainfo.xml"
    assert f"packaging/net.glimta.Glimta.metainfo.xml %{{buildroot}}{path}" in sections["%install"]
    assert path in sections["%files"]
    check = sections["%check"]
    assert f"appstream-util validate-relax --nonet %{{buildroot}}{path}" in check
    for launcher in DESKTOP_FILES:
        assert f"desktop-file-validate %{{buildroot}}%{{_datadir}}/applications/{launcher.name}" in check
    assert "libappstream-glib" in _tag(_spec(), "BuildRequires")


def test_the_spec_and_pyproject_name_the_same_licence():
    """Third place the licence is written, after pyproject.toml and
    debian/copyright. This is the one most likely to be forgotten."""
    assert _tag(_spec(), "License") == [PYPROJECT["project"]["license"]["text"]]


def test_the_spec_version_matches_pyproject():
    """The spec hard-codes its version, because %(...) expands at spec-parse
    time - before %prep, with no source tree in reach - so reading
    pyproject.toml from the spec would quietly yield nothing. This test is what
    makes the copy safe: it is the automation the comment in the spec promises,
    and it fails the moment the two drift."""
    assert _tag(_spec(), "Version") == [PYPROJECT["project"]["version"]]


#: Where else the version is written by hand, each as (file, the pattern that
#: finds it, how often it stands there). The first match of a list that grows
#: at its top is its newest entry.
VERSION_PLACES = {
    "README: the package files": (
        "README.md", r"glimta(?:-desktop)?[_-](\d+\.\d+\.\d+)(?:_all\.deb|-1\.fc\d+\.noarch\.rpm)", 4),
    "PKGBUILD: pkgver": ("packaging/aur/PKGBUILD", r"^pkgver=(\S+)$", 1),
    ".SRCINFO: pkgver": ("packaging/aur/.SRCINFO", r"^\tpkgver = (\S+)$", 1),
    ".SRCINFO: the source": (
        "packaging/aur/.SRCINFO", r"^\tsource = \S+/v(\d+\.\d+\.\d+)/glimta-\1\.tar\.gz$", 1),
    "metainfo: the newest release": (
        "packaging/net.glimta.Glimta.metainfo.xml", r"<releases>\s*<release version=\"([^\"]+)\"", 1),
    "spec: the newest changelog entry": (
        "packaging/rpm/glimta.spec", r"^%changelog\n\* .+ - (\S+)-1$", 1),
}


@pytest.mark.parametrize("path, pattern, count", VERSION_PLACES.values(), ids=VERSION_PLACES.keys())
def test_every_hand_written_version_is_the_declared_one(path, pattern, count):
    """Nothing builds these from pyproject.toml and nothing refuses a build in
    which one of them was forgotten: the README would name files that a release
    does not have, and the AUR package would fetch the one before."""
    found = re.findall(pattern, (ROOT / path).read_text(encoding="utf-8"), re.M)
    assert found == [PYPROJECT["project"]["version"]] * count


def test_the_spec_generates_the_shim_with_the_shared_script():
    assert "packaging/build-helper.sh" in _spec()


def test_the_spec_generates_the_authorize_shim_with_the_shared_script():
    assert "packaging/build-authorize-helper.sh" in _spec()


def test_the_spec_deletes_the_unprivileged_helper_copy():
    """The same removal as debian/rules, for the same reason. Two packagings,
    one decision, and it has to be made twice - so it is tested twice."""
    assert "rm -f %{buildroot}%{_bindir}/glimta-scan-helper" in _spec()


def test_the_spec_deletes_the_unprivileged_authorize_helper_copy():
    assert "rm -f %{buildroot}%{_bindir}/glimta-scan-authorize-helper" in _spec()


def test_every_console_script_is_packaged_or_a_deleted_helper_in_the_spec():
    """The class of failure that a Fedora build finds and a Debian build does
    not. [project.scripts] makes a console script, %pyproject_install writes it
    to %{_bindir}, %pyproject_save_files does not classify it (modules, not
    executables), and if no %files line claims it rpmbuild's check-files step
    aborts: "Installed (but unpackaged) file(s) found". dh_install only warns,
    so glimta-scan-authorize was missing from the spec's %files for a long
    time and only the first Fedora 44 rpmbuild caught it.

    Derived from pyproject.toml: every ordinary console script must appear as
    %{_bindir}/<name> in some %files section, and every -helper must be deleted
    in %install instead. A script added to [project.scripts] next is held to
    one or the other here rather than on the next Fedora build."""
    ordinary, helpers = _console_scripts()
    sections = _spec_sections()

    packaged = set()
    for name, body in sections.items():
        if name != "%files" and not name.startswith("%files "):
            continue
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            match = re.fullmatch(r"%\{_bindir\}/([\w.-]+)", stripped)
            if match:
                packaged.add(match.group(1))
    deleted = set(
        re.findall(r"rm -f %\{buildroot\}%\{_bindir\}/([\w.-]+)", _spec())
    )

    missing = ordinary - packaged
    assert not missing, (
        f"console scripts installed by %pyproject_install but named in no "
        f"%files section: {sorted(missing)}"
    )
    unremoved = helpers - deleted
    assert not unremoved, (
        f"-helper console scripts left in %{{_bindir}}: {sorted(unremoved)}"
    )
    both = packaged & deleted
    assert not both, f"console scripts both packaged and deleted: {sorted(both)}"


def test_the_spec_postun_removes_the_rule_only_on_full_removal():
    """%postun's $1 is the count of this package's name left installed
    afterwards; 0 means a full removal and anything else means an upgrade,
    whose own %post already ran and whose grant must survive."""
    postun = _spec_sections()["%postun"]
    assert '$1" -eq 0' in postun
    assert "rm -f %{_sysconfdir}/polkit-1/rules.d/45-glimta-scan.rules" in postun


def test_the_spec_postun_matches_where_authorize_py_actually_writes():
    from glimta.core.authorize import RULES_PATH

    assert RULES_PATH.replace("/etc", "%{_sysconfdir}") in _spec()


def test_rpmspec_can_parse_the_spec():
    """The external opinion again, when the machine can give one. Text
    assertions cannot see a syntax error; rpmspec -P can."""
    parser = shutil.which("rpmspec")
    if parser is None:  # pragma: no cover - machine without rpm
        pytest.skip("rpmspec is not installed here (no rpm on this machine)")
    result = subprocess.run(
        [parser, "-P", str(SPEC)], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-2000:]


# --- the aur package ------------------------------------------------------
#
# Arch needs no second package: pacman does not install optdepends, so the GUI
# stack simply stays out until the user asks. makepkg is not on this machine:
# tools/verify-aur-pkgbuild.sh builds the package in a container, and these are
# the checks its text allows.


def test_the_pkgbuild_offers_the_gui_stack_as_optional():
    pkgbuild = _pkgbuild()
    assert "python-gobject:" in pkgbuild, "python-gobject not in optdepends"
    assert "webkitgtk-6.0:" in pkgbuild, "webkitgtk-6.0 not in optdepends"
    # gtk4 pulled by webkitgtk-6.0 - not named, same rule as the .deb and .rpm.
    assert "'gtk4:" not in pkgbuild and '"gtk4:' not in pkgbuild


def test_the_pkgbuild_installs_the_window_launcher():
    assert "net.glimta.Glimta.Window.desktop" in _pkgbuild()


# --- the authorize helper and its install scriptlet (AUR) -------------------


def test_the_pkgbuild_builds_and_ships_the_authorize_helper():
    pkgbuild = _pkgbuild()
    assert "packaging/build-authorize-helper.sh" in pkgbuild
    assert '"$pkgdir/usr/libexec/glimta-scan-authorize-helper"' in pkgbuild
    assert 'rm -f "$pkgdir/usr/bin/glimta-scan-authorize-helper"' in pkgbuild
    assert "net.glimta.authorize.policy" in pkgbuild


def test_every_console_script_is_shipped_or_a_deleted_helper_in_the_pkgbuild():
    """Arch ships whatever package() leaves in $pkgdir: `python -m installer`
    writes every [project.scripts] console script into $pkgdir/usr/bin and
    there is no %files-style manifest to keep in step, so glimta-scan-authorize
    is packaged automatically - the gap the .spec had could not exist here. The
    one thing package() still does by hand is delete each -helper's /usr/bin
    copy; this holds that against pyproject.toml so a third helper is covered
    the day it is declared. tools/verify-aur-pkgbuild.sh checks the built
    package for the same paths."""
    ordinary, helpers = _console_scripts()
    pkgbuild = _pkgbuild()
    deleted = set(re.findall(r'rm -f "\$pkgdir/usr/bin/([\w.-]+)"', pkgbuild))

    unremoved = helpers - deleted
    assert not unremoved, (
        f"-helper console scripts not deleted from $pkgdir/usr/bin in the "
        f"PKGBUILD: {sorted(unremoved)}"
    )
    vanished = ordinary & deleted
    assert not vanished, (
        f"ordinary console scripts deleted from $pkgdir/usr/bin and never "
        f"re-installed: {sorted(vanished)}"
    )


def test_the_pkgbuild_declares_the_install_scriptlet():
    assert re.search(r"^install=glimta\.install$", _pkgbuild(), re.M)


AUR_INSTALL = ROOT / "packaging" / "aur" / "glimta.install"


def _aur_install():
    return AUR_INSTALL.read_text(encoding="utf-8")


def test_the_aur_install_scriptlet_removes_the_runtime_rule_in_post_remove():
    """post_remove() only - pacman calls it solely on a full `pacman -R`, never
    on an upgrade, so there is no $1-style guard to write here (unlike the
    .deb's postrm and the .rpm's %postun, which both get one script for both
    events)."""
    text = _aur_install()
    assert "post_remove()" in text
    assert "/etc/polkit-1/rules.d/45-glimta-scan.rules" in text


def test_the_aur_install_scriptlet_matches_where_authorize_py_actually_writes():
    from glimta.core.authorize import RULES_PATH

    assert RULES_PATH in _aur_install()


def test_the_srcinfo_carries_the_install_scriptlet():
    """.SRCINFO is generated from the PKGBUILD by makepkg --printsrcinfo, so a
    field added to the PKGBUILD that never reaches .SRCINFO is a stale file
    AUR itself would build from - see tools/verify-aur-pkgbuild.sh."""
    srcinfo = (ROOT / "packaging" / "aur" / ".SRCINFO").read_text(encoding="utf-8")
    assert "\tinstall = glimta.install" in srcinfo


def test_the_aur_checksum_is_of_this_version_and_the_same_in_both_files():
    """The checksum belongs to one release's file. Left behind by a version
    change it stops every build at makepkg's integrity check, so the PKGBUILD
    names the file it is of; SKIP stands there until the new file exists."""
    (written,) = re.findall(r"^sha256sums=\('(\w+)'\)$", _pkgbuild(), re.M)
    srcinfo = (ROOT / "packaging" / "aur" / ".SRCINFO").read_text(encoding="utf-8")
    assert re.findall(r"^\tsha256sums = (\w+)$", srcinfo, re.M) == [written]
    if written != "SKIP":
        assert re.fullmatch(r"[0-9a-f]{64}", written)
        named = re.findall(r"^# sha256 of glimta-(\S+)\.tar\.gz:\nsha256sums=", _pkgbuild(), re.M)
        assert named == [PYPROJECT["project"]["version"]]


# --- the launchers and the polkit prompts in every translated language -------
#
# A translated interface with an English menu entry and an English password
# prompt is half a translation. For every locale file other than
# English: both .desktop files carry Comment[<lang>], Keywords[<lang>] and -
# where the English entry has one - GenericName[<lang>]; Name stays the brand
# and is not localised. Both polkit policies carry a <description> and a
# <message> with xml:lang="<lang>". Plain loops over the languages that have
# a file, so English alone produces no SKIPPED line; the proof below feeds a
# synthetic language the files do not have.

POLICIES = (
    ROOT / "packaging" / "polkit" / "net.glimta.scan.policy",
    ROOT / "packaging" / "polkit" / "net.glimta.authorize.policy",
)
XML_LANG = "{http://www.w3.org/XML/1998/namespace}lang"


def _translated_languages() -> list[str]:
    from glimta import i18n

    return [lang for lang in i18n.available() if lang != "en"]


def _desktop_language_problems(path: Path, lang: str) -> list[str]:
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read(path, encoding="utf-8")
    entry = cfg["Desktop Entry"]
    problems = []
    for field in ("Comment", "Keywords") + (("GenericName",) if "GenericName" in entry else ()):
        if not entry.get(f"{field}[{lang}]", "").strip():
            problems.append(f"{path.name}: no {field}[{lang}]")
    if f"Name[{lang}]" in entry:
        problems.append(f"{path.name}: Name[{lang}] - the name is the brand and is not translated")
    keywords = entry.get(f"Keywords[{lang}]", "").strip()
    if keywords and not keywords.endswith(";"):
        problems.append(f"{path.name}: Keywords[{lang}] must end in ;")
    return problems


def _policy_language_problems(path: Path, lang: str) -> list[str]:
    problems = []
    for action in ElementTree.parse(path).getroot().iter("action"):
        for tag in ("description", "message"):
            found = [e for e in action.findall(tag) if e.get(XML_LANG) == lang and (e.text or "").strip()]
            if not found:
                problems.append(f"{path.name}: {action.get('id')} has no <{tag} xml:lang=\"{lang}\">")
    return problems


def test_every_launcher_speaks_each_translated_language():
    for lang in _translated_languages():
        for path in DESKTOP_FILES:
            assert _desktop_language_problems(path, lang) == [], lang


def test_every_polkit_prompt_speaks_each_translated_language():
    for lang in _translated_languages():
        for path in POLICIES:
            assert _policy_language_problems(path, lang) == [], lang


def test_the_package_language_gates_bite_on_a_language_the_files_lack(tmp_path, monkeypatch):
    """The proof: a synthetic locale nobody packaged yet has to fail both
    gates, and the problems have to name what is missing."""
    from synthetic_locale import faithful_copy, synthetic_locale

    synthetic_locale(tmp_path, monkeypatch, "xx", faithful_copy())
    assert _translated_languages() == ["xx"]
    with pytest.raises(AssertionError):
        test_every_launcher_speaks_each_translated_language()
    with pytest.raises(AssertionError):
        test_every_polkit_prompt_speaks_each_translated_language()
    assert "net.glimta.Glimta.desktop: no Comment[xx]" in _desktop_language_problems(DESKTOP, "xx")
    assert "net.glimta.Glimta.Window.desktop: no GenericName[xx]" in _desktop_language_problems(DESKTOP_WINDOW, "xx")
    assert _policy_language_problems(POLICIES[0], "xx") == [
        'net.glimta.scan.policy: net.glimta.scan has no <description xml:lang="xx">',
        'net.glimta.scan.policy: net.glimta.scan has no <message xml:lang="xx">',
    ]


def test_the_desktop_language_gate_refuses_a_translated_name(tmp_path):
    entry = tmp_path / "x.desktop"
    entry.write_text("[Desktop Entry]\nType=Application\nName=Glimta\nName[xx]=Glimtax\nComment=c\nComment[xx]=k\n"
                     "Keywords=a;\nKeywords[xx]=b\n", encoding="utf-8")
    assert _desktop_language_problems(entry, "xx") == [
        "x.desktop: Name[xx] - the name is the brand and is not translated",
        "x.desktop: Keywords[xx] must end in ;",
    ]
