"""A guard for development: no start on the user's own directories.

A program started to try something out - by a test, a script, a session that
runs by itself - reads and writes the same files as the Glimta of whoever is
logged in, unless it is told otherwise, and a server refreshes the licence it
finds there. ``GLIMTA_REQUIRE_OWN_DIRS`` turns forgetting that into a refusal:
while it is set (to anything but nothing), a start goes on only when

- both directories were given: the variables that decide them on this platform
  (glimta.core.dirs) hold values that count there, and
- nothing Glimta would keep under them is, symlinks followed, in the default
  places under the user's home.

Otherwise require_own_dirs() writes one line to standard error and ends the
process with EXIT_NOT_OWN_DIRS. Each entry point calls it before anything
else. Not set, it asks nothing and looks at nothing.

The line is for whoever set the variable, so it is English here and no text of
glimta/locales/.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from glimta.core import dirs, streams

#: The guard's own variable. Not one of the XDG variables: other programs read
#: those, and a session that sets this one still needs them as they are.
REQUIRE_ENV = "GLIMTA_REQUIRE_OWN_DIRS"

#: EX_CONFIG of sysexits.h; no command of this package uses it otherwise.
EXIT_NOT_OWN_DIRS = 78


def require_own_dirs() -> None:
    """Return, or end the process with one line (see the module)."""
    if not os.environ.get(REQUIRE_ENV):
        return
    line = refusal()
    if line is not None:
        print(line, file=streams.err())
        sys.exit(EXIT_NOT_OWN_DIRS)


def refusal() -> str | None:
    """Why this process may not start with the directories it has, on one
    line; None when it may."""
    defaults = _default_places()
    data = [dirs.records_root(), dirs.scans_dir(), dirs.sites_dir(), dirs.hedy_dir()]
    config = [dirs.private_root(), dirs.license_file(), dirs.intro_file()]
    data_env, config_env = dirs.given_by()
    problems = [_problem(env, places, defaults) for env, places in ((data_env, data), (config_env, config))]
    if problems == [None, None]:
        return None
    said = [f"{kind} {_plain(places[0])} ({env}: {problem or 'given'})"
            for kind, places, env, problem in (("data directory", data, data_env, problems[0]),
                                               ("config directory", config, config_env, problems[1]))]
    return f"glimta: not started, {REQUIRE_ENV} is set: " + ", ".join(said)


def _problem(env: str, places: list[Path], defaults: list[Path]) -> str | None:
    if not dirs.is_given(env):
        return "not given"
    try:
        inside = any(place.resolve().is_relative_to(default) for place in places for default in defaults)
    except (OSError, RuntimeError):  # a loop of links, or a directory that may not be looked into
        return "cannot be resolved"
    return "in a default place" if inside else None


def _default_places() -> list[Path]:
    """Where Glimta keeps its files when nobody says otherwise, resolved: under
    the home the environment names and under the one the system has for this
    user, with what stands there as a link followed as well."""
    found = []
    for home in filter(None, (Path.home(), _system_home())):
        found += dirs.default_places(home)
    resolved = []
    for place in found:
        try:
            resolved.append(place.resolve())
        except (OSError, RuntimeError):
            resolved.append(place)
    return resolved


def _system_home() -> Path | None:
    """The home directory in the system's list of users, whatever HOME says.
    None on Windows, whose own folders dirs.default_places() asks for."""
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError):
        return None


def _plain(path: Path) -> str:
    """A path on one line, whatever its name holds."""
    return "".join(c if c.isprintable() else "?" for c in str(path))
