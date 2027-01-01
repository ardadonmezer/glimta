"""Has this version's opening been seen on this computer?

The web page plays an opening once per installed version - the first time
a server of that version serves a page on this machine, and never again
until the version changes. What is remembered is one small file beside the
licence state: ``<config home>/glimta/intro.json``, ``{"seen_version":
"<version>"}``. Configuration rather than data (it is about this
installation, not about any scan), hence the licence state's directory
(``license_state.state_path()``), not the recordings' - on Windows the
private folder, ``<private>\\intro.json`` (``glimta.core.dirs``).

Both directions are forgiving on purpose. Reading never raises: a missing,
unreadable or damaged file reads as "not seen", and the opening plays -
once, because the write that follows repairs the file. Writing swallows an
OSError and logs it: a read-only config directory must not turn a page
request into a 500 over a logo animation; the opening then plays again
next launch, which is the honest outcome of not being able to remember.

The write is atomic (``recording.atomic_write_text``: a ``.tmp`` sibling
and ``os.replace``), so a reader never sees a half-written file.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path

from glimta.core import dirs, jsontext
from glimta.core.inplace import read_text
from glimta.core.logline import kind_of
from glimta.core.recording import atomic_write_text
from glimta.core.securefile import make_dir
from glimta.version import UNKNOWN

log = logging.getLogger(__name__)

FILENAME = dirs.INTRO_FILENAME


def intro_path() -> Path:
    """``<config home>/glimta/intro.json`` - the licence state's directory
    (``glimta.core.dirs.intro_file``), derived on every call."""
    return dirs.intro_file()


def seen_version(path: Path | None = None) -> str | None:
    """The version whose opening this computer has seen, or None when no
    usable file says so. Never raises."""
    path = path or intro_path()
    try:
        # inplace.read_text: on Windows waits briefly for a write in progress.
        data = jsontext.loads(read_text(path, encoding="utf-8"))
    except (OSError, ValueError):
        return None
    value = data.get("seen_version") if isinstance(data, dict) else None
    return value if isinstance(value, str) else None


def mark_seen(version: str, path: Path | None = None) -> bool:
    """Remember that ``version``'s opening has been shown. False, with a log
    line, when the file could not be written; never raises."""
    path = path or intro_path()
    text = json.dumps({"seen_version": version}, indent=2) + "\n"
    try:
        make_dir(path.parent)
        atomic_write_text(path, text)
    except OSError as exc:
        log.warning("could not remember the opening for %s: %s", version, kind_of(exc))
        return False
    return True


@dataclass(frozen=True)
class Opening:
    """What the first page of a server process shows: the full opening
    (``splash``) or only the header's turn (``header_intro``). Never both;
    later pages get neither (that is the caller's FirstPage)."""

    splash: bool
    header_intro: bool


def first_page(version: str, path: Path | None = None) -> Opening:
    """Decide for the first page this process serves, and remember it.

    An uninstalled source tree reports ``UNKNOWN`` as its version: there is
    nothing to remember against, so nothing is written and only the header
    turns. A version already seen also only turns. Anything else - no file,
    a damaged one, another version - plays the opening and writes the
    version down, whether or not the write succeeds.
    """
    if version == UNKNOWN:
        return Opening(splash=False, header_intro=True)
    if seen_version(path) == version:
        return Opening(splash=False, header_intro=True)
    mark_seen(version, path)
    return Opening(splash=True, header_intro=False)
