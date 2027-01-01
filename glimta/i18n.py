"""Looking up user-facing text.

Every sentence Glimta shows lives in `locales/<lang>.json`, not in the code -
including the English ones. There is no "the English is in the source and the
rest are translations": English is a locale like any other, so a missing key
behaves the same way in every language and nothing can be translated except
by editing a file the glossary governs.

The files are read from disk on each request rather than cached at import.
That is the same lifecycle the page itself has, and it is deliberate: the
server already serves a page it re-reads while holding routes it fixed at
startup, and a locale cached at startup would add a third thing that can be
older than the other two. Reading is a few hundred microseconds for a file
this size.

Language selection may come from the environment (LANGUAGE, LC_ALL,
LC_MESSAGES, LANG - see resolve()) - on Windows from the user's display
languages instead - which the mock
fixture rule forbids for `--mock`. The distinction is deliberate: mock mode
changes WHICH DATA is on screen and so has to be visible on the command line;
a language changes how it is worded and cannot mislead anyone about the
measurement.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

from glimta import plurals

log = logging.getLogger(__name__)

LOCALES_DIR = Path(__file__).resolve().parent / "locales"
DEFAULT_LANG = "en"

def _read(path: Path) -> dict | None:
    """The file as a mapping, or None when it is unreadable, not JSON, or JSON
    that is not an object (a list, a string): none of those is a locale."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


#: Languages with a locale file - only what has been written down so far.
def available() -> list[str]:
    """The languages whose file is a JSON object. A file that is not one is
    not a language: it is listed nowhere and resolve() never picks it, so a
    damaged `de.json` leaves a German system in English rather than with a
    page tagged "de" that says everything in English. One warning names it."""
    languages = []
    for path in sorted(LOCALES_DIR.glob("*.json")):
        if _read(path) is None:
            from glimta.core.logline import locale_file  # here: only a damaged file needs it

            log.warning("a locale file is not a JSON object and is ignored: %s", locale_file(path.name))
        else:
            languages.append(path.stem)
    return languages


def load(lang: str) -> dict:
    """One locale, or an empty mapping when there is no readable file."""
    return _read(LOCALES_DIR / f"{lang}.json") or {}


def requested(argv: list[str] | None = None) -> str | None:
    """The ``--lang`` value in a command line, read before any parser exists.

    The entry points choose the language BEFORE they build their argparse
    parser, so ``--help`` is in the language asked for and not in whatever
    the parser was built under. argparse cannot be asked first - it would
    need the help texts to exist already - so this reads
    the one option by hand: ``--lang de`` or ``--lang=de``, the last one
    winning as argparse would decide. ``None`` when the flag is absent;
    ``argv`` None means the process's own arguments, as parse_args reads
    them. The parsed value is applied again afterwards, so the rare form
    this does not see (an abbreviation argparse accepts, ``--la de``) still
    sets the language of everything printed after the parse.
    """
    args = sys.argv[1:] if argv is None else argv
    found = None
    for index, arg in enumerate(args):
        if arg == "--":
            break
        if arg == "--lang" and index + 1 < len(args):
            found = args[index + 1]
        elif arg.startswith("--lang="):
            found = arg[len("--lang="):]
    return found


def _normalize(value: str | None) -> str | None:
    """A locale-style value as a language tag: ``tr_TR.UTF-8`` -> ``tr-tr``,
    ``de_DE@euro`` -> ``de-de``, ``TR`` -> ``tr``. The codeset and the
    modifier say nothing about the language; locale files are named in
    lower case. None for an empty value."""
    if not value:
        return None
    tag = value.strip().split("@")[0].split(".")[0].replace("_", "-").lower()
    return tag or None


def _supported(value: str | None, known: set[str]) -> str | None:
    """The language of one value if it has a file - exactly, or by its base
    (``de-de`` -> ``de``) - else None."""
    tag = _normalize(value)
    if tag is None:
        return None
    if tag in known:
        return tag
    base = tag.split("-")[0]
    return base if base in known else None


#: The C locale, under the names a system gives it ("C.UTF-8" included).
_C_LOCALE = {"c", "posix"}


#: GetUserPreferredUILanguages' flag for names like "sv-SE".
_MUI_LANGUAGE_NAME = 0x8


def windows_ui_languages() -> list[str]:
    """The user's preferred display languages as Windows lists them,
    first choice first, in MUI_LANGUAGE_NAME form (``["sv-SE", "en-US"]``).
    Empty when the list cannot be read - a failing call, no such function,
    not Windows - never an exception: the language then falls back to
    English like any other unreadable source."""
    try:
        import ctypes
        from ctypes import wintypes

        from glimta.core.windll import system_dll

        function = system_dll("kernel32", use_last_error=True).GetUserPreferredUILanguages
        function.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.ULONG),
                             wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG)]
        function.restype = wintypes.BOOL
        count, size = wintypes.ULONG(0), wintypes.ULONG(0)
        # Twice: the first call says how long the list is, the second fills it.
        if not function(_MUI_LANGUAGE_NAME, ctypes.byref(count), None, ctypes.byref(size)):
            return []
        buffer = ctypes.create_unicode_buffer(size.value)
        if not function(_MUI_LANGUAGE_NAME, ctypes.byref(count), buffer, ctypes.byref(size)):
            return []
        # A run of names, each ending in NUL, the whole ending in another.
        return [name for name in buffer[: size.value].split("\0") if name]
    except Exception:  # noqa: BLE001 - see the docstring
        log.debug("the Windows display languages could not be read", exc_info=True)
        return []


def _resolve_windows(known: set[str], ui_languages) -> str:
    """Windows: the first preferred display language that has a file,
    exactly or by its base language, else English. No environment
    variable is read, and the region and number formats are not asked:
    the language is the one the user reads Windows in."""
    try:
        languages = list(ui_languages())
    except Exception:  # noqa: BLE001 - a source that fails is no source
        log.debug("the display languages could not be read", exc_info=True)
        languages = []
    for entry in languages:
        found = _supported(entry, known) if isinstance(entry, str) else None
        if found:
            return found
    return DEFAULT_LANG


def resolve(requested: str | None = None, *, windows: bool | None = None, ui_languages=None) -> str:
    """Which language to use: the flag, then the environment, then English.

    On Windows (``windows`` None means "is this Windows?"), the flag, then
    the user's preferred display languages (``ui_languages``, a function
    returning them; default windows_ui_languages), then English - see
    _resolve_windows. Everywhere else, as follows.

    The environment is read the way gettext reads it: LANGUAGE (a colon
    list, the first entry with a file wins), then the first of LC_ALL,
    LC_MESSAGES, LANG that is set. LANGUAGE is ignored when that locale is
    C or POSIX - or none is set, which is C - as gettext ignores it there.
    A LANGUAGE with no supported entry leaves the decision to the locale.

    A value is read as a locale name: ``tr_TR.UTF-8``, ``de_DE@euro`` and
    ``TR`` are Turkish, German and Turkish - a regional tag falls back to its
    base language, so a user does not have to know which variants happen to
    exist. A language with no file is English; so is a flag naming one (the
    flag is not passed over for the environment).
    """
    known = set(available())
    if requested:
        return _supported(requested, known) or DEFAULT_LANG
    if (sys.platform == "win32") if windows is None else windows:
        return _resolve_windows(known, ui_languages or windows_ui_languages)

    locale = next((os.environ[name] for name in ("LC_ALL", "LC_MESSAGES", "LANG") if os.environ.get(name)), None)
    is_c = locale is None or _normalize(locale) in _C_LOCALE
    if not is_c:
        for entry in os.environ.get("LANGUAGE", "").split(":"):
            found = _supported(entry, known)
            if found:
                return found
    return _supported(locale, known) or DEFAULT_LANG


class Translator:
    """Text in one language, falling back to English and then to the key.

    Returning the key is deliberate: an untranslated string should be visible
    and searchable, not an empty space that looks like a rendering bug.
    """

    def __init__(self, lang: str = DEFAULT_LANG) -> None:
        self.lang = lang
        self.messages = load(lang)
        self.fallback = load(DEFAULT_LANG) if lang != DEFAULT_LANG else self.messages

    def __call__(self, key: str, **params) -> str:
        value = self.messages.get(key)
        if value is None:
            value = self.fallback.get(key, key)
        if isinstance(value, dict):
            value = self._plural(value, params.get("count", 0), key)
        return value.format(**params) if params else value

    def _plural(self, forms: dict, count, key: str) -> str:
        """Pick a form by CLDR category.

        Falling back to "other" when the chosen category is absent covers the
        case where the text came from English while the language is another:
        every language has "other", and a form that exists is better than a
        key.
        """
        category = plurals.category(self.lang, count)
        return forms.get(category) or forms.get(plurals.OTHER) or key


_current = Translator()


def use(lang: str | None) -> Translator:
    """Set the language for this process. Called once, from the entry points."""
    global _current
    _current = Translator(resolve(lang))
    return _current


def current() -> Translator:
    return _current


def t(key: str, **params) -> str:
    """The one function the rest of the code calls."""
    return _current(key, **params)
