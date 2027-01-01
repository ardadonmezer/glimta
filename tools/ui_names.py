"""docs/guide/ui-names.json: every name the guide quotes, as each language
the app ships shows it.

Hedy writes a page, button or field name as it is on the user's screen, in
the screen's language (contract 5.7, client.locale). The guide names them in
English, in double quotes; this table gives each of those names in every
locale, read from the locale files rather than translated by hand, and the
server keeps a copy. A desk tool: never installed.

    .venv/bin/python -m tools.ui_names            # write the table
    .venv/bin/python -m tools.ui_names --check    # exit 1 if it is stale

A quote finds its locale key in one of four ways:

- an en.json value (either form of a plural);
- an en.json value that ends in "…" or in one placeholder, typed in the
  guide with "..." in its place ("Choose file...", "Saved to ...");
- an en.json value with its placeholders filled in with numbers ("5 min"
  for "{minutes} min");
- a recipe of COMPOSED, for the few quotes built from part of a value.

A label the screen has renamed since is in RENAMED until the guide is rewritten.

Each language gets that key's value worked the same way: the same numbers
filled in (the plural form chosen for the language), every other
placeholder and a closing "…" written "...", as the guide writes them. A
quote that finds no key, or keys whose values differ in some language, is
an error: the table would otherwise give Hedy a name the screen may not
show.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from glimta import plurals

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "guide" / "linux.md"
TABLE = ROOT / "docs" / "guide" / "ui-names.json"
LOCALES_DIR = ROOT / "glimta" / "locales"

#: A name in the guide: anything in straight double quotes on one line.
QUOTED = re.compile(r'"([^"\n]+)"')
_PLACEHOLDER = re.compile(r"\{(\w+)\}")
_TAIL = re.compile(r"(…|\{\w+\})$")

#: The guide's quotes built from part of a value, as
#: (key, placeholders filled in, cut). The cut keeps
#:   "label" - the text before the value's first ":"
#:   "head"  - the text before the value's first " ("
#:   "stop"  - the value without its closing full stop
#: tests/test_guide.py's GUIDE_QUOTES_NOT_IN_EN lists the same quotes.
COMPOSED = {
    "Auto-scan: n/24": ("web.autoscan_strip", {"done": "n", "max": "24"}, None),
    "Turn n of 11": ("web.snapshots_turn_measurement", {"turn": "n", "total": "11"}, "head"),
    "Hedy credit left this month": ("web.license_credit", {}, "label"),
    "Hedy requests today": ("web.license_daily", {}, "label"),
    "Devices in use": ("web.license_slots", {}, "label"),
    "Trial — ends <date>": ("license.trial_active", {"date": "<date>"}, "stop"),
    "v0.2.1": ("web.footer_version", {"version": "0.2.1"}, None),
}

#: Labels the screen has renamed since the guide was written: the guide's
#: quote, and the name each language had for it. The guide and its table stay
#: as they are until the guide itself is rewritten; the entry goes then.
#: tests/test_guide.py's GUIDE_QUOTES_NOT_IN_EN lists them as "STALE?".
RENAMED: dict[str, dict[str, str]] = {}

_CUTS = {
    None: lambda text: text,
    "label": lambda text: text.split(":", 1)[0].strip(),
    "head": lambda text: text.split(" (", 1)[0].strip(),
    "stop": lambda text: text[:-1] if text.endswith(".") else text,
}


class UiNamesError(ValueError):
    """The table cannot be made: names the quote and what is wrong."""


def guide_quotes(text: str) -> list[str]:
    """The guide's quoted names, each once, in the order they first appear."""
    return list(dict.fromkeys(QUOTED.findall(text)))


def load_locales(directory: Path = LOCALES_DIR) -> dict[str, dict]:
    """Every locale file of ``directory`` by language; en first."""
    locales = {path.stem: json.loads(path.read_text(encoding="utf-8"))
               for path in sorted(directory.glob("*.json"))}
    if "en" not in locales:
        raise UiNamesError(f"no en.json in {directory}")
    return locales


def _forms(value) -> list[tuple[str | None, str]]:
    """(plural form or None, text) for a locale value."""
    if isinstance(value, dict):
        return list(value.items())
    return [(None, value)] if isinstance(value, str) else []


def _numbers_in(template: str, quote: str) -> dict[str, int] | None:
    """The numbers that fill ``template``'s placeholders to make ``quote``."""
    names = _PLACEHOLDER.findall(template)
    if not names or len(set(names)) != len(names):
        return None
    pattern = "".join(
        re.escape(part) if i % 2 == 0 else r"(\d+)" for i, part in enumerate(_PLACEHOLDER.split(template)))
    found = re.fullmatch(pattern, quote)
    return dict(zip(names, map(int, found.groups()))) if found else None


def _sources(quote: str, en: dict) -> list[tuple]:
    """Every way ``quote`` is an en.json value: (key, plural form, how, numbers)."""
    out = []
    for key, value in en.items():
        for form, text in _forms(value):
            if text == quote:
                out.append((key, form, "same", None))
            elif _TAIL.search(text) and _TAIL.sub("...", text) == quote:
                out.append((key, form, "dots", None))
            else:
                numbers = _numbers_in(text, quote)
                if numbers is not None:
                    out.append((key, form, "numbers", numbers))
    return out


def _dots(text: str) -> str:
    """Placeholders and a closing ellipsis as the guide writes them."""
    text = _PLACEHOLDER.sub("...", text)
    return text[:-1] + "..." if text.endswith("…") else text


def _value(locales: dict, lang: str, key: str, quote: str):
    if key not in locales[lang]:
        raise UiNamesError(f"{quote!r}: {lang}.json has no {key}")
    return locales[lang][key]


def _render(locales: dict, lang: str, quote: str, source: tuple) -> str:
    key, form, how, numbers = source
    value = _value(locales, lang, key, quote)
    if isinstance(value, dict):
        if numbers is not None and "count" in numbers:
            form = plurals.category(lang, numbers["count"])
        if form not in value:
            raise UiNamesError(f"{quote!r}: {lang}.json {key} has no {form!r} form")
        value = value[form]
    elif not isinstance(value, str):
        raise UiNamesError(f"{quote!r}: {lang}.json {key} is not text")
    if how == "numbers":
        missing = set(_PLACEHOLDER.findall(value)) - set(numbers)
        if missing:
            raise UiNamesError(f"{quote!r}: {lang}.json {key} has placeholders {sorted(missing)} "
                               "the guide gives no number for")
        return _PLACEHOLDER.sub(lambda m: str(numbers[m.group(1)]), value)
    return _dots(value) if how == "dots" else value


def _composed(locales: dict, lang: str, quote: str) -> str:
    key, fills, cut = COMPOSED[quote]
    value = _value(locales, lang, key, quote)
    if not isinstance(value, str):
        raise UiNamesError(f"{quote!r}: {lang}.json {key} is not text")
    for name, fill in fills.items():
        value = value.replace("{%s}" % name, fill)
    value = _CUTS[cut](value)
    if _PLACEHOLDER.search(value):
        raise UiNamesError(f"{quote!r}: {lang}.json {key} leaves {value!r} with a placeholder")
    return value


def build(guide_text: str | None = None, locales_dir: Path | None = None) -> dict[str, dict[str, str]]:
    """{language: {the guide's name: the name on that language's screen}},
    every language with a locale file, every quoted name of the guide."""
    text = GUIDE.read_text(encoding="utf-8") if guide_text is None else guide_text
    locales = load_locales(locales_dir or LOCALES_DIR)
    quotes = guide_quotes(text)
    unused = sorted((set(COMPOSED) | set(RENAMED)) - set(quotes))
    if unused:
        raise UiNamesError(f"recipes for quotes the guide no longer has: {unused}")
    table = {lang: {} for lang in locales}
    for quote in quotes:
        if quote in COMPOSED:
            if _composed(locales, "en", quote) != quote:
                raise UiNamesError(f"{quote!r}: its recipe gives {_composed(locales, 'en', quote)!r} in English")
            for lang in locales:
                table[lang][quote] = _composed(locales, lang, quote)
            continue
        sources = _sources(quote, locales["en"])
        if quote in RENAMED:
            if sources or set(RENAMED[quote]) != set(locales):
                raise UiNamesError(f"{quote!r}: listed as renamed, but en.json has it, or a language is missing")
            for lang in locales:
                table[lang][quote] = RENAMED[quote][lang]
            continue
        if not sources:
            raise UiNamesError(f"{quote!r}: no en.json value and no recipe")
        for lang in locales:
            names = {_render(locales, lang, quote, source): source[0] for source in sources}
            if len(names) > 1:
                raise UiNamesError(f"{quote!r} is ambiguous in {lang}: "
                                   + ", ".join(f"{key} = {name!r}" for name, key in sorted(names.items())))
            table[lang][quote] = next(iter(names))
    return table


def render(table: dict) -> str:
    return json.dumps(table, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.ui_names", description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="only say whether the table is current")
    args = parser.parse_args(argv)
    try:
        text = render(build())
    except UiNamesError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    current = TABLE.read_text(encoding="utf-8") if TABLE.is_file() else None
    if args.check:
        if current != text:
            print(f"{TABLE.relative_to(ROOT)} is stale: run python -m tools.ui_names", file=sys.stderr)
            return 1
        return 0
    if current != text:
        TABLE.write_text(text, encoding="utf-8")
        print(f"written: {TABLE.relative_to(ROOT)}")
    else:
        print(f"unchanged: {TABLE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
