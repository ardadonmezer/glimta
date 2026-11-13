"""A made-up translation for the i18n gates to bite on.

The gates in tests/test_i18n.py and tests/test_glossary.py run over every
locale file in glimta/locales/. While English is the only one they pass
without looking at anything, and a gate that has never failed proves
nothing. Each gate therefore has a second test that feeds it a synthetic
locale with exactly one thing wrong and expects it to be caught. The
synthetic locale lives in the test's temporary directory, never in the
package: `glimta/locales/` is what ships.

A faithful copy of English is the starting point - a translation that is
"correct" in every way a gate can see - so a test can break one thing and
know that is the thing the gate found.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from glimta import i18n

ENGLISH: dict = json.loads(
    (Path(i18n.__file__).resolve().parent / "locales" / "en.json").read_text(encoding="utf-8")
)


def faithful_copy() -> dict:
    """English again, under another name: passes every gate until edited."""
    return copy.deepcopy(ENGLISH)


def synthetic_locale(tmp_path, monkeypatch, lang: str, messages: dict, *, english: dict | None = None) -> dict:
    """Point glimta.i18n at a locales directory holding English (the real
    file's content, or ``english``) and ``messages`` as ``<lang>.json``.
    Undone with the monkeypatch. Returns ``messages``."""
    (tmp_path / "en.json").write_text(
        json.dumps(ENGLISH if english is None else english, ensure_ascii=False), encoding="utf-8"
    )
    (tmp_path / f"{lang}.json").write_text(json.dumps(messages, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(i18n, "LOCALES_DIR", tmp_path)
    return messages
