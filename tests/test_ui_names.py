"""docs/guide/ui-names.json, the guide's names in every language
(tools/ui_names.py).

The server gives Hedy this table so that a name is written as the user's
screen shows it. It is made from the guide and the locale files, never by
hand: a label changed in a locale, or a name added to the guide, leaves the
committed table stale, and the first test says so.
"""

from __future__ import annotations

import json
import shutil

import pytest

from glimta import i18n
from tools import ui_names
from tools.ui_names import GUIDE, TABLE, UiNamesError, build, guide_quotes, render


def _table() -> dict:
    return json.loads(TABLE.read_text(encoding="utf-8"))


def test_the_table_is_the_generators_output():
    assert TABLE.read_text(encoding="utf-8") == render(build()), "stale: run python -m tools.ui_names"


def test_every_quoted_name_of_the_guide_is_in_every_language():
    table = _table()
    assert sorted(table) == sorted(i18n.available())
    quotes = guide_quotes(GUIDE.read_text(encoding="utf-8"))
    assert len(quotes) > 100
    for lang, names in table.items():
        assert sorted(set(quotes) - set(names)) == [], lang
        assert sorted(set(names) - set(quotes)) == [], lang
        assert all(isinstance(name, str) and name for name in names.values()), lang
    # English is the guide itself
    assert table["en"] == {quote: quote for quote in quotes}


def test_names_as_the_screens_show_them():
    table = _table()
    assert table["de"]["History"] == "Verlauf" and table["tr"]["History"] == "Geçmiş"
    assert table["sv"]["Activate this computer"] == "Aktivera den här datorn"
    # an option with its number, the plural form chosen for the language
    assert table["tr"]["5 min"] == "5 dk" and table["de"]["30 seconds"] == "30 Sekunden"
    # a placeholder is "..." wherever the language puts it
    assert table["tr"]["Areas of ..."] == "... sahasının alanları"
    assert table["sv"]["Choose file..."] == "Välj fil..."
    # a recipe
    assert table["de"]["Devices in use"] == "Belegte Geräte"
    assert table["tr"]["Trial — ends <date>"] == "Deneme — bitiş: <date>"


def _locales_copy(tmp_path):
    directory = tmp_path / "locales"
    shutil.copytree(ui_names.LOCALES_DIR, directory)
    return directory


def _relabel(directory, lang, key, value):
    path = directory / f"{lang}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data[key] = value
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def test_a_label_changed_in_a_locale_makes_the_table_stale(tmp_path):
    """The synthetic proof of the first test: one German label changed, and
    the table the generator makes is no longer the committed one."""
    locales = _locales_copy(tmp_path)
    assert build(locales_dir=locales) == _table()
    _relabel(locales, "de", "web.nav_history", "Chronik")
    changed = build(locales_dir=locales)
    assert changed["de"]["History"] == "Chronik"
    assert render(changed) != TABLE.read_text(encoding="utf-8")


def test_a_name_with_two_translations_is_refused(tmp_path):
    """"Stop" is two keys (auto-scan's and the snapshot's); while they agree
    the name is one, when a language tells them apart it is an error."""
    locales = _locales_copy(tmp_path)
    _relabel(locales, "de", "web.snapshots_stop", "Abbrechen")
    with pytest.raises(UiNamesError, match=r"'Stop' is ambiguous in de: .*web\.snapshots_stop = 'Abbrechen'"):
        build(locales_dir=locales)


def test_a_quote_with_no_source_is_refused():
    text = GUIDE.read_text(encoding="utf-8") + '\n- "Press here"\n'
    with pytest.raises(UiNamesError, match="'Press here': no en.json value and no recipe"):
        build(guide_text=text)


def test_a_recipe_for_a_quote_the_guide_dropped_is_refused():
    text = GUIDE.read_text(encoding="utf-8").replace('"Devices in use"', "Devices in use")
    with pytest.raises(UiNamesError, match="no longer has: \\['Devices in use'\\]"):
        build(guide_text=text)


def test_a_renamed_label_keeps_its_old_name_until_the_guide_drops_it(tmp_path, monkeypatch):
    """The list may hold only what the guide still quotes and no screen says.
    The guide has no such label now, so this one is the test's own."""
    old = {lang: f"The old name ({lang})" for lang in ui_names.load_locales()}
    monkeypatch.setattr(ui_names, "RENAMED", {"The old name": old})
    text = GUIDE.read_text(encoding="utf-8")
    assert build(guide_text=text + '- "The old name"\n')["tr"]["The old name"] == old["tr"]
    locales = _locales_copy(tmp_path)
    _relabel(locales, "en", "web.import_label", "The old name")
    with pytest.raises(UiNamesError, match="'The old name': listed as renamed"):
        build(guide_text=text + '- "The old name"\n', locales_dir=locales)
    with pytest.raises(UiNamesError, match="no longer has: \\['The old name'\\]"):
        build(guide_text=text)


def test_a_missing_key_in_a_locale_is_refused(tmp_path):
    locales = _locales_copy(tmp_path)
    path = locales / "sv.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["web.nav_live"]
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(UiNamesError, match="'Live': sv.json has no web.nav_live"):
        build(locales_dir=locales)


def test_check_mode(capsys):
    assert ui_names.main(["--check"]) == 0
