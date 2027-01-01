"""Text lookup: the locale files and what happens when a key is not in them.

English is a locale like any other. There is no "the English lives in the code
and the rest are translations", so a missing key behaves identically in every
language, and nothing can be reworded except by editing a file the glossary
governs.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest

from glimta import i18n, plurals
from synthetic_locale import faithful_copy, synthetic_locale

PACKAGE = Path(i18n.__file__).resolve().parent
LOCALES = PACKAGE / "locales"
EN = json.loads((LOCALES / "en.json").read_text(encoding="utf-8"))


# --- the files --------------------------------------------------------------


def test_english_exists_and_is_flat():
    """Flat, dotted keys: the nesting would otherwise have to be reproduced by
    every consumer, including the JavaScript."""
    assert "en" in i18n.available()
    assert EN, "en.json is empty"
    # A value is a sentence, or a map of plural forms keyed by CLDR category.
    for key, value in EN.items():
        if isinstance(value, dict):
            assert set(value) <= set(plurals.CATEGORIES), key
            assert "other" in value, f"{key} has no 'other' form"
            assert all(isinstance(v, str) for v in value.values()), key
        else:
            assert isinstance(value, str), key
    # Hyphens are allowed because some keys END in a value the model produces
    # ("vht-on-2.4"), and a key that IS the code value needs no normalisation
    # step at lookup time - one fewer thing to get wrong in two languages.
    assert all(re.fullmatch(r"[a-z0-9_.-]+", k) for k in EN)


def test_every_locale_has_the_same_keys_as_english():
    """A language that is missing keys still works - they fall back - but the
    gap should be visible here rather than on someone's screen."""
    for lang in i18n.available():
        if lang == "en":
            continue
        missing = sorted(set(EN) - set(i18n.load(lang)))
        assert not missing, f"{lang}.json is missing: {missing[:5]}"


# --- gates for a second locale ----------------------------------------------
#
# Every file in glimta/locales/ other than English is checked against
# en.json. The checks are plain loops, not parametrize: with English alone
# they pass over nothing - and produce no SKIPPED line - and the test
# below each one feeds it a synthetic locale (tests/synthetic_locale.py)
# with one thing wrong, so "found nothing" is distinguishable from "looked
# at nothing". The missing-key check is the older test just above.

PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _translations() -> list[str]:
    return [lang for lang in i18n.available() if lang != "en"]


def _placeholders(text: str) -> set[str]:
    return set(PLACEHOLDER.findall(text))


def _plural_categories(lang: str) -> set[str]:
    """What plurals.py can ever answer for this language, over the frozen
    CLDR number set - the forms a translation has to provide, no more."""
    return {plurals.category(lang, int(n)) for n in PLURAL_CASES["cases"]["en"]}


def _extra_keys(messages: dict) -> list[str]:
    return sorted(set(messages) - set(EN))


def _shape_problems(messages: dict) -> list[str]:
    """Flat; a value is a sentence or a map of plural forms; and each
    key has the shape English gives it - plural where English is plural,
    plain where English is plain, since the code passes count= to one and
    not to the other."""
    problems = []
    for key, value in messages.items():
        source = EN.get(key)
        if source is None:
            continue  # the extra-key gate's finding, not this one's
        if isinstance(source, dict) != isinstance(value, dict):
            problems.append(f"{key}: {'plural' if isinstance(source, dict) else 'plain'} in English, "
                            f"{'plural' if isinstance(value, dict) else 'plain'} here")
        elif isinstance(value, dict):
            if not value or not all(isinstance(f, str) and f.strip() for f in value.values()):
                problems.append(f"{key}: a plural form is empty or not text")
        elif not isinstance(value, str):
            problems.append(f"{key}: not text")
    return problems


def _plural_form_problems(lang: str, messages: dict) -> list[str]:
    """The plural categories of each entry are exactly the ones the
    rule for this language can choose (de/sv/tr: one and other); a form the
    rule never picks is dead text, a form it picks and does not find falls
    back to "other" without anyone noticing."""
    expected = _plural_categories(lang)
    return [
        f"{key}: forms {sorted(value)}, the {lang} rule needs {sorted(expected)}"
        for key, value in messages.items()
        if isinstance(value, dict) and isinstance(EN.get(key), dict) and set(value) != expected
    ]


def _placeholder_problems(messages: dict) -> list[str]:
    """Placeholders: (i) no form names a placeholder English does not - the code
    passes English's names and str.format raises KeyError on any other;
    (ii) a plain sentence names exactly English's placeholders; (iii) in a
    plural entry every form carries every name, except that the counting
    name may be left out of the singular form: "{count}" by convention, and
    whichever name English itself leaves out of one of its forms ("1 area
    selected: {list}" against "{n} areas selected: {list}") - nine English
    entries write the 1 as a word or a digit, and a translation may too."""
    problems = []
    for key, value in messages.items():
        source = EN.get(key)
        if source is None or isinstance(source, dict) != isinstance(value, dict):
            continue  # the extra-key / shape gates' finding
        if isinstance(source, str):
            if _placeholders(value) != _placeholders(source):
                problems.append(f"{key}: placeholders {sorted(_placeholders(value))}, "
                                f"English has {sorted(_placeholders(source))}")
            continue
        forms = [_placeholders(form) for form in source.values()]
        allowed, everywhere = set().union(*forms), set.intersection(*forms)
        countable = (allowed - everywhere) | ({"count"} & allowed)
        for category, form in value.items():
            names = _placeholders(form)
            if names - allowed:
                problems.append(f"{key}[{category}]: unknown placeholder {sorted(names - allowed)}")
            missing = allowed - names
            if missing - countable:
                problems.append(f"{key}[{category}]: missing {sorted(missing - countable)}")
            if missing & countable and category != "one":
                problems.append(f"{key}[{category}]: {sorted(missing & countable)} may be left out "
                                "only in the singular form")
    return problems


#: What a translation must carry over letter for letter: a command-line
#: flag, a backticked fragment (the backticks included), a snake_case word
#: (a field name in prose, like schema_version; a {placeholder} is not one).
#: Program names (iw, polkit) are left to the glossary, not repeated here.
FLAG = re.compile(r"(?<![\w-])--[a-z][a-z-]*")
BACKTICKED = re.compile(r"`[^`]*`")
SNAKE_CASE = re.compile(r"\b[a-z]+_[a-z_]+\b")


def _identifiers(text: str) -> set[str]:
    without_placeholders = PLACEHOLDER.sub(" ", text)
    return (set(FLAG.findall(text)) | set(BACKTICKED.findall(text))
            | set(SNAKE_CASE.findall(without_placeholders)))


def _identifier_problems(messages: dict) -> list[str]:
    """Every identifier in an English form is in the translated form of
    the same category (or English's "other", when it has no such form)."""
    problems = []
    for key, value in messages.items():
        source = EN.get(key)
        if source is None or isinstance(source, dict) != isinstance(value, dict):
            continue  # the extra-key / shape gates' finding
        pairs = ([("", source, value)] if isinstance(source, str)
                 else [(f"[{c}]", source.get(c) or source["other"], f) for c, f in value.items()])
        for label, english, translated in pairs:
            missing = _identifiers(english) - _identifiers(translated)
            if missing:
                problems.append(f"{key}{label}: missing {sorted(missing)}")
    return problems


#: A suffix written straight onto a placeholder (Turkish "{area}'da",
#: "{name}in"; the Swedish genitive "{site}s") agrees with the placeholder's
#: content only by luck; the glossary asks for a noun after it or another
#: sentence shape. Every translation is read, not Turkish alone. A letter
#: English itself writes straight onto the same placeholder - the unit in
#: "{seconds}s" - is spelling the translation has to keep, so the same
#: adjacency in the English form is allowed; an apostrophe never is.
SUFFIX_ON_PLACEHOLDER = re.compile(r"\{(\w+)\}(['\u2019]?)([^\W\d_])")


def _suffix_problems(messages: dict, english: dict = EN) -> list[str]:
    problems = []
    for key, value in messages.items():
        source = english.get(key)
        for category, form in (value.items() if isinstance(value, dict) else [("", value)]):
            if not isinstance(form, str):
                continue
            english_form = (source.get(category) or source["other"]) if isinstance(source, dict) else (source or "")
            for name, apostrophe, letter in SUFFIX_ON_PLACEHOLDER.findall(form):
                if apostrophe or f"{{{name}}}{letter}" not in english_form:
                    problems.append(f"{key}{'[' + category + ']' if category else ''}: {form!r}")
                    break
    return problems


def test_no_translation_writes_a_suffix_onto_a_placeholder():
    for lang in _translations():
        assert _suffix_problems(i18n.load(lang)) == [], f"{lang}.json"


QUOTED = re.compile(r'"([^"]+)"')


def _by_value() -> dict[str, set[str]]:
    """English text -> the keys whose value (a plural's "other" form) is exactly it."""
    table: dict[str, set[str]] = {}
    for key, value in EN.items():
        table.setdefault(value["other"] if isinstance(value, dict) else value, set()).add(key)
    return table


def _quoted_name_problems(messages: dict) -> list[str]:
    """A screen or button name quoted inside an English sentence - text in
    straight quotes that is exactly another key's value - appears in the
    translation as that key's translated label, in the same quotes. One
    label, one spelling: the glossary is the single source. When the quoted
    English is the value of several keys that were translated differently,
    there is no one right answer and the case is a problem."""
    by_value = _by_value()
    problems = []
    for key, value in messages.items():
        source = EN.get(key)
        if source is None or isinstance(source, dict) != isinstance(value, dict):
            continue
        pairs = ([(source, value)] if isinstance(source, str)
                 else [(source.get(c) or source["other"], f) for c, f in value.items()])
        for english, translated in pairs:
            for quoted in QUOTED.findall(english):
                named = by_value.get(quoted, set()) - {key}
                if not named:
                    continue
                labels = {(messages.get(k, EN[k])["other"] if isinstance(messages.get(k, EN[k]), dict)
                           else messages.get(k, EN[k])) for k in named}
                if len(labels) != 1:
                    problems.append(f"{key}: {quoted!r} names {sorted(named)}, translated {len(labels)} ways")
                    continue
                label = labels.pop()
                if f'"{label}"' not in translated:
                    problems.append(f"{key}: should quote {label!r} (the translation of {sorted(named)[0]})")
    return problems


def test_every_translation_quotes_screen_names_as_they_are_labelled():
    for lang in _translations():
        assert _quoted_name_problems(i18n.load(lang)) == [], f"{lang}.json"


def test_english_quotes_two_screen_names_today():
    """What the quoted-name gate has to work with in en.json: the measurement
    the gate rests on."""
    by_value = _by_value()
    affected = {key: quoted for key, value in EN.items()
                for form in (value.values() if isinstance(value, dict) else [value])
                for quoted in QUOTED.findall(form) if by_value.get(quoted, set()) - {key}}
    assert affected == {"web.walktest_instruction": "Done with this area",
                        "web.walktest_table_note_off": "Connected network only"}


def test_every_translation_keeps_the_code_identifiers():
    for lang in _translations():
        assert _identifier_problems(i18n.load(lang)) == [], f"{lang}.json"


def test_no_translation_has_keys_english_lacks():
    """A key only a translation has is text nobody shows - or a typo of
    a key that then falls back to English on screen."""
    for lang in _translations():
        assert _extra_keys(i18n.load(lang)) == [], f"{lang}.json has keys en.json lacks"


def test_every_translation_has_the_shape_of_english():
    for lang in _translations():
        assert _shape_problems(i18n.load(lang)) == [], f"{lang}.json"


def test_every_translation_has_the_plural_forms_its_rule_needs():
    for lang in _translations():
        assert _plural_form_problems(lang, i18n.load(lang)) == [], f"{lang}.json"


def test_every_translation_keeps_the_placeholders():
    for lang in _translations():
        assert _placeholder_problems(i18n.load(lang)) == [], f"{lang}.json"


#: A U+00A0 in English is a place the line may not break
#: ("{count} areas", "{areas} · {snapshots}"); a translation that
#: types a plain space there brings back a removed break, and nothing on
#: screen looks wrong until the column is narrow. Each form carries as many
#: as English's form of the same category (or "other"). The Turkish and
#: Swedish files had all fourteen as plain spaces until they were fixed.
NBSP = " "


def _nbsp_problems(messages: dict) -> list[str]:
    problems = []
    for key, value in messages.items():
        source = EN.get(key)
        if source is None or isinstance(source, dict) != isinstance(value, dict):
            continue  # the extra-key / shape gates' finding
        pairs = ([("", source, value)] if isinstance(source, str)
                 else [(f"[{c}]", source.get(c) or source["other"], f) for c, f in value.items()])
        for label, english, translated in pairs:
            if isinstance(translated, str) and translated.count(NBSP) != english.count(NBSP):
                problems.append(f"{key}{label}: {translated.count(NBSP)} U+00A0, English has {english.count(NBSP)}")
    return problems


def test_every_translation_keeps_the_non_breaking_spaces():
    for lang in _translations():
        assert _nbsp_problems(i18n.load(lang)) == [], f"{lang}.json"


#: The missing-key check catches a key that is missing; nothing caught a key
#: that is there but still English: a value copied over and never translated
#: (on 2026-10-08 DE had 81 such values or forms, SV 79, TR 63, two of them
#: forgotten). Every value - every plural form, as "key[category]" - that is
#: letter for letter English's (the same category, or "other") is listed in
#: tests/i18n_same_as_english.json under its language with a class: "K" code
#: or format (placeholders, numbers, units, a code identifier), "O" a proper
#: name, brand or standard, or {"class": "D", "why": ...} a word the language
#: writes the same way, with the reason. A listed entry that is no longer
#: English's text is stale.
SAME_AS_ENGLISH = Path(__file__).with_name("i18n_same_as_english.json")
SAME_AS_ENGLISH_CLASSES = {"K", "O", "D"}


def _same_as_english(messages: dict) -> dict[str, str]:
    """key (or key[category]) -> text, for every value or plural form identical to English's."""
    same = {}
    for key, value in messages.items():
        source = EN.get(key)
        if source is None or isinstance(source, dict) != isinstance(value, dict):
            continue  # the extra-key / shape gates' finding
        if isinstance(source, str):
            if value == source:
                same[key] = value
            continue
        for category, form in value.items():
            if form == (source.get(category) or source["other"]):
                same[f"{key}[{category}]"] = form
    return same


def _same_as_english_problems(lang: str, messages: dict, allowed: dict | None = None) -> list[str]:
    if allowed is None:
        allowed = json.loads(SAME_AS_ENGLISH.read_text(encoding="utf-8"))
    same, listed = _same_as_english(messages), allowed.get(lang, {})
    problems = [f"{key}: {text!r} is English's text and not in the list"
                for key, text in same.items() if key not in listed]
    problems += [f"{key}: listed, but no longer English's text" for key in listed if key not in same]
    for key, entry in listed.items():
        cls = entry.get("class") if isinstance(entry, dict) else entry
        if cls not in SAME_AS_ENGLISH_CLASSES:
            problems.append(f"{key}: class {cls!r}, not K, O or D")
        elif cls == "D" and not (isinstance(entry, dict) and str(entry.get("why") or "").strip()):
            problems.append(f"{key}: D without a reason")
    return problems


def test_every_value_left_as_english_is_listed():
    for lang in _translations():
        assert _same_as_english_problems(lang, i18n.load(lang)) == [], f"{lang}.json"


def test_the_same_as_english_list_names_only_shipped_languages():
    listed = json.loads(SAME_AS_ENGLISH.read_text(encoding="utf-8"))
    assert sorted(listed) == _translations()


# The proofs: each gate against a synthetic locale with one fault.


def test_a_faithful_copy_passes_every_gate(tmp_path, monkeypatch):
    """The baseline the proofs below edit: English under another name is a
    translation the gates have nothing against."""
    synthetic_locale(tmp_path, monkeypatch, "sv", faithful_copy())
    assert i18n.available() == ["en", "sv"]
    test_every_locale_has_the_same_keys_as_english()
    test_no_translation_has_keys_english_lacks()
    test_every_translation_has_the_shape_of_english()
    test_every_translation_has_the_plural_forms_its_rule_needs()
    test_every_translation_keeps_the_placeholders()
    test_every_translation_keeps_the_code_identifiers()
    test_every_translation_quotes_screen_names_as_they_are_labelled()
    test_no_translation_writes_a_suffix_onto_a_placeholder()  # English's own "{seconds}s" is allowed
    test_every_translation_keeps_the_non_breaking_spaces()
    # The same-as-English gate is the one left out: English under another
    # name is exactly the untranslated file it exists to catch. Its proofs
    # start from a real translation instead.


def test_the_non_breaking_space_gate_catches_a_plain_space(tmp_path, monkeypatch):
    """A count piece with the U+00A0 typed as a plain space is caught in
    the form it is in, a sentence piece the same; the other form and the
    pieces left alone are not reported."""
    messages = faithful_copy()
    messages["web.count_areas"] = {"one": "{count} område", "other": "{count} områden"}   # plain space in "other"
    messages["web.sites_site_counts"] = "{areas} · {snapshots} · {walktests}"             # one of two lost
    messages["web.count_scans"] = {"one": "{count} skanning", "other": "{count} skanningar"}  # fine
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError):
        test_every_translation_keeps_the_non_breaking_spaces()
    assert _nbsp_problems(messages) == [
        "web.count_areas[other]: 0 U+00A0, English has 1",
        "web.sites_site_counts: 1 U+00A0, English has 2",
    ]


def _shipped(lang: str) -> dict:
    """A real translation, read before synthetic_locale points i18n elsewhere."""
    return json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))


def test_the_same_as_english_gate_catches_an_unlisted_copy(tmp_path, monkeypatch):
    """The real Swedish file passes; with one translated label put back
    to English it does not, and that label is the one reported."""
    messages = _shipped("sv")
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    test_every_value_left_as_english_is_listed()
    messages["web.nav_live"] = EN["web.nav_live"]                     # "Direkt" back to "Live"
    messages["web.count_networks"] = dict(messages["web.count_networks"], one=EN["web.count_networks"]["one"])
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError):
        test_every_value_left_as_english_is_listed()
    assert _same_as_english_problems("sv", messages) == [
        "web.nav_live: 'Live' is English's text and not in the list",
        "web.count_networks[one]: '{count}\\xa0network' is English's text and not in the list",
    ]


def test_the_same_as_english_gate_catches_a_stale_entry(tmp_path, monkeypatch):
    """A listed value that has since been translated leaves a stale entry
    behind, and the list has to lose it."""
    messages = _shipped("sv")
    messages["web.history_col_status"] = "Tillstånd"                   # listed as D "Status"
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError):
        test_every_value_left_as_english_is_listed()
    assert _same_as_english_problems("sv", messages) == [
        "web.history_col_status: listed, but no longer English's text",
    ]


def test_the_same_as_english_gate_reads_the_classes():
    """The classes are K, O or D and nothing else; a D carries its reason."""
    messages = {"band.5": EN["band.5"], "web.tier_ai_off": EN["web.tier_ai_off"],
                "web.nav_live": EN["web.nav_live"], "web.history_col_status": EN["web.history_col_status"]}
    allowed = {"xx": {"band.5": "K", "web.tier_ai_off": "A",
                      "web.nav_live": {"class": "D"}, "web.history_col_status": {"class": "D", "why": "a word"}}}
    assert _same_as_english_problems("xx", messages, allowed) == [
        "web.tier_ai_off: class 'A', not K, O or D",
        "web.nav_live: D without a reason",
    ]


def test_the_suffix_gate_catches_a_suffix_on_a_placeholder(tmp_path, monkeypatch):
    messages = faithful_copy()
    messages["web.walktest_recording_title"] = "{area}'da kayıt"       # apostrophe + letter
    messages["web.walktest_saving_area"] = "{area}in kaydı..."           # letter straight on
    messages["web.walktest_next_area"] = "Sonraki alan: {area}"          # fine
    messages["web.walktest_v_pct"] = "(%{pct})"                          # fine: "%" before, ")" after
    messages["rssi.tick_past"] = "-{seconds}s"                           # fine: English writes the unit the same way
    synthetic_locale(tmp_path, monkeypatch, "tr", messages)
    with pytest.raises(AssertionError):
        test_no_translation_writes_a_suffix_onto_a_placeholder()
    problems = _suffix_problems(messages)
    assert [p.split(":")[0] for p in problems] == ["web.walktest_recording_title", "web.walktest_saving_area"]


def test_the_suffix_gate_catches_a_swedish_genitive_on_a_placeholder(tmp_path, monkeypatch):
    """The suffix gate is not a Turkish rule: "{site}s områden" writes the
    genitive -s onto whatever the site is called, so the gate reads Swedish
    too."""
    messages = faithful_copy()
    messages["web.walktest_q_areas"] = "Vilka av {site}s områden ska du gå igenom?"   # genitive -s on the placeholder
    messages["web.walktest_or_new_area"] = "Eller skapa ett nytt område i {site}"      # fine: a preposition before it
    messages["web.snapshots_elapsed"] = "Förflutet: {seconds}s"                         # fine: English writes the unit the same way
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    assert _translations() == ["sv"]
    with pytest.raises(AssertionError):
        test_no_translation_writes_a_suffix_onto_a_placeholder()
    assert [p.split(":")[0] for p in _suffix_problems(messages)] == ["web.walktest_q_areas"]


def test_the_quoted_name_gate_catches_a_label_that_moved(tmp_path, monkeypatch):
    messages = faithful_copy()
    messages["web.walktest_done_area"] = "Klar med området"
    # the sentence still quotes the English button name
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError):
        test_every_translation_quotes_screen_names_as_they_are_labelled()
    assert _quoted_name_problems(messages) == [
        "web.walktest_instruction: should quote 'Klar med området' (the translation of web.walktest_done_area)"
    ]
    # quoting the translated label satisfies it
    messages["web.walktest_instruction"] = 'Gå långsamt runt området. Tryck på "Klar med området" när du är klar.'
    assert _quoted_name_problems(messages) == []


def test_the_identifier_gate_catches_each_kind(tmp_path, monkeypatch):
    """One fault per kind: a flag dropped, backticks dropped around a
    placeholder, a field name translated."""
    messages = faithful_copy()
    messages["error.ambiguous_interface"] = messages["error.ambiguous_interface"].replace("--interface", "–interface")
    messages["error.iw_failed"] = messages["error.iw_failed"].replace("`{command}`", "{command}")
    messages["api.import_anonymised"] = messages["api.import_anonymised"].replace("schema_version", "Schemaversion")
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError):
        test_every_translation_keeps_the_code_identifiers()
    problems = _identifier_problems(messages)
    assert "error.ambiguous_interface: missing ['--interface']" in problems
    assert "error.iw_failed: missing ['`{command}`']" in problems
    assert "api.import_anonymised: missing ['schema_version']" in problems
    assert len(problems) == 3


def test_the_identifier_scan_reads_english_the_way_the_glossary_describes():
    """What the identifier gate sees in en.json today: flags, backticked
    fragments and field names, and nothing inside a placeholder."""
    assert _identifiers("use --fixture with `iw scan`; {helper_path} and schema_version") == {
        "--fixture", "`iw scan`", "schema_version"}
    assert _identifiers("{count} networks on --") == set()
    keyed = {key for key, value in EN.items()
             if any(_identifiers(f) for f in (value.values() if isinstance(value, dict) else [value]))}
    assert sorted(keyed) == [
        "api.import_anonymised",
        "cli.bad_edition",
        "cli.fixture_needs_mock",
        "cli.help.fixture",
        "cli.help.link_fixture",
        "cli.help.link_interface",
        "cli.warn.interface_not_link",
        "error.ambiguous_interface",
        "error.ambiguous_link_interface",
        "error.fixture_interface_mismatch",
        "error.helper_not_found",
        "error.iw_failed",
        "error.iw_not_found",
        "error.mock_hint",
        "error.no_interface_found",
        "error.scan_not_authorised.iw",
        "error.scan_timed_out",
        "serve.port_in_use",
        "serve.reload_unavailable"
    ]


def test_the_missing_key_gate_catches_a_dropped_key(tmp_path, monkeypatch):
    messages = faithful_copy()
    del messages["link.not_connected"]
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError, match="link.not_connected"):
        test_every_locale_has_the_same_keys_as_english()


def test_the_extra_key_gate_catches_a_key_english_lacks(tmp_path, monkeypatch):
    messages = faithful_copy()
    messages["link.not_conected"] = messages["link.not_connected"]  # a typo of a real key
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError, match="keys en.json lacks"):
        test_no_translation_has_keys_english_lacks()


def test_the_shape_gate_catches_a_plural_flattened_and_a_sentence_pluralised(tmp_path, monkeypatch):
    messages = faithful_copy()
    messages["web.count_networks"] = "{count} nätverk"               # plural in English, plain here
    messages["link.not_connected"] = {"other": "Inte ansluten."}      # plain in English, plural here
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError):
        test_every_translation_has_the_shape_of_english()
    problems = _shape_problems(messages)
    assert any(p.startswith("web.count_networks:") for p in problems)
    assert any(p.startswith("link.not_connected:") for p in problems)


def test_the_plural_form_gate_catches_a_missing_and_a_foreign_category(tmp_path, monkeypatch):
    messages = faithful_copy()
    messages["web.count_networks"] = {"other": "{count} nätverk"}                 # no "one"
    messages["web.count_scans"] = {"one": "en", "few": "några", "other": "många"}  # "few" is Russian's
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError):
        test_every_translation_has_the_plural_forms_its_rule_needs()
    problems = _plural_form_problems("sv", messages)
    assert len(problems) == 2 and all("['one', 'other']" in p for p in problems)


def test_the_placeholder_gate_catches_every_kind_of_mismatch(tmp_path, monkeypatch):
    messages = faithful_copy()
    messages["link.freq"] = "{frequenz} MHz"                                  # (i) a name English lacks: KeyError at runtime
    messages["web.hedy_title_default"] = "Hedy"                               # (ii) a plain sentence that dropped {date}
    messages["web.panel_count"] = {"one": "ett nätverk | {low}-{high} MHz",   # (iii) singular may drop {count} ...
                                   "other": "{count} nätverk | {low} MHz"}    # ... but no form may drop {high}
    messages["web.count_networks"] = {"one": "ett nätverk", "other": "nätverk"}  # (iii) count missing in "other"
    messages["web.count_scans"] = {"one": "{count} skanning", "other": "{antal} skanningar"}  # (i) in a plural form
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    with pytest.raises(AssertionError):
        test_every_translation_keeps_the_placeholders()
    problems = _placeholder_problems(messages)
    assert any(p.startswith("link.freq:") and "frequenz" in p for p in problems)
    assert any(p.startswith("web.hedy_title_default:") for p in problems)
    assert any(p == "web.panel_count[other]: missing ['high']" for p in problems)
    assert not any(p.startswith("web.panel_count[one]") for p in problems)
    assert any(p == "web.count_networks[other]: ['count'] may be left out only in the singular form" for p in problems)
    assert "web.count_scans[other]: unknown placeholder ['antal']" in problems
    assert "web.count_scans[other]: ['count'] may be left out only in the singular form" in problems
    assert len(problems) == 6


# --- lookup and fallback ----------------------------------------------------


def test_a_key_with_no_translation_falls_back_to_english():
    translator = i18n.Translator("en")
    assert translator("link.not_connected") == "Not connected."


def test_an_unknown_key_returns_the_key():
    """Visible and searchable. An empty string would look like a rendering bug
    and a placeholder would look like a real word."""
    assert i18n.Translator("en")("no.such.key") == "no.such.key"


def test_parameters_are_substituted():
    assert i18n.Translator("en")("link.freq", freq=2437) == "2437 MHz"


def test_a_missing_locale_file_is_not_an_error():
    """Asking for a language nobody has written yet leaves everything in
    English rather than failing to start."""
    translator = i18n.Translator("xx")
    assert translator.messages == {}
    assert translator("link.not_connected") == "Not connected."


def test_a_file_that_is_not_a_json_object_is_not_a_language(tmp_path, monkeypatch, caplog):
    """A damaged de.json must not turn a German system into a page tagged
    "de" that says everything in English. The file is not
    listed, resolve() never picks it, load() reads it as empty, and one
    warning each says so, naming a language's own file only - no locale key,
    since the sentence is for whoever broke the file, not for a user."""
    (tmp_path / "en.json").write_text('{"link.not_connected": "Not connected."}', encoding="utf-8")
    (tmp_path / "de.json").write_text('{"k": "v"}', encoding="utf-8")
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "list.json").write_text("[]", encoding="utf-8")
    (tmp_path / "sv.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr(i18n, "LOCALES_DIR", tmp_path)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)

    with caplog.at_level("WARNING", logger="glimta.i18n"):
        assert i18n.available() == ["de", "en"]
    said = [record.getMessage().rpartition(": ")[2] for record in caplog.records]
    assert said == ["(name left out)", "(name left out)", "sv.json"]
    assert i18n.resolve("broken") == "en"
    assert i18n.resolve("list") == "en"
    monkeypatch.setenv("LANG", "broken")
    assert i18n.resolve(None, windows=False) == "en"
    assert i18n.load("broken") == {} and i18n.load("list") == {}
    # and a translator asked for it outright still speaks English
    assert i18n.Translator("broken")("link.not_connected") == "Not connected."


# --- choosing the language --------------------------------------------------
#
# The environment rule below is the one every platform but Windows uses;
# the tests ask for it with windows=False, so it is tested on Windows too.
# Windows' own rule - the display languages - follows these.


def test_an_explicit_choice_wins(monkeypatch):
    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    assert i18n.resolve("en") == "en"


def test_the_environment_is_used_when_nothing_is_asked_for(monkeypatch):
    """LANG may decide the language - unlike --mock, which may never come from
    the environment. Language changes how a measurement is worded; mock mode
    changes which measurement is on screen."""
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    monkeypatch.setenv("LANG", "en_GB.UTF-8")
    assert i18n.resolve(None, windows=False) == "en"


def test_an_unknown_language_falls_back_to_english(monkeypatch):
    monkeypatch.setenv("LC_ALL", "xx_YY.UTF-8")
    assert i18n.resolve(None, windows=False) == "en"


def test_a_regional_tag_falls_back_to_its_base_language(monkeypatch, tmp_path):
    """A system set to de_DE should not have to know that the file is de.json.

    Tested against a language that is NOT the default: with en_US the answer is
    "en" whether the base-language rule exists or not, so such a test would
    pass on a build that had lost the rule entirely.
    """
    (tmp_path / "en.json").write_text("{}", encoding="utf-8")
    (tmp_path / "de.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(i18n, "LOCALES_DIR", tmp_path)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)

    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    assert i18n.resolve(None, windows=False) == "de"
    # An exact match still wins over the base.
    assert i18n.resolve("de") == "de"
    # And a language with no file of its own is still English.
    monkeypatch.setenv("LANG", "fr_FR.UTF-8")
    assert i18n.resolve(None, windows=False) == "en"


_LOCALE_VARS = ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG")


def _environment(monkeypatch, **values):
    """Exactly these of LANGUAGE/LC_ALL/LC_MESSAGES/LANG set, the rest unset."""
    for name in _LOCALE_VARS:
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("value, expected", [
    ("tr_TR.UTF-8", "tr"),
    ("sv_SE", "sv"),
    ("de_DE@euro", "de"),
    ("de@euro", "de"),
    ("TR", "tr"),
    ("sv-SE", "sv"),
    ("fr_FR.UTF-8", "en"),     # no French file: English
    ("xx", "en"),
])
def test_a_locale_style_value_is_read_as_its_language(monkeypatch, value, expected):
    """The flag and the environment take the same locale names -
    the codeset, the modifier and the case say nothing about the language.
    Before, ``--lang tr_TR.UTF-8``, ``--lang TR`` and ``LANG=TR`` were
    English."""
    _environment(monkeypatch)
    assert i18n.resolve(value) == expected
    _environment(monkeypatch, LANG=value)
    assert i18n.resolve(None, windows=False) == expected


def test_a_flag_without_a_file_is_english_not_the_environment(monkeypatch):
    _environment(monkeypatch, LANGUAGE="de", LANG="sv_SE.UTF-8")
    assert i18n.resolve("fr_FR") == "en"


def test_the_order_is_flag_language_lc_all_lc_messages_lang(monkeypatch):
    """gettext's order. Each variable is set to a different language, and the
    winner taken away one by one."""
    _environment(monkeypatch, LANGUAGE="sv", LC_ALL="de_DE.UTF-8", LC_MESSAGES="tr_TR.UTF-8", LANG="en_US.UTF-8")
    assert i18n.resolve("tr") == "tr"
    assert i18n.resolve(None, windows=False) == "sv"
    monkeypatch.delenv("LANGUAGE")
    assert i18n.resolve(None, windows=False) == "de"
    monkeypatch.delenv("LC_ALL")
    assert i18n.resolve(None, windows=False) == "tr"
    monkeypatch.delenv("LC_MESSAGES")
    _environment(monkeypatch, LANG="sv_SE.UTF-8")
    assert i18n.resolve(None, windows=False) == "sv"


def test_language_is_a_list_and_its_first_supported_entry_wins(monkeypatch):
    _environment(monkeypatch, LANGUAGE="fr:de_DE:sv", LANG="tr_TR.UTF-8")
    assert i18n.resolve(None, windows=False) == "de"
    _environment(monkeypatch, LANGUAGE="sv:de", LANG="tr_TR.UTF-8")
    assert i18n.resolve(None, windows=False) == "sv"
    _environment(monkeypatch, LANGUAGE="::TR", LANG="de_DE.UTF-8")    # empty entries are skipped
    assert i18n.resolve(None, windows=False) == "tr"
    # No entry with a file: the locale decides, not English outright.
    _environment(monkeypatch, LANGUAGE="fr:es", LANG="tr_TR.UTF-8")
    assert i18n.resolve(None, windows=False) == "tr"
    _environment(monkeypatch, LANGUAGE="", LANG="tr_TR.UTF-8")
    assert i18n.resolve(None, windows=False) == "tr"


@pytest.mark.parametrize("locale", [{"LANG": "C"}, {"LANG": "POSIX"}, {"LANG": "C.UTF-8"},
                                    {"LC_ALL": "C", "LANG": "tr_TR.UTF-8"}, {}])
def test_language_is_ignored_under_the_c_locale(monkeypatch, locale):
    """gettext's rule: under C or POSIX - and with no locale set at all, which
    is C - LANGUAGE is not read. The C locale has no language: English."""
    _environment(monkeypatch, LANGUAGE="de", **locale)
    assert i18n.resolve(None, windows=False) == "en"


@pytest.mark.parametrize("ui_languages, expected", [
    (["tr-TR"], "tr"),
    (["sv-SE"], "sv"),
    (["de-AT"], "de"),
    (["fr-FR", "sv-SE"], "sv"),
    ([], "en"),
    (["en-GB", "en-US"], "en"),
    (["fr-FR"], "en"),
    (["zh-Hans-CN", "tr-TR"], "tr"),
    (["", "sv"], "sv"),
])
def test_on_windows_the_first_display_language_with_a_file_wins(monkeypatch, ui_languages, expected):
    """The user's preferred display languages, first choice first, matched
    by the full tag or its base language; English when none has a file.
    Injected, so the rule is tested on every platform."""
    _environment(monkeypatch)
    assert i18n.resolve(None, windows=True, ui_languages=lambda: ui_languages) == expected


def test_on_windows_the_flag_still_comes_first():
    assert i18n.resolve("sv", windows=True, ui_languages=lambda: ["tr-TR"]) == "sv"
    assert i18n.resolve("fr", windows=True, ui_languages=lambda: ["tr-TR"]) == "en"


def test_on_windows_no_environment_variable_is_read(monkeypatch):
    _environment(monkeypatch, LANGUAGE="sv", LC_ALL="de_DE.UTF-8", LC_MESSAGES="tr_TR.UTF-8", LANG="sv_SE.UTF-8")
    assert i18n.resolve(None, windows=True, ui_languages=lambda: []) == "en"
    assert i18n.resolve(None, windows=True, ui_languages=lambda: ["de-DE"]) == "de"


def test_on_windows_a_failing_source_is_english_not_an_exception():
    def failing():
        raise OSError("the call failed")

    assert i18n.resolve(None, windows=True, ui_languages=failing) == "en"
    assert i18n.resolve(None, windows=True, ui_languages=lambda: None) == "en"


def test_reading_the_display_languages_never_raises(monkeypatch):
    """windows_ui_languages answers [] when the call cannot be made or
    fails - on every platform, Windows included."""
    import ctypes

    def no_library(*args, **kwargs):
        raise OSError("no kernel32 here")

    monkeypatch.setattr(ctypes, "WinDLL", no_library, raising=False)
    assert i18n.windows_ui_languages() == []

    class Refusing:
        """GetUserPreferredUILanguages answering FALSE."""

        def __call__(self, *args):
            return 0

    class Kernel32:
        GetUserPreferredUILanguages = Refusing()

    monkeypatch.setattr(ctypes, "WinDLL", lambda *args, **kwargs: Kernel32(), raising=False)
    assert i18n.windows_ui_languages() == []


@pytest.mark.windows_only(reason="GetUserPreferredUILanguages: the Windows display-language list")
def test_the_real_display_language_list_has_the_shape_the_rule_reads():
    languages = i18n.windows_ui_languages()
    assert isinstance(languages, list) and languages
    for name in languages:
        assert isinstance(name, str) and re.fullmatch(r"[A-Za-z]{2,3}(-[A-Za-z0-9]+)*", name), name


def test_the_display_language_reaches_the_help_of_every_entry_point(help_locale, capsys, monkeypatch):
    """The entry points resolve through i18n.use() on Windows too; here with
    Windows' rule forced and the display languages injected."""
    import functools

    from glimta import cli, cli_authorize
    from glimta.web import serve

    resolve = i18n.resolve
    monkeypatch.setattr(i18n, "resolve", functools.partial(
        resolve, windows=True, ui_languages=lambda: ["fr-FR", help_locale]))
    for main in (cli.main, serve.main, cli_authorize.main):
        assert "XX-HELP-LANG" in _help_output(main, ["--help"], capsys), main
    monkeypatch.setattr(i18n, "resolve", functools.partial(resolve, windows=True, ui_languages=lambda: ["en-US"]))
    assert "XX-HELP-LANG" not in _help_output(cli.main, ["--help"], capsys)


@pytest.mark.linux_only(reason="the language from the environment (LANGUAGE, LANG): Windows reads its display languages instead (glimta/i18n.py)")
def test_language_reaches_the_help_of_every_entry_point(help_locale, capsys, monkeypatch):
    """glimta-scan, glimta and the authorize command resolve through the same
    i18n.use(); the desktop window's own words too (glimta.desktop.main)."""
    from glimta import cli, cli_authorize
    from glimta.web import serve

    monkeypatch.setenv("LANGUAGE", "fr:" + help_locale)
    for main in (cli.main, serve.main, cli_authorize.main):
        assert "XX-HELP-LANG" in _help_output(main, ["--help"], capsys), main
    monkeypatch.setenv("LANG", "C")
    assert "XX-HELP-LANG" not in _help_output(cli.main, ["--help"], capsys)


# --- the command line, before the parser exists -----------------------------
#
# The entry points build their argparse parser with t() help texts, so the
# language has to be known BEFORE the parser is built or --help speaks the
# language the parser happened to be built under.


@pytest.mark.parametrize("argv, expected", [
    ([], None),
    (["--mock"], None),
    (["--lang", "de"], "de"),
    (["--lang=de"], "de"),
    (["--mock", "--lang", "tr", "--json"], "tr"),
    (["--lang", "de", "--lang=sv"], "sv"),          # the last one wins, as argparse decides
    (["--lang"], None),                             # a dangling flag is the parser's error to report
    (["--", "--lang", "de"], None),                 # after "--" nothing is an option
])
def test_the_requested_language_is_read_off_the_command_line(argv, expected):
    assert i18n.requested(argv) == expected


def test_requested_reads_the_process_arguments_when_given_none(monkeypatch):
    monkeypatch.setattr(i18n.sys, "argv", ["glimta", "--lang", "de"])
    assert i18n.requested(None) == "de"


@pytest.fixture()
def help_locale(tmp_path, monkeypatch):
    """A language "xx" whose help texts are recognisable, in a locales
    directory of its own, with the process language restored afterwards -
    use() sets a module global, and the next test must find English."""
    (tmp_path / "en.json").write_text(json.dumps(EN), encoding="utf-8")
    (tmp_path / "xx.json").write_text(json.dumps({
        "cli.help.lang": "XX-HELP-LANG",
        "cli.serve.description": "XX-SERVE-DESCRIPTION",
        "cli.authorize.description": "XX-AUTHORIZE-DESCRIPTION",
    }), encoding="utf-8")
    monkeypatch.setattr(i18n, "LOCALES_DIR", tmp_path)
    monkeypatch.setattr(i18n, "_current", i18n.Translator("en"))
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    monkeypatch.setenv("LANG", "en_GB.UTF-8")
    return "xx"


def _help_output(main, argv, capsys) -> str:
    with pytest.raises(SystemExit) as leaving:
        main(argv)
    assert leaving.value.code == 0
    return capsys.readouterr().out


def test_glimta_scan_help_is_in_the_language_asked_for(help_locale, capsys):
    from glimta import cli

    assert "XX-HELP-LANG" in _help_output(cli.main, ["--lang", help_locale, "--help"], capsys)
    # and without the flag, the environment's language - English here
    assert "XX-HELP-LANG" not in _help_output(cli.main, ["--help"], capsys)


def test_glimta_help_is_in_the_language_asked_for(help_locale, capsys):
    from glimta.web import serve

    out = _help_output(serve.main, ["--lang=" + help_locale, "--help"], capsys)
    assert "XX-HELP-LANG" in out and "XX-SERVE-DESCRIPTION" in out


def test_glimta_scan_authorize_help_is_in_the_language_asked_for(help_locale, capsys):
    from glimta import cli_authorize

    out = _help_output(cli_authorize.main, ["--lang", help_locale, "--help"], capsys)
    assert "XX-HELP-LANG" in out and "XX-AUTHORIZE-DESCRIPTION" in out


@pytest.mark.linux_only(reason="the language from the environment (LANG): Windows reads its display languages instead (glimta/i18n.py)")
def test_the_environment_language_reaches_the_help_too(help_locale, capsys, monkeypatch):
    """No flag: the environment decides, before the parser is built."""
    from glimta import cli

    monkeypatch.setenv("LANG", "xx_XX.UTF-8")
    assert "XX-HELP-LANG" in _help_output(cli.main, ["--help"], capsys)


# --- the keys the code actually asks for ------------------------------------
#
# The same contract test as the page's: every key looked up has to exist, and
# every key that exists has to be looked up. Without both halves the file grows
# stale entries and the code grows silent fallbacks.


def page_keys() -> set[str]:
    """Keys the page looks up. The JavaScript cannot be executed here, so they
    are read out of the source - the same way its fields and endpoints are."""
    page = (PACKAGE / "web" / "static" / "index.html").read_text(encoding="utf-8")
    return set(re.findall(r'(?<![\w.])t\("([^"]+)"', page))


def literal_keys() -> set[str]:
    """Keys passed to t() as plain strings, found in the source."""
    found = set(k for k in page_keys() if not k.endswith("."))
    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            if name != "t" or not node.args:
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                found.add(first.value)
    return found


#: Shown by the Windows package's own window, which reads these files: no code
#: here asks for them, so no search of this source finds them. {path} is filled
#: there, at run time.
WINDOWS_WINDOW_KEYS = frozenset({
    "notify.window_start_failed", "notify.window_already_running", "notify.window_no_webview2",
    "notify.window_not_ready", "notify.window_folder",
    # Its page before the system's own question about location access.
    "windows.location_title", "windows.location_why", "windows.location_next", "windows.location_continue",
    "windows.location_waiting", "windows.location_off", "windows.location_off_title", "windows.location_settings",
    "windows.location_skip",
})


def computed_keys() -> set[str]:
    """The families built from a code-side tuple: column order is code, the
    labels are translation."""
    from glimta import cli

    keys = {f"table.header.{c}" for c in cli.TABLE_COLUMNS}
    keys |= {f"interfaces.header.{c}" for c in cli.INTERFACE_COLUMNS}
    keys |= {f"band.{b}" for b in ("2_4", "5", "6")}
    # The vendor table's headers - a JS-side list (VENDOR_HEADERS in
    # index.html), each label a translation, same shape as the two above; the
    # numeric two also carry a title= tooltip key.
    keys |= {
        f"table.header.{c}"
        for c in ("bssid", "vendor", "ssids", "stations", "utilisation")
    }
    keys |= {"web.stations_tip", "web.utilisation_tip"}
    # The page's own families, built the same way: a code-side list of fields
    # and a translated label for each.
    keys |= {
        f"web.basis_ie.{ie}"
        for ie in ("eht", "he", "vht", "ht", "legacy-rates", "no-generation-ie", "android-framework")
    }
    keys |= {
        f"web.basis_ignored_{kind}.{code}"
        for kind in ("alone", "reason")
        for code in ("vht-on-2.4", "vht-band-unknown")
    }
    # The vendor table's basis tooltip, built the same way from vendor.py's
    # three-value vocabulary.
    keys |= {
        f"web.vendor_basis.{code}"
        for code in ("oui", "inferred-from-bssid", "unknown")
    }
    # Same shape again: the parser produces the code, the locale names it. The
    # page used to print the bare code into the width tooltip, which put an
    # untranslatable "he-6ghz-inferred" on screen and, worse, said nothing about
    # the width having been inferred rather than read.
    keys |= {
        f"web.center_source.{code}"
        for code in ("vht", "ht", "primary", "he-6ghz", "he-6ghz-inferred",
                     "eht-6ghz", "android-framework")
    }
    # The licence messages: the web layer names the key for each failure or
    # status (glimta.web.license_api), the page looks it up.
    from glimta.web.license_api import LICENSE_MESSAGE_KEYS
    # Why a record has no package: the route looks the key up by the code.
    from glimta.web.app import _OPEN_PACKAGE_REFUSALS, _SESSION_PACKAGE_REFUSALS, _SNAPSHOT_PACKAGE_REFUSALS

    keys |= {*_SESSION_PACKAGE_REFUSALS.values(), *_SNAPSHOT_PACKAGE_REFUSALS.values(),
             *_OPEN_PACKAGE_REFUSALS.values()}

    keys |= set(LICENSE_MESSAGE_KEYS)
    # The import refusals: ImportRejected names the key at the
    # raise site, the handler looks it up with t(exc.key).
    from glimta.web.app import IMPORT_REJECTION_KEYS

    keys |= set(IMPORT_REJECTION_KEYS)
    # The Hedy service's keys: chosen per failure, handed to the page.
    from glimta.web.hedy_service import HEDY_MESSAGE_KEYS

    keys |= set(HEDY_MESSAGE_KEYS)
    # web.hedy_measurement_unavailable.<reason>: chosen per capability reason.
    from glimta.web.hedy_service import MEASUREMENT_UNAVAILABLE_REASONS

    keys |= {f"web.hedy_measurement_unavailable.{r}" for r in MEASUREMENT_UNAVAILABLE_REASONS}
    # The AI analysis page: keys it builds from what the display
    # model says - request states, results, record kinds, answer sections,
    # badges, and the card's highlight tags (only those with words; the page
    # skips a rule class it has no key for).
    keys |= {f"web.hedy_request_state.{s}"
             for s in ("pending", "measuring", "result_ready", "answered", "declined", "unanswered")}
    keys |= {f"web.hedy_result.{r}" for r in ("completed", "partial", "user_declined", "failed")}
    keys |= {f"web.hedy_what.{w}" for w in ("scan", "session", "snapshot", "walktest")}
    keys |= {f"web.hedy_attach_menu.{k}" for k in ("live", "scan", "session", "snapshot", "walktest")}
    keys |= {"web.hedy_badge_observed", "web.hedy_badge_general"}
    keys |= {f"web.hedy_highlight.{rule}.{cls}" for rule, classes in {
        "signal.connected": ("adequate", "usable", "weak", "very_weak"),
        "own.all_weak": ("edge_of_coverage",),
        "load.connected": ("low", "busy", "heavy"),
        "generation.connected": ("legacy", "limited", "current"),
        "security.consistency": ("consistent", "expected_6ghz", "inconsistent"),
    }.items() for cls in classes}
    # The page's link labels are mostly the CLI's own labels under their shared
    # keys, so the list of keys is read from the page rather than guessed from
    # the field names.
    page = (PACKAGE / "web" / "static" / "index.html").read_text(encoding="utf-8")
    keys |= set(re.findall(r'\["[\w]+", "([\w.]+)"\]', page))
    keys |= {
        f"link.label.{f}"
        for f in (
            "ssid", "bssid", "links", "mld_address", "interface", "band", "channel", "freq", "signal",
            "signal_avg", "rx_bitrate", "tx_bitrate", "rx_counters", "tx_counters",
            "bss_flags", "dtim", "beacon", "source",
        )
    }
    return keys


def test_every_import_rejection_key_is_raised_and_in_the_file():
    """IMPORT_REJECTION_KEYS is how the key-usage tests see them, so
    the list has to match the raise sites: every listed key is raised, every
    raised key is listed, and each is in en.json."""
    from glimta.web.app import IMPORT_REJECTION_KEYS

    source = (PACKAGE / "web" / "app.py").read_text(encoding="utf-8")
    raised = set(re.findall(r'ImportRejected\("([^"]+)"', source))
    assert raised == set(IMPORT_REJECTION_KEYS)
    assert all(key in EN for key in IMPORT_REJECTION_KEYS)


def test_every_key_the_code_asks_for_exists():
    missing = sorted((literal_keys() | computed_keys()) - set(EN))
    assert not missing, f"looked up but not in en.json: {missing}"


def test_every_key_in_the_file_is_used():
    """Otherwise the file accumulates text nobody shows, and translators spend
    their time on it."""
    unused = sorted(set(EN) - (literal_keys() | computed_keys() | WINDOWS_WINDOW_KEYS))
    assert not unused, f"in en.json but never looked up: {unused}"


def test_the_windows_packages_own_sentences_are_there_and_nothing_here_says_them():
    """Each is an exception to the test above only while it is true: in every
    language, with its {path}, and named by no code of this repository."""
    for lang in i18n.available():
        messages = i18n.load(lang)
        for key in WINDOWS_WINDOW_KEYS:
            wanted = {"path"} if key in ("notify.window_start_failed", "notify.window_folder") else set()
            assert _placeholders(messages[key]) == wanted, (lang, key)
        # The sentence names the button by the word that is on it.
        assert re.search(rf"\b{re.escape(messages['windows.location_continue'])}\b", messages["windows.location_next"]), lang
    for path in [*PACKAGE.rglob("*.py"), *PACKAGE.rglob("*.html")]:
        source = path.read_text(encoding="utf-8")
        assert "notify.window_" not in source and "windows.location_" not in source, path


def test_every_centre_source_the_parser_produces_has_a_name():
    """The loop the two tests above leave open, closed with real recordings.

    Those two compare computed_keys() with en.json, and the centre-source part
    of computed_keys() is a tuple written by hand. A parser that started
    producing a code nobody added to that tuple would pass both of them and
    still print "web.center_source.eht-6ghz" into the width tooltip - which is
    the failure that put that comment above the tuple in the first place.

    So the codes come from parsing every fixture rather than from the tuple,
    and each has to resolve to something that is not its own key.
    """
    from fixture_files import every_recording
    from glimta.core.scanner.iw_parser import parse_scan

    sources = {n.center_source for path in every_recording()
               for n in parse_scan(path.read_text(encoding="utf-8"))}
    sources.discard(None)
    assert "eht-6ghz" in sources, "the 320 MHz recording should be in the corpus"
    for code in sorted(sources):
        key = f"web.center_source.{code}"
        assert key in EN, f"the parser produces {code!r} and nothing names it"
        assert i18n.t(key) != key


def test_every_word_a_scan_file_may_say_has_a_name():
    """A file of another platform's app may say more than a parser here does:
    the read path keeps these words, so the tooltips look them up."""
    from glimta.core.models.vocabulary import READ_CENTER_SOURCES, READ_GENERATION_IES

    keys = {f"web.center_source.{word}" for word in READ_CENTER_SOURCES}
    keys |= {f"web.basis_ie.{word}" for word in READ_GENERATION_IES}
    assert "web.center_source.android-framework" in keys
    assert keys <= set(EN) and keys <= computed_keys()


def test_the_page_and_python_share_the_words_they_have_in_common():
    """42 of the page's strings were already in the Python side's file, so they
    have one key and get translated once. That is the point of the glossary."""
    shared = page_keys() & literal_keys()
    assert len(shared & set(EN)) > 30
    # A few spot checks: the same sentence, the same key, both layers.
    for key in ("cell.unknown", "table.header.ssid", "link.label.bssid"):
        assert key in EN


def test_the_code_holds_no_leftover_sentences():
    """glimta/strings.py is gone; nothing should be reaching for it, and no
    module should be growing its own replacement."""
    assert not (PACKAGE / "strings.py").exists()
    for path in PACKAGE.rglob("*.py"):
        assert "glimta.strings" not in path.read_text(encoding="utf-8"), path


# --- injection into the page ------------------------------------------------
#
# The locale is written into a <script> block. Nothing there is user input
# today - we write the files - but community translations are on the roadmap,
# and by the time they arrive this code will be old and unread.


def test_the_injected_locale_is_valid_json_in_a_script_block():
    from glimta.web.app import render_page

    page = render_page("<html><!--i18n--></html>")
    payload = re.search(r"window\.__GLIMTA_I18N__ = (.*);</script>", page).group(1)
    data = json.loads(payload)
    assert data["lang"] == "en"
    assert data["messages"]["cell.unknown"] == "-"


@pytest.mark.parametrize("hostile, forbidden", [
    ("</script><script>alert(1)</script>", "</script>"),
    ("<!-- comment", "<!--"),
    ('a "quoted" value', None),
    ("back\\slash", None),
    ("line separator", " "),
    ("para separator", " "),
])
def test_a_translation_cannot_end_the_script_block(monkeypatch, hostile, forbidden):
    """Two things close a <script> early and neither has to be malicious: the
    literal "</script>" inside a string, and U+2028/U+2029, which JavaScript
    treats as line breaks while JSON treats them as ordinary characters."""
    from glimta.web import app as web_app

    translator = i18n.Translator("en")
    translator.messages = dict(translator.messages, **{"cell.unknown": hostile})
    monkeypatch.setattr(i18n, "current", lambda: translator)

    page = web_app.render_page("<html><!--i18n--></html>")
    payload = re.search(r"window\.__GLIMTA_I18N__ = (.*);</script>", page).group(1)
    if forbidden:
        # In the PAYLOAD, not the page: the injected block legitimately ends
        # with a </script> of its own.
        assert forbidden not in payload
    # Whatever the escaping, the value has to survive it intact.
    assert json.loads(payload)["messages"]["cell.unknown"] == hostile


def test_the_page_falls_back_to_the_key_like_python_does():
    """The rule from the Python side, stated once more in JavaScript: a missing
    key shows as the key. The page must not render blank labels."""
    page = (PACKAGE / "web" / "static" / "index.html").read_text(encoding="utf-8")
    assert "MESSAGES[key] !== undefined ? MESSAGES[key] : key" in page


def test_the_page_survives_an_injection_that_never_happened():
    """If the placeholder is missing or the server is older than the page, the
    locale is simply absent - and the page then shows keys rather than nothing,
    because window.__GLIMTA_I18N__ defaults to an empty object."""
    page = (PACKAGE / "web" / "static" / "index.html").read_text(encoding="utf-8")
    assert "window.__GLIMTA_I18N__ || {}" in page
    assert "LOCALE.messages || {}" in page


def test_the_page_root_tag_carries_the_locales_language(monkeypatch):
    """`<html lang>` says the same thing LOCALE.lang does: the
    template is typed "en", render_page rewrites it to the language the
    locale was chosen in. Screen readers, hyphenation and the browser's own
    Intl defaults read the tag, not the script block."""
    from glimta.web.app import HTML_ROOT_TAG, render_page

    template = HTML_ROOT_TAG + "<head><!--i18n-->\n<!--boot--></head>"
    monkeypatch.setattr(i18n, "_current", i18n.Translator("xx"))
    page = render_page(template)
    assert page.startswith('<html lang="xx">')
    assert HTML_ROOT_TAG not in page
    payload = re.search(r"window\.__GLIMTA_I18N__ = (.*?);</script>", page).group(1)
    assert json.loads(payload)["lang"] == "xx"
    # English stays English - the rewrite is not a no-op by accident
    monkeypatch.setattr(i18n, "_current", i18n.Translator("en"))
    assert render_page(template).startswith(HTML_ROOT_TAG)


def test_the_template_has_exactly_one_root_tag_to_rewrite():
    """render_page replaces the first occurrence of the tag as the template
    spells it; the template has to spell it that way, once."""
    from glimta.web.app import HTML_ROOT_TAG

    page = (PACKAGE / "web" / "static" / "index.html").read_text(encoding="utf-8")
    assert page.count(HTML_ROOT_TAG) == 1
    assert page.count("<html") == 1


# --- plural forms -----------------------------------------------------------
#
# The rules are hand-written (glimta/plurals.py), which is the risk: a wrong
# rule and a right one look identical from outside, since both produce *a*
# sentence. tests/plural_cases.json is the CLDR answer for every language and a
# range of numbers, generated once from Babel and frozen, so this runs offline
# and fails if a rule is edited into something CLDR does not say.

PLURAL_CASES = json.loads((Path(__file__).parent / "plural_cases.json").read_text())


def test_the_frozen_cases_say_where_they_came_from():
    assert PLURAL_CASES["source"].startswith("CLDR via Babel")
    assert len(PLURAL_CASES["cases"]) >= 7


@pytest.mark.parametrize("lang", sorted(PLURAL_CASES["cases"]))
def test_our_rules_agree_with_cldr(lang):
    for number, expected in PLURAL_CASES["cases"][lang].items():
        assert plurals.category(lang, int(number)) == expected, f"{lang} n={number}"


@pytest.mark.parametrize("count, expected", [
    (1, "one"), (21, "one"), (101, "one"), (1001, "one"),
    (2, "few"), (3, "few"), (4, "few"), (22, "few"), (104, "few"),
    (5, "many"), (11, "many"), (12, "many"), (14, "many"), (25, "many"),
    (111, "many"), (0, "many"),
])
def test_russian_by_hand(count, expected):
    """Written out separately from the frozen table, because Russian is the
    reason the machinery exists and 11 vs 21 is exactly where a rule goes
    wrong: 21 is "one", 11 is "many"."""
    assert plurals.category("ru", count) == expected


def test_turkish_and_chinese():
    """Turkish is one/other in CLDR even though the noun does not change after
    a numeral - a translator may put the same sentence in both forms. Chinese
    has only "other"."""
    assert plurals.category("tr", 1) == "one"
    assert plurals.category("tr", 5) == "other"
    assert plurals.category("zh-CN", 1) == "other"


def test_swedish_is_one_other_like_english():
    """sv is in the first translation wave; without a rule every count
    would take "other" while the page's Intl.PluralRules("sv") picks "one"
    for 1 - the two sides would disagree. The frozen CLDR table has the
    Swedish column too, so the rule is checked against it above."""
    assert plurals.has_rule("sv") and plurals.has_rule("sv-SE")
    assert plurals.category("sv", 1) == "one"
    assert plurals.category("sv", 0) == "other"
    assert plurals.category("sv", 2) == "other"
    assert plurals.category("sv", 21) == "other"
    assert "sv" in PLURAL_CASES["cases"]
    assert set(PLURAL_CASES["cases"]["sv"]) == set(PLURAL_CASES["cases"]["en"])


def test_french_counts_zero_as_singular():
    assert plurals.category("fr", 0) == "one"
    assert plurals.category("en", 0) == "other"


def test_a_regional_tag_uses_its_base_rule():
    assert plurals.category("de-AT", 1) == "one"
    assert plurals.category("ru-BY", 5) == "many"


def test_every_locale_file_has_a_plural_rule():
    """The point the comment cannot make: an eighth language added without a
    rule would silently take "other" everywhere, and "other" is a real form -
    nothing would look broken. It has to fail here instead."""
    for lang in i18n.available():
        assert plurals.has_rule(lang), (
            f"{lang}.json exists but glimta/plurals.py has no rule for it; "
            "every count in that language would quietly use the 'other' form"
        )


def test_a_language_without_a_rule_falls_back_to_other():
    """What happens if one slips through anyway."""
    assert plurals.category("xx", 1) == "other"


def test_plural_selection_end_to_end():
    translator = i18n.Translator("en")
    assert translator("web.panel_count", count=1, low=2400, high=2500).startswith("1 network |")
    assert translator("web.panel_count", count=7, low=2400, high=2500).startswith("7 networks |")


def test_a_missing_category_falls_back_to_other():
    """English text reached from another language: "one" may not be the right
    category there, and a form that exists beats a key."""
    translator = i18n.Translator("en")
    translator.messages = {"x": {"other": "many things"}}
    assert translator("x", count=1) == "many things"


def test_the_page_uses_the_browsers_own_cldr_data():
    page = (PACKAGE / "web" / "static" / "index.html").read_text(encoding="utf-8")
    assert "Intl.PluralRules" in page
    assert "template.other" in page


# --- the auto-scan / history / import string audit ---------------------
#
# en.json was to freeze before the first translation, so this was the last
# comfortable moment to get the ~30 keys these screens added right: prefix
# convention, no plural-by-concat, and the technical vocabulary (format ids,
# JSON) kept consistent.

M11_PREFIXES = (
    "api.autoscan_", "api.history_", "api.import_",
    "web.autoscan_", "web.history_", "web.scrub_", "web.import_",
)


def _m11_keys() -> list[str]:
    return [k for k in EN if k.startswith(M11_PREFIXES)]


def test_the_audit_actually_has_keys_to_check():
    assert len(_m11_keys()) >= 25


def test_every_m11_key_is_flat_snake_case_under_a_known_prefix():
    for key in _m11_keys():
        # one segment after the "api."/"web." prefix, lowercase, words by "_"
        rest = key.split(".", 1)[1]
        assert rest == rest.lower(), key
        assert "__" not in rest, key
        assert re.fullmatch(r"[a-z]+(_[a-z0-9]+)*", rest), key


def test_the_skipped_count_is_a_plural_key_not_a_concatenation():
    """web.autoscan_skipped takes a {count}; it must go through the plural
    machinery (a dict of CLDR forms), not `n + " skipped"` in the page."""
    assert isinstance(EN["web.autoscan_skipped"], dict)
    assert set(EN["web.autoscan_skipped"]) >= {"one", "other"}
    src = (PACKAGE / "web" / "static" / "index.html").read_text(encoding="utf-8")
    assert 't("web.autoscan_skipped", { count:' in src
    # no hand-built "<n> skipped" anywhere
    assert '" skipped"' not in src
    assert '"skipped "' not in src


def test_m11_count_bearing_strings_use_named_parameters():
    """Every string under M11_PREFIXES that shows a number does it with
    {name}, so a language that reorders the sentence still can."""
    for key in _m11_keys():
        value = EN[key]
        forms = value.values() if isinstance(value, dict) else [value]
        for form in forms:
            digits = [c for c in form if c.isdigit()]
            # "24" is allowed as a literal only in a doc-ish default; none of
            # ours carry a bare number - assert that stays true.
            assert not digits, (key, form)


def test_no_m11_web_string_was_left_as_a_bare_passthrough():
    """A value that is only "{x}" adds an indirection and nothing else - the
    scrub_one line now says "Recorded {when}"."""
    for key in _m11_keys():
        if key.startswith("api."):
            continue
        value = EN[key]
        if isinstance(value, str):
            assert value.strip() not in ("{when}", "{count}", "{message}", "{reason}"), key


# --- what a page or a desktop reads never names a flag or a position -
#
# The audience decides the rule, not the key's prefix: web.* is the page,
# error.*_web the page's own wording of a scanner failure, notify.* the desktop
# notification and the glimta-desktop dialog. None of them has a command line
# to type a flag into, and none of them may say where on the screen a thing is
# - a layout change moves things, and "the menu above" would then be a lie.
# The CLI keeps both (cli.*, error.* without the suffix): a terminal reads
# them, and "--interface" is the right remedy there.

_SHOWN_ON_SCREEN_PREFIXES = ("web.", "notify.", "desktop.", "license.")  # desktop.*: the window's own dialogs; license.*: the licence messages

#: Position words a screen text may not use. Word-bounded, case-insensitive:
#: "beside" catches "beside it", not "besides".
_LAYOUT_WORDS = re.compile(r"\b(above|below|underneath|beside)\b", re.IGNORECASE)

#: The one that may: web.walktest_f_below is a signal threshold ("Below -70
#: dBm"), not a place on the screen. (web.note_scan used to say "the dip
#: beside it" - a mark's place in the chart; it now says "inside the band",
#: and needs no exception.)
_LAYOUT_WORDS_ALLOWED = {"web.walktest_f_below"}


def _shown_on_screen(key: str) -> bool:
    """The audience, not the key's name: what a screen shows."""
    return key.startswith(_SHOWN_ON_SCREEN_PREFIXES) or (
        key.startswith("error.") and key.endswith("_web")
    )


def _screen_forms() -> list[tuple[str, str]]:
    """(key, text) for every form of every value a screen shows."""
    forms = []
    for key, value in EN.items():
        if _shown_on_screen(key):
            for form in (value.values() if isinstance(value, dict) else [value]):
                forms.append((key, form))
    return forms


def test_the_audit_covers_the_screen_texts():
    keys = {key for key, _ in _screen_forms()}
    assert {"web.pick_interface_to_scan", "error.scan_failed_web", "notify.port_in_use"} <= keys


#: No screen text names a flag: web.notice_stale_server used to say "start it
#: with --reload", the last one, and now says "restart it" - a packaged
#: glimta upgraded underneath a running server has no --reload to type, and
#: the developer who does knows the flag without the page saying so.
def test_no_screen_text_names_a_command_line_flag():
    offenders = [(key, form) for key, form in _screen_forms() if "--" in form]
    assert offenders == []


#: The page does not render Markdown, so a backtick is shown as a backtick:
#: "`iw scan` briefly interrupts" reached the chart note with both marks in
#: it. A command name in a screen text is plain ("iw scan").
def test_no_screen_text_uses_a_backtick():
    offenders = [(key, form) for key, form in _screen_forms() if "`" in form]
    assert offenders == []


#: The dash is " \u2014 " (an em dash with a space either side), everywhere a
#: screen reads it; " - " was the other spelling half the texts had. A hyphen
#: between two spaces has no other use in these texts - a range is written
#: closed ("0-255") - so there is no allow-list.
def test_screen_texts_spell_the_dash_one_way():
    offenders = [(key, form) for key, form in _screen_forms() if " - " in form]
    assert offenders == []


def test_no_screen_text_says_where_on_the_screen_something_is():
    offenders = [
        (key, form) for key, form in _screen_forms()
        if key not in _LAYOUT_WORDS_ALLOWED and _LAYOUT_WORDS.search(form)
    ]
    assert offenders == []
    # The allow-list must stay honest: an entry that no longer needs it is
    # a stale exception.
    for key in _LAYOUT_WORDS_ALLOWED:
        assert any(_LAYOUT_WORDS.search(form) for k, form in _screen_forms() if k == key), key


#: "{n} scans" is a plural nobody chose: the count is 1 half the time and the
#: noun cannot follow it. A number followed by one of these nouns has to come
#: from a {one, other} key (web.count_*, cli.count_*) - and that holds inside
#: a plural form too: a {one, other} key is chosen by ONE count, so a second
#: number in it ("{scans} scans · {n} networks heard") is still a plural by
#: concatenation for that second number.
#: The countable nouns a text puts after a number, (singular, plural). Every
#: one found after a placeholder in the scanned keys is listed, the later
#: additions among them: byte, device, drop, question, sample, request.
_COUNTED_NOUNS = (
    ("area", "areas"), ("snapshot", "snapshots"), ("walk-test", "walk-tests"),
    ("measurement", "measurements"), ("scan", "scans"), ("network", "networks"),
    ("second", "seconds"), ("byte", "bytes"), ("device", "devices"), ("drop", "drops"),
    ("question", "questions"), ("sample", "samples"), ("request", "requests"),
)
_SINGULARS = "|".join(one for one, _ in _COUNTED_NOUNS)
_PLURALS = "|".join(other for _, other in _COUNTED_NOUNS)

#: A noun may follow the number directly or after one word ("{count} Hedy
#: requests", "{count} new networks"); the word between is not a second noun.
_ONE_WORD = r"(?:[A-Za-z][\w-]* )?"

_PLURAL_BY_CONCAT = re.compile(r"\{\w+\} %s(%s)\b" % (_ONE_WORD, _PLURALS))


#: "up to {max} scans": {max} is the session cap (recording.PLANNED_MAX, 24),
#: a constant that is never 1, so the plural is the only form it ever needs.
#: "of {total} scans": a package none of whose scans could be read is refused
#: with another sentence, so where one was left out there are two or more.
#: "of {total} records": the same of a package none of whose records could be.
_PLURAL_BY_CONSTANT = {"web.autoscan_explainer", "web.package_scans_left_out", "web.package_records_left_out"}


_SINGULAR_AFTER_NUMBER = re.compile(r"\{(\w+)\} %s(%s)\b" % (_ONE_WORD, _SINGULARS))


def _plural_offences(key: str, value) -> list[tuple[str, str]]:
    """Where a number is put before a plural noun without a plural being
    chosen for THAT number.

    A plain string cannot choose one, so any match is an offence. A
    {one, other} value chooses exactly one form for exactly one number - so
    a form with two such numbers pluralises the second by concatenation,
    the "one" form may not carry a plural noun at all, and the placeholder
    the plural follows has to be the one the "one" form puts before the
    singular noun (the same number in both forms). A "one" form that spells
    its number out ("1 area selected") pins no placeholder.
    """
    if not isinstance(value, dict):
        return [(key, value)] if _PLURAL_BY_CONCAT.search(value) else []
    offences = []
    one = value.get("one", "")
    if _PLURAL_BY_CONCAT.search(one):
        offences.append((key, one))
    chosen = {m.group(1) for m in _SINGULAR_AFTER_NUMBER.finditer(one)}
    for name, form in value.items():
        if name == "one":
            continue
        plurals = [m.group(1) for m in re.finditer(r"\{(\w+)\} %s(?:%s)\b" % (_ONE_WORD, _PLURALS), form)]
        if len(plurals) > 1 or (chosen and any(p not in chosen for p in plurals)):
            offences.append((key, form))
    return offences


def _plural_scanned(key: str) -> bool:
    """What the plural rule reads: the screen texts, by audience - the same
    predicate as the four screen rules above - and the CLI's."""
    return _shown_on_screen(key) or key.startswith("cli.")


def test_no_text_puts_a_number_before_a_plural_noun():
    offenders = [
        offence for key, value in EN.items()
        if _plural_scanned(key) and key not in _PLURAL_BY_CONSTANT
        for offence in _plural_offences(key, value)
    ]
    assert offenders == []


def test_the_plural_rule_reads_every_screen_text():
    """The audit used to read "web." and "cli." only: the licence messages
    (license.*), the notifications and the desktop dialogs were never asked."""
    scanned = {key for key in EN if _plural_scanned(key)}
    assert {key for key, _ in _screen_forms()} <= scanned
    assert {"license.device_limit", "notify.port_in_use", "desktop.close_message", "error.scan_timed_out_web",
            "cli.summary", "web.hedy_daily"} <= scanned
    assert not {"api.autoscan_busy", "error.iw_failed", "serve.banner"} & scanned


def test_the_plural_audit_reads_forms_the_way_the_page_chooses_them():
    """The rule on hand-made values, so the audit itself is pinned."""
    assert _plural_offences("k", "{count} scans") == [("k", "{count} scans")]
    assert _plural_offences("k", {"one": "{count} scan", "other": "{count} scans"}) == []
    assert _plural_offences("k", {"one": "1 area selected", "other": "{n} areas selected"}) == []
    # a second number in one form is pluralised by nobody
    assert _plural_offences("k", {"one": "{scans} scans · 1 network heard",
                                  "other": "{scans} scans · {n} networks heard"}) != []
    # the plural follows a different number than the singular did
    assert _plural_offences("k", {"one": "{count} scan", "other": "{n} scans"}) != []
    # a plural noun in the "one" form
    assert _plural_offences("k", {"one": "{count} scans", "other": "{count} scans"}) != []


def test_the_constant_plural_really_is_a_constant_above_one():
    from glimta.core.recording import PLANNED_MAX

    assert PLANNED_MAX > 1
    assert "{max} scans" in EN["web.autoscan_explainer"]


def test_the_count_pieces_exist_in_both_forms():
    """The pieces the sentences are built from, one per noun the audit above
    names for the page, and the CLI's own for its summary line."""
    for key in (
        "web.count_areas", "web.count_snapshots", "web.count_walktests",
        "web.count_measurements", "web.count_scans", "web.count_networks",
        "cli.count_networks",
        # sentences whose number comes from the server, as pieces
        "license.device_limit", "web.hedy_daily", "web.hedy_estimate_series", "web.hedy_error_daily_limit",
    ):
        assert isinstance(EN[key], dict) and set(EN[key]) == {"one", "other"}, key
        assert "{count}" in EN[key]["one"] and "{count}" in EN[key]["other"], key
    # and the removed one-noun key stayed removed: its caller uses the piece
    assert "web.sites_area_counts" not in EN


# --- the grep rules, as tests -----------------------------------------------
#
# Three rules a review found broken in a handful of places each, and
# that a reader of one screen cannot see from another. Source checks on
# purpose: what they guard is that a literal does not come back, not how a
# screen behaves.

_INDEX_HTML = PACKAGE / "web" / "static" / "index.html"
_CHART_PY = PACKAGE / "web" / "chart.py"


def test_the_band_unit_is_spelled_only_by_the_band_keys():
    """"2.4 GHz" is band.2_4 (band.5, band.6) through one helper, bandLabel,
    on every screen - the Live table, the band filter, the panel headings,
    the link panel, the card menu, the run screen, the Snapshots summary and
    the three walk-test cells. No source literal spells the unit any more:
    the page and chart.py wrote it themselves in six places."""
    page = _INDEX_HTML.read_text(encoding="utf-8")
    assert '" GHz"' not in page
    assert 'GHz</button>' not in page
    assert not re.search(r'"[^"\n]*GHz"', _CHART_PY.read_text(encoding="utf-8"))
    assert page.count("function bandLabel(band)") == 1
    for key in ("band.2_4", "band.5", "band.6"):
        assert f't("{key}")' in page, key
    assert "web.link_band" not in EN  # the helper replaced the one-off key


def test_the_unknown_mark_is_one_key():
    """A value the data does not hold reads as cell.unknown everywhere. The
    walk-test screens used to spell their own "--", the Snapshots summary an
    empty cell, the run screen "?"."""
    page = _INDEX_HTML.read_text(encoding="utf-8")
    assert '"--"' not in page
    assert re.search(r'"\?"\s*[:}]', page) is None  # a "?" as a fallback value


def test_the_two_counters_go_through_keys():
    """The closing snapshot's "n/m" and the tab title's "(n/m) Glimta" were
    the page's only two counters built from string concatenation, invisible
    to the key audit."""
    page = _INDEX_HTML.read_text(encoding="utf-8")
    assert 't("web.walktest_closing_progress"' in page
    assert 't("web.autoscan_tab_title"' in page
    assert 'document.title = "("' not in page
    assert 'p.done + "/"' not in page
    assert EN["web.walktest_closing_progress"] == "{done}/{total}"
    assert EN["web.autoscan_tab_title"] == "({done}/{total}) Glimta"


# --- counters ----------------------------------------------------------------


def test_a_short_counter_has_no_spaces_round_its_slash():
    """The rule: "n of m" inside a sentence, "a/b" with no spaces in a
    short slot - the list's "1/1", the wizard's "1/3", the closing bar, the
    tab title. The auto-scan strip ("1 / 24") and the scrub counter ("1 / 1")
    were the two that spaced it."""
    spaced = [(key, form) for key, form in _screen_forms() if re.search(r"\} / \{", form)]
    assert spaced == []
    for key in ("web.autoscan_strip", "web.scrub_counter", "web.walktest_result_cell",
                "web.walktest_step", "web.walktest_closing_progress", "web.autoscan_tab_title"):
        assert re.search(r"\{\w+\}/(\{\w+\}|3)", EN[key]), key


def test_the_early_facts_line_carries_no_count():
    """The title sentence says "Finished after {done} of {planned}"; the
    facts line after it is the duration and the mode only."""
    assert "{done}" not in EN["web.walktest_site_meta_early"]
    assert "{planned}" not in EN["web.walktest_site_meta_early"]
    assert EN["web.walktest_site_meta"].endswith(EN["web.walktest_site_meta_early"])


# --- the spaces a line may not break at ------------------------------------


def test_a_count_and_its_noun_stay_on_one_line():
    """"10 walk-tests" broke as "10" / "walk-tests" in the Sites table
    at 480 and 600px, and every count piece is built the same way - so the
    space after the number is U+00A0 in each of them, and the " · " between
    pieces may break only after the dot (the space before it is U+00A0)."""
    for key in ("web.count_areas", "web.count_snapshots", "web.count_walktests",
                "web.count_measurements", "web.count_scans", "web.count_networks"):
        for form in EN[key].values():
            assert form.startswith("{count}\u00a0"), (key, form)
            assert " " not in form, (key, form)
    for key in ("web.sites_site_counts", "web.walktest_result_cell"):
        assert "\u00a0·" in EN[key] and " ·" not in EN[key], key


# --- one "Show N more" ------------------------------------------------------


def test_every_folded_list_says_show_n_more_with_the_remaining_count():
    """The three list tables (folded at 12) and the area's Surroundings
    table (folded at 6) share one key, web.list_show_more, and its count is
    the number still folded - "Show all 20" (the total) and the History-
    named key it sat beside are gone."""
    assert set(EN["web.list_show_more"]) == {"one", "other"}
    assert "web.history_show_more" not in EN and "web.walktest_show_all" not in EN
    page = _INDEX_HTML.read_text(encoding="utf-8")
    # _limitedTable, the Surroundings table, and a networks table drawn with a
    # row limit (renderNetworksTable) - the remaining count each time
    assert page.count('t("web.list_show_more"') == 3
    assert 't("web.list_show_more", { count: rows.length - state.limit })' in page


# --- count texts with a server number are one/other pieces ---------------------


SERVER_COUNT_PIECES = {
    # key: (the other params, what 1 and 3 read as)
    "license.device_limit": ({}, "This licence is already active on 1 device. Free it to activate this one.",
                             "This licence is already active on 3 devices. Free one of them to activate this one."),
    "web.hedy_daily": ({"used": 0}, "Today: 0 of 1 request", "Today: 0 of 3 requests"),
    "web.hedy_estimate_series": ({"interval": "5 min", "duration": "5m"},
                                 "1 scan, one every 5 min; about 5m in total.",
                                 "3 scans, one every 5 min; about 5m in total."),
    "web.hedy_error_daily_limit": ({"time": "02:00"},
                                   "Today's limit of 1 Hedy request is reached. The count restarts at 02:00.",
                                   "Today's limit of 3 Hedy requests is reached. The count restarts at 02:00."),
}


@pytest.mark.parametrize("key", sorted(SERVER_COUNT_PIECES))
def test_a_server_count_piece_reads_one_at_1_and_other_at_3_in_python(key):
    params, one, other = SERVER_COUNT_PIECES[key]
    assert i18n.t(key, count=1, **params) == one
    assert i18n.t(key, count=3, **params) == other


def test_the_plural_rule_sees_a_noun_one_word_after_the_number():
    assert _plural_offences("k", "Today's limit of {limit} Hedy requests is reached.") != []
    assert _plural_offences("k", "The last snapshot added {count} new networks.") != []
    assert _plural_offences("k", {"one": "{count} Hedy request", "other": "{count} Hedy requests"}) == []
    assert _plural_offences("k", {"one": "added 1 new network", "other": "added {count} new networks"}) == []
