"""Which plural form a count needs, for the languages Glimta plans to speak.

These are the CLDR cardinal rules, written out by hand rather than pulled in
with a library. The reasoning: we need seven known languages, not arbitrary
CLDR; the rules for those seven are short and have been stable for years; and a
seven-megabyte dependency for eight plural sites is out of proportion.

The risk of hand-writing them is getting one wrong in a way that looks fine -
"it fell back to other" and "it chose the right form" are indistinguishable
from the outside. So the rules were cross-checked against Babel's CLDR data
across a large range of numbers, and the result of that comparison is committed
as tests/plural_cases.json. The check runs offline from then on, and it fails if
anyone edits a rule to something CLDR does not say.

Adding an eighth language means adding a rule here. That is enforced by a test,
not by this comment: a locale file with no rule fails the suite.
"""

from __future__ import annotations

#: CLDR category names, in the order they are conventionally listed.
CATEGORIES = ("zero", "one", "two", "few", "many", "other")

OTHER = "other"


def _english(n: int) -> str:
    return "one" if n == 1 else OTHER


def _french(n: int) -> str:
    # 0 counts as singular in French: "0 réseau", not "0 réseaux".
    return "one" if n in (0, 1) else OTHER


def _russian(n: int) -> str:
    # 1, 21, 31 ... but not 11: сеть / сети / сетей.
    if n % 10 == 1 and n % 100 != 11:
        return "one"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return "few"
    return "many"


def _other_only(n: int) -> str:
    # Chinese does not inflect for number at all.
    return OTHER


#: One entry per language Glimta plans to speak. Swedish is `one`/`other` like
#: English (CLDR: ett nätverk, två nätverk). Turkish is `one`/`other` in
#: CLDR even though the noun does not change after a numeral - a translator can
#: put the same sentence in both forms, which is a choice the data allows and
#: the code should not make for them.
RULES = {
    "en": _english,
    "de": _english,
    "es": _english,
    "sv": _english,
    "tr": _english,
    "pt": _french,
    "pt-BR": _french,
    "fr": _french,
    "ru": _russian,
    "zh": _other_only,
    "zh-CN": _other_only,
}


def has_rule(lang: str) -> bool:
    return lang in RULES or lang.split("-")[0] in RULES


def category(lang: str, count: int) -> str:
    """The CLDR category for this count, or "other" for a language we do not
    have a rule for - the safest single form, and the one every language has."""
    rule = RULES.get(lang) or RULES.get(lang.split("-")[0])
    return rule(count) if rule else OTHER
