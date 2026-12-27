"""glimta-scan's table is laid out by the cells a terminal gives each
character, not by how many characters there are: a name with an emoji or CJK
characters in it must not push the columns after it out of line."""

import pytest

from glimta import cli, i18n
from glimta.core.models import Network


@pytest.fixture(autouse=True)
def english():
    i18n.use("en")


def _net(bssid: str, ssid: str | None, hidden: bool = False) -> Network:
    return Network(bssid=bssid, ssid=ssid, hidden=hidden, band="5", channel=36, signal_dbm=-50.0)


def _cells_before(line: str, marker: str) -> int:
    """The terminal cells in front of ``marker`` on ``line``."""
    return cli.display_width(line[:line.index(marker)])


@pytest.mark.parametrize("text, cells", [
    ("", 0),
    ("Home WiFi", 9),
    ("Küche äö", 8),             # umlauts: one cell each
    ("é", 1),                              # e + combining acute: one cell
    ("住宅", 4),                         # CJK: two cells each
    ("ＡＢ", 4),                         # fullwidth Latin: two cells each
    ("\U0001F600", 2),                           # a 4-byte emoji: two cells
    ("Cafe \U0001F600", 7),
    ("\U0001F468‍\U0001F469", 4),           # joiner takes no cell
])
def test_display_width(text, cells):
    assert cli.display_width(text) == cells


@pytest.mark.parametrize("ssid", ["Cafe \U0001F600", "住宅", "Küche äö",
                                  "école", "ＨＯＭＥ"])
def test_the_columns_after_an_unusual_name_stay_in_line(ssid):
    table = cli.render_table([_net("02:00:00:00:00:01", "Home WiFi"), _net("02:00:00:00:00:02", ssid)])
    header, rule, plain, unusual = table.splitlines()
    column = _cells_before(header, "BSSID")
    assert _cells_before(plain, "02:00:00:00:00:01") == column
    assert _cells_before(unusual, "02:00:00:00:00:02") == column
    # the rule under the header is as wide as the widest cell, in cells
    assert cli.display_width(rule.split("  ")[0]) == max(cli.display_width(ssid), 9)
    # and every later column starts where the header's does
    for marker in ("Band", "Channel", "Signal"):
        assert _cells_before(unusual, "5 GHz" if marker == "Band" else
                             "36" if marker == "Channel" else "-50") == _cells_before(header, marker)


def test_an_emoji_name_is_two_cells_per_emoji_not_one_character():
    table = cli.render_table([_net("02:00:00:00:00:01", "\U0001F600\U0001F600\U0001F600"),
                              _net("02:00:00:00:00:02", "ab")])
    header, _, wide, narrow = table.splitlines()
    assert _cells_before(header, "BSSID") == 6 + 2
    assert narrow.startswith("ab" + " " * 4 + "  02:00")


def test_plain_ascii_is_laid_out_exactly_as_str_ljust_does():
    networks = [_net("02:00:00:00:00:01", "Home WiFi"), _net("02:00:00:00:00:02", "x"),
                _net("02:00:00:00:00:03", None, hidden=True)]
    headers = [i18n.t(f"table.header.{c}") for c in cli.TABLE_COLUMNS]
    rows = [[cli._ssid_cell(n), n.bssid, cli._cell(cli.band_label(n.band)), cli._cell(n.channel),
             cli._width_cell(n), cli._signal_cell(n), cli._security_cell(n), cli._generation_cell(n),
             cli._age_text(n.age_s)]
            for n in networks]
    widths = [max(len(c) for c in column) for column in zip(headers, *rows)]

    def old_line(cells):
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    expected = "\n".join([old_line(headers), "  ".join("-" * w for w in widths), *map(old_line, rows)])
    assert cli.render_table(networks) == expected


def test_the_trailing_column_carries_no_trailing_spaces():
    table = cli.render_table([_net("02:00:00:00:00:01", "住宅")])
    assert all(line == line.rstrip() for line in table.splitlines())
