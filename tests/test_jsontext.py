"""glimta.core.jsontext: JSON this program did not write itself."""

from __future__ import annotations

import json

import pytest

from glimta.core import jsontext

HALF_PAIR = "\\ud8" + "00"     # as it stands in the file: an escape


def _nested(depth: int) -> str:
    return "[" * depth + "]" * depth


@pytest.mark.parametrize("raw", ['{"a": [1, "b", null]}', b'{"a": "\xc3\xa7"}', '"\\ud83d\\ude00"',
                                 '"\\\\ud800"', _nested(jsontext.MAX_DEPTH)])
def test_ordinary_json_reads_as_json_loads_reads_it(raw):
    assert jsontext.loads(raw) == json.loads(raw)


@pytest.mark.parametrize("raw", [f'{{"a": "{HALF_PAIR}"}}', f'{{"{HALF_PAIR}": 1}}',
                                 f'{{"a": "{HALF_PAIR}"}}'.encode(), '"\ud800"'])
def test_a_text_that_cannot_be_written_as_utf8_is_refused(raw):
    with pytest.raises(jsontext.UnusableJson):
        jsontext.loads(raw)


@pytest.mark.parametrize("depth", [jsontext.MAX_DEPTH + 1, 900, 100_000])
def test_json_nested_too_deep_is_refused(depth):
    with pytest.raises(jsontext.UnusableJson):
        jsontext.loads(_nested(depth))


@pytest.mark.parametrize("raw", ["{bad", b'{"a": "\xff"}', b'"\xed\xa0\x80"', ""])
def test_what_is_not_json_stays_a_value_error(raw):
    with pytest.raises(ValueError):
        jsontext.loads(raw)
