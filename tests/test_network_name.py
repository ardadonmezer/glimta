"""The three states of a network's name, and the key that keeps them in a row."""

from __future__ import annotations

import pytest

from glimta.core.network_name import HIDDEN, NAMED, UNNAMED, hidden_key, name_state


@pytest.mark.parametrize("ssid, hidden, state", [
    ("example", True, HIDDEN), ("example", False, NAMED), ("example", None, NAMED),
    ("", True, HIDDEN), ("", False, UNNAMED), ("", None, UNNAMED),
    (None, True, HIDDEN), (None, False, UNNAMED), (None, None, UNNAMED),
    ("caf\\xe9", False, NAMED),
])
def test_the_state_of_a_name(ssid, hidden, state):
    assert name_state(ssid, hidden) == state


@pytest.mark.parametrize("ssid, hidden, row", [
    (None, True, {"hidden": True}), (None, False, {"hidden": False}), (None, None, {}),
    ("", True, {"hidden": True}), ("", False, {"hidden": False}), ("", None, {}),
    ("example", True, {}), ("example", False, {}), ("example", None, {}),
])
def test_a_row_says_whether_it_was_hidden_only_without_a_name(ssid, hidden, row):
    assert hidden_key(ssid, hidden) == row


@pytest.mark.parametrize("ssid", ["example", "", None])
@pytest.mark.parametrize("hidden", [True, False, None])
def test_a_row_without_a_name_keeps_its_state(ssid, hidden):
    kept = hidden_key(ssid, hidden).get("hidden")
    if not ssid:
        assert name_state(ssid, kept) == name_state(ssid, hidden)
