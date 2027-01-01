"""The Rescan button while the page waits for the list of cards: no scan is
running then, and the button says what is being waited for."""

from __future__ import annotations

import asyncio
import html
import json
import re
import time

import pytest

from browser_run import launch
from glimta import i18n
from glimta.core.scanner.mock import MockScanner
from glimta.web import app as app_module
from glimta.web.app import create_app
from test_license_page import serving

_BUTTON = '<button id="rescan" class="primary"></button>'
#: Every text the button has, in order, from before the page's own script.
_NOTED = _BUTTON + """<script>
{
  const button = document.getElementById("rescan"), said = [];
  const note = () => {
    const now = button.textContent;
    if (now && now !== said[said.length - 1]) said.push(now);
    document.body.dataset.said = JSON.stringify(said);
  };
  new MutationObserver(note).observe(button, { childList: true, characterData: true, subtree: true });
}
</script><img src="/held-until-the-scan" alt="">"""


class _Held:
    """The app, and an image that is answered a moment after the first scan:
    it holds the page's load event, so that the browser, on the real clock,
    gives the page as it is then."""

    def __init__(self, app, after: float) -> None:
        self.app, self.after, self.scanned = app, after, False

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] == "/held-until-the-scan":
            deadline = time.monotonic() + 40
            while not self.scanned and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            await asyncio.sleep(self.after)
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, send)
        self.scanned = self.scanned or scope.get("path") == "/api/scan"


class _SlowList(MockScanner):
    """The system holds the list of cards for `held` seconds."""

    held = 0.0

    def interfaces(self):
        time.sleep(self.held)
        return super().interfaces()


_WAIT = "const CARD_LIST_WAIT_MS = 500;"


def _said(monkeypatch, tmp_path, held: float, wait: str = _WAIT, after: float = 1) -> list[str]:
    source = app_module.INDEX_HTML.read_text(encoding="utf-8")
    assert source.count(_BUTTON) == source.count(_WAIT) == 1
    page = tmp_path / "index.html"
    page.write_text(source.replace(_BUTTON, _NOTED).replace(_WAIT, wait), encoding="utf-8")
    monkeypatch.setattr(app_module, "INDEX_HTML", page)
    scanner = _SlowList()
    app = create_app(scanner)
    scanner.held = held
    with serving(_Held(app, after)) as base:
        dom = launch(base + "/", budget=None).stdout
    assert "<tr" in dom, "the scan did not arrive"
    return json.loads(html.unescape(re.search(r'data-said="([^"]*)"', dom).group(1)))


@pytest.mark.parametrize("lang", ["en", "tr", "sv", "de"])
def test_a_list_that_is_held_is_named_and_then_the_scan_is(lang, monkeypatch, tmp_path):
    messages = i18n.load(lang)
    monkeypatch.setattr(i18n, "_current", i18n.Translator(lang))
    said = _said(monkeypatch, tmp_path, held=2)
    scanning = messages["web.scanning"]
    assert said[-4:] == [scanning, messages["web.waiting_for_cards"], scanning, messages["web.rescan"]]


def test_a_list_that_comes_at_once_is_never_spoken_of(monkeypatch, tmp_path):
    """With five seconds instead of half of one: a busy machine can take
    longer than the half to answer at once. The page is kept for six after the
    scan, so a wait that nobody ended would still be heard."""
    said = _said(monkeypatch, tmp_path, held=0, wait="const CARD_LIST_WAIT_MS = 5000;", after=6)
    assert said[-2:] == [i18n.load("en")["web.scanning"], i18n.load("en")["web.rescan"]]
    assert i18n.load("en")["web.waiting_for_cards"] not in said
