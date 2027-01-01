"""Which address becomes a link, and what the desktop window hands to the
system (glimta.core.links): https, or http to this machine."""

from __future__ import annotations

import json

import pytest

from glimta.core.links import openable
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from glimta.web.hedy_service import _answer_items
from test_page_pins import render

OPENED = ["https://www.wi-fi.org/discover-wi-fi", "https://example.org:8443/a?b=c#d", "HTTPS://EXAMPLE.org/",
          "http://127.0.0.1:8765/", "http://localhost/x", "http://[::1]:8765/"]
NOT_OPENED = ["http://example.org/", "javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,x", "file:///etc/x",
              "smb://host/share", "ssh://host", "mailto:a@example.org", "vscode://x", "//example.org/", "/hedy", "x",
              "", "https://", "https:", "http://example.org\\@127.0.0.1/", "http://127.0.0.1.example.org/",
              "http://127.0.0.1@example.org/", " javascript:alert(1)", "java\nscript:alert(1)", "https://[bad"]


@pytest.mark.parametrize("url", OPENED)
def test_an_https_address_or_one_of_this_machine_is_opened(url):
    assert openable(url)


@pytest.mark.parametrize("url", [*NOT_OPENED, None, 7, ["https://example.org"], b"https://example.org"])
def test_no_other_address_is(url):
    assert not openable(url)


class _Plain:
    def segments(self, text, _cards):
        return [{"text": text}]

    def joined(self, segments):
        return "".join(s["text"] for s in segments)


def test_a_source_keeps_its_title_without_such_an_address():
    sources = {"a": {"title": "A", "publisher": "P", "url": "https://example.org/"},
               "b": {"title": "B", "publisher": "P", "url": "file:///etc/x"}, "c": "no details"}
    [item] = _answer_items([{"text": "x", "label": "general", "sources": ["a", "b", "c", "d"]}], sources, _Plain())
    assert [(s["id"], s["title"], s["url"]) for s in item["sources"]] == [
        ("a", "A", "https://example.org/"), ("b", "B", None), ("c", None, None), ("d", None, None)]


def test_the_page_makes_no_link_of_such_an_address():
    """The page's own check, given the addresses directly."""
    out = render("/hedy", """
    const item = { label: "general", text: "x", segments: [{ text: "x" }], sources: %s };
    const node = d.createElement("div");
    w.hedyAnswerItem(node, item);
    out.links = [...node.querySelectorAll("a")].map((a) => a.textContent);
    out.text = node.querySelector(".hedy-sources").textContent;
""" % json.dumps([{"id": str(i), "title": f"[{url}]", "url": url} for i, url in enumerate(OPENED + NOT_OPENED)]),
        app=create_app(MockScanner()))
    # A browser reads past the space and the line break; what is left is no https either.
    assert out["links"] == [f"[{url}]" for url in OPENED]
    assert "[smb://host/share]" in out["text"]
