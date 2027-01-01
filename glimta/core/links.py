"""Which address may be opened in a browser.

An answer of the server names its sources, with an address for each. One rule
says which of them becomes a link, and what the desktop window hands to the
system: https, or http to this machine - where the product speaks http itself
(the server address of glimta.core.license_client, the local page). The page
applies the same rule (hedyLink in index.html).
"""

from __future__ import annotations

import re
import urllib.parse

#: The hosts plain http is spoken to: this machine.
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

#: Characters on which two readers of one address may disagree about its host.
_AMBIGUOUS = re.compile(r"[\x00-\x20\x7f-\xa0\\]")


def openable(url: object) -> bool:
    """Whether ``url`` is an address a link may lead to."""
    if not isinstance(url, str) or _AMBIGUOUS.search(url):
        return False
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    return bool(host) and (parts.scheme == "https" or (parts.scheme == "http" and host in LOCAL_HOSTS))
