"""Answer only requests addressed to this machine.

The local API performs account actions now (activate, deactivate, remove a
device), so "it only listens on 127.0.0.1" is no longer enough on its own. A
web page on any site can make the browser send requests to 127.0.0.1 through
DNS rebinding: its own name, re-pointed at 127.0.0.1, with the page's origin
unchanged and the request carrying ``Host: <its own name>``. Checking the Host
header closes that door - an attacker cannot make the browser send
``Host: 127.0.0.1`` for a name it controls.

Allowed: ``localhost``, ANY IP literal (IPv4, or IPv6 in brackets),
and the exact ``--host`` the server was started with - each with any port or
none (the port adds nothing against rebinding). DNS rebinding needs a name:
the attacker's page keeps its own origin, so the browser keeps sending its
own name as the Host. An IP literal cannot be rebound, so allowing every one
costs nothing - and it is what keeps a LAN client working when the server
was started with ``--host 0.0.0.0`` (a phone on the same network opens
``http://192.168.1.10:8765``). Every other name, a missing or malformed Host
included, gets 421 Misdirected Request: the request reached a server that
does not answer for that authority - which is exactly the situation, and it
is not a claim about who the caller is (403 would be).

Names match exactly, with no normalisation: ``localhost.`` (the fully
qualified spelling, trailing dot) is refused. Nothing legitimate sends it,
and one exact name is easier to trust than a rule about which spellings are
the same name.

A plain ASGI middleware rather than Starlette's TrustedHostMiddleware: that
one answers 400, and matches ``*`` patterns this list does not need.
"""

from __future__ import annotations

import ipaddress
import re

from fastapi.responses import JSONResponse

from glimta.i18n import t

#: The one name allowed; every IP literal is allowed besides (is_ip_literal).
LOCAL_NAMES = frozenset({"localhost"})

STATUS = 421

_PORT = re.compile(r":\d{1,5}")


def host_name(value: str) -> str | None:
    """The name part of a Host header value, lowercased, or None when the
    value is not a name with an optional numeric port."""
    value = value.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return None
        name, rest = value[: end + 1], value[end + 1:]
    else:
        name, sep, port = value.partition(":")
        rest = sep + port
    if rest and not _PORT.fullmatch(rest):
        return None
    return name or None


def is_ip_literal(name: str) -> bool:
    """A dotted IPv4 address, or an IPv6 address in brackets - as a Host
    header carries them. "1.2.3.4.nip.io" is a name, not a literal."""
    try:
        if name.startswith("[") and name.endswith("]"):
            ipaddress.IPv6Address(name[1:-1])
        else:
            ipaddress.IPv4Address(name)
    except ValueError:
        return False
    return True


def allowed_names(extra_host: str | None = None) -> frozenset[str]:
    """LOCAL_NAMES, plus the server's own --host when it is something else
    (an IPv6 literal in the brackets a Host header carries it in)."""
    if not extra_host:
        return LOCAL_NAMES
    name = extra_host.strip().lower()
    if ":" in name and not name.startswith("["):
        name = f"[{name}]"
    return LOCAL_NAMES | {name}


class LocalHostOnly:
    """The middleware. Every HTTP request, pages and API alike."""

    def __init__(self, app, extra_host: str | None = None) -> None:
        self.app = app
        self.allowed = allowed_names(extra_host)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            raw = dict(scope.get("headers") or []).get(b"host")
            name = host_name(raw.decode("latin-1")) if raw is not None else None
            if name is None or not (name in self.allowed or is_ip_literal(name)):
                response = JSONResponse(status_code=STATUS, content={"error": t("api.host_refused")})
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)
