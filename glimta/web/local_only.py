"""Account, Hedy and deletion only from this computer.

The local API has no identity: whoever can reach it is the user. On
127.0.0.1 that is this computer's own processes. Started with ``--host``
(serve.exposed_warning says so), it is everyone on the network - and until
this check, everyone on the network could spend the user's Hedy credit
(``/api/hedy/turn``; the bearer token lives on the server and is never asked
of the client), activate or release the licence, grant the polkit
authorisation and delete sites, areas, walk-tests and conversations.

The rule: another device
on the network may LOOK and MEASURE - every GET, and starting and stopping
a scan, an auto-scan, a snapshot or a walk-test - which is what opening
Glimta to the network is for ("look at it on the phone"). It may not:

- use Hedy at all (``/api/hedy``, any method - reading a conversation
  included: it holds the user's questions);
- touch the licence (``/api/license``, any method - the status GET is a
  licence read, and the specific rule wins over "GETs stay open");
- grant or revoke the scan authorisation (``POST /api/authorize``);
- delete anything: every DELETE, and the two POST commands that delete
  (``/api/sites`` ``delete_site``, ``/api/snapshots`` ``delete_area``).

"This computer" is the connection's peer address (``scope["client"]``): a
loopback address - 127.0.0.0/8, ``::1`` and ``::ffff:127.x`` - or no peer
address at all (a transport without one; uvicorn over TCP always has one).
A peer address that is not an address is not local: what cannot be read as
loopback is not treated as loopback. Starlette's TestClient says
``("testclient", 50000)`` by default, so tests/conftest.py gives every
TestClient a loopback peer, and the tests of this rule pass a LAN one.

An ASGI middleware next to glimta.web.cross_site rather than a dependency
on each route: the rule is a table of paths and methods, and a table is
read in one place. The two deleting POSTs are the only reason the body is
looked at - buffered here and replayed to the route unchanged; a body that
is not JSON goes on to the route, which answers 400 as it always did.
403: the server understood the request and will not do it for this caller.
"""

from __future__ import annotations

import ipaddress
import json

from fastapi.responses import JSONResponse

from glimta.i18n import t

STATUS = 403

#: Path prefixes refused for every method.
LOCAL_PREFIXES = ("/api/hedy", "/api/license")
#: (method, path) refused.
LOCAL_ROUTES = frozenset({("POST", "/api/authorize")})
#: path -> the POST "action" values that delete.
DELETING_ACTIONS = {"/api/sites": frozenset({"delete_site"}),
                    "/api/snapshots": frozenset({"delete_area"})}


def is_loopback(client) -> bool:
    """Whether the peer is this computer: a loopback address, or no peer
    address at all. Anything else - another address, or something that
    is not one - is not."""
    if client is None:
        return True
    host = client[0] if isinstance(client, (tuple, list)) and client else None
    if not isinstance(host, str):
        return False
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    # ::ffff:127.0.0.1 - an IPv4 peer on a dual-stack socket. Python 3.11's
    # is_loopback does not look through the mapping; 3.13's does.
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or (mapped is not None and mapped.is_loopback)


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def local_only(method: str, path: str) -> bool:
    """Whether this request is one of the kinds only this computer may make -
    decided from the method and the path alone."""
    method = method.upper()
    if method == "DELETE":
        return True
    if any(_under(path, prefix) for prefix in LOCAL_PREFIXES):
        return True
    return (method, path) in LOCAL_ROUTES


def deleting_action(method: str, path: str, body: bytes) -> bool:
    """Whether a POST to one of the two command routes asks for a deletion."""
    actions = DELETING_ACTIONS.get(path)
    if method.upper() != "POST" or actions is None:
        return False
    try:
        command = json.loads(body)
    except ValueError:
        return False
    except RecursionError:
        return True  # not readable here, so not known to be harmless
    return isinstance(command, dict) and command.get("action") in actions


class LocalOnlyActions:
    """The middleware. Every HTTP request from a peer that is not this
    computer is looked at; everything from this computer passes untouched."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or is_loopback(scope.get("client")):
            await self.app(scope, receive, send)
            return
        method, path = scope["method"], scope.get("path", "")
        if local_only(method, path):
            await self._refuse(scope, receive, send)
            return
        if method.upper() == "POST" and path in DELETING_ACTIONS:
            # Read the body to see the action, then hand the route the same
            # messages it would have received.
            messages = []
            while True:
                message = await receive()
                messages.append(message)
                if message["type"] != "http.request" or not message.get("more_body", False):
                    break
            body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.request")
            if deleting_action(method, path, body):
                await self._refuse(scope, receive, send)
                return

            async def replay():
                if messages:
                    return messages.pop(0)
                return await receive()

            await self.app(scope, replay, send)
            return
        await self.app(scope, receive, send)

    @staticmethod
    async def _refuse(scope, receive, send) -> None:
        response = JSONResponse(status_code=STATUS, content={"error": t("api.local_only")})
        await response(scope, receive, send)
