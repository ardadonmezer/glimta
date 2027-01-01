"""What the local API reads of a request: a body of bounded size, and no JSON
that cannot be used.

Every route but one takes a small JSON object; the import of a scan file has
its own, larger limit (glimta.web.app.IMPORT_MAX_BYTES) and reads its body
itself. For the others this middleware reads the body - up to BODY_MAX_BYTES,
and no further - and hands the route the same bytes. In the place of a body
over the limit, or of JSON nothing can be done with (nested without end, text
that cannot be written as UTF-8: glimta.core.jsontext), the route gets one
that is not JSON. So each route answers what it already answers to a body it
cannot read, and a route that reads none is not concerned.

Runs before glimta.web.local_only, which looks at the body as well: both see
the same bytes. The method and header checks come before it.
"""

from __future__ import annotations

from glimta.core import jsontext

#: Far above the largest body the page sends: a question of 4000 characters.
BODY_MAX_BYTES = 1024 * 1024
#: Methods whose body no route reads.
_NO_BODY = frozenset({"GET", "HEAD", "OPTIONS"})
#: Reads its own body, up to its own limit.
IMPORT_PATH = "/api/history/import"
#: What a route gets in the place of a body it could not use.
UNREADABLE = b"{"


async def _read(scope, receive) -> tuple[bytes | None, dict | None]:
    """(the body, None); (None, None) for one over the limit - told by
    Content-Length before reading, and counted while reading; or the message
    that came instead of the rest (the client has gone)."""
    declared = dict(scope.get("headers") or []).get(b"content-length", b"")
    if declared.isdigit() and int(declared) > BODY_MAX_BYTES:
        return None, None
    chunks, size = [], 0
    while True:
        message = await receive()
        if message["type"] != "http.request":
            return b"".join(chunks), message
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > BODY_MAX_BYTES:
            return None, None
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks), None


def _usable(body: bytes) -> bool:
    try:
        jsontext.loads(body)
    except jsontext.UnusableJson:
        return False
    except ValueError:
        pass  # not JSON: the route's own answer
    return True


class RequestBodies:
    """The middleware."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if (scope["type"] != "http" or scope["method"].upper() in _NO_BODY
                or scope.get("path") == IMPORT_PATH):
            await self.app(scope, receive, send)
            return
        body, gone = await _read(scope, receive)
        if gone is None and (body is None or not _usable(body)):
            body = UNREADABLE
        # A client that left mid-body: what came of it, still marked unfinished.
        waiting = [{"type": "http.request", "body": body, "more_body": gone is not None}]
        if gone is not None:
            waiting.append(gone)

        async def replay():
            return waiting.pop(0) if waiting else await receive()

        await self.app(scope, replay, send)
