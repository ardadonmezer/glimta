"""The headers every answer of the local server carries.

- ``Content-Security-Policy: frame-ancestors 'none'`` and
  ``X-Frame-Options: DENY``: no page shows Glimta inside a frame. The policy
  has this one directive, so what the page itself may load is as it was.
- ``X-Content-Type-Options: nosniff``: an answer is what its Content-Type
  says it is.

The middleware is added last, so it runs around the others: a refusal by the
Host check carries the headers too. The one answer made outside it, for an
exception nothing handled, is ``server_error``.
"""

from __future__ import annotations

from starlette.responses import PlainTextResponse

HEADERS = {
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}
_RAW = [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in HEADERS.items()]
_NAMES = frozenset(name for name, _value in _RAW)


class AnswerHeaders:
    """The middleware."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message):
            if message["type"] == "http.response.start":
                kept = [(name, value) for name, value in message.get("headers", [])
                        if name.lower() not in _NAMES]
                message = {**message, "headers": kept + _RAW}
            await send(message)

        await self.app(scope, receive, with_headers)


def server_error(_request, _exc: Exception) -> PlainTextResponse:
    """What the server says without a handler, with the headers. The
    exception goes on to the log as before."""
    return PlainTextResponse("Internal Server Error", status_code=500, headers=HEADERS)
