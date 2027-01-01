"""The app as a harness page of the tests sees it: allowed in a frame.

Every answer of the server forbids framing (glimta.web.answer_headers). The
page tests drive the page inside an iframe of a harness page on the same
server, so they serve the app through this wrapper, which takes the two
framing headers off again and changes nothing else. Only `serving(app,
framed=True)` (tests/test_license_page.py) uses it.
"""

from __future__ import annotations

_FRAMING = {b"x-frame-options", b"content-security-policy"}


class Framed:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        async def without(message):
            if message["type"] == "http.response.start":
                message = {**message, "headers": [(name, value) for name, value in message.get("headers", [])
                                                  if name.lower() not in _FRAMING]}
            await send(message)

        await self.app(scope, receive, without)
