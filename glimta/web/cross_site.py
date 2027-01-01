"""Refuse API requests that another website made.

The Host check (glimta.web.host_check) stops DNS rebinding, not this: a form
on any site can POST to ``http://127.0.0.1:8765/api/walktests/stop`` and the
browser sends it with a correct ``Host: 127.0.0.1:8765``. The JSON-only rule
protects the routes with a body; the bodyless ones had nothing. The browser
says where a request came from, and this reads it:

- Any method, path under ``/api/``: ``Sec-Fetch-Site`` present and not
  ``same-origin`` or ``none`` -> refused. (``same-site`` is refused too:
  another port on this machine is another application.)
- POST, PUT, PATCH, DELETE, any path: the same ``Sec-Fetch-Site`` rule, and
  ``Origin`` present and not exactly this server's own origin,
  ``http://<Host header>`` -> refused; ``Origin: null`` (a sandboxed frame, a
  file:// page) included.
- Neither header -> allowed. That is curl, the desktop window's and serve's
  own urllib probes, and a test client: nothing a browser sends for a page on
  another site, since every current browser sends Sec-Fetch-Site on every
  request and Origin on a cross-origin POST.

GET used to be left alone, on the reasoning that it changes nothing. It does
here: ``GET /api/scan`` runs a scan - with root through polkit, so a page on
any site holding ``<img src="http://127.0.0.1:8765/api/scan">`` started one,
or made the polkit password window appear. So every method is checked under
``/api/``, by ``Sec-Fetch-Site`` alone: a browser sends it on an image, a
script or a fetch alike, and does not send ``Origin`` on a GET. The pages
(``/``, ``/history``, ...) stay open to a GET from anywhere - a link to
Glimta on another site has to work, and the page it opens does not start its
scan by itself (``opened_by_another_site``) - and a request without the header (not
a browser) is never refused. 403: the server understood the request and will
not do it for this caller.
"""

from __future__ import annotations

from fastapi.responses import JSONResponse

from glimta.i18n import t

STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
SAME_SITE_VALUES = frozenset({"same-origin", "none"})
API_PREFIX = "/api/"
STATUS = 403


def opened_by_another_site(fetch_site: str | None) -> bool:
    """Whether a page load came from a link, a script or a form on another
    website, by its ``Sec-Fetch-Site``. An address typed or handed over by the
    system says ``none``, the page's own links and its reload say
    ``same-origin``; a browser window that sends nothing is not one."""
    return fetch_site is not None and fetch_site.strip().lower() not in SAME_SITE_VALUES


def cross_site(method: str, path: str, headers: dict[bytes, bytes]) -> bool:
    """Whether this request is one another website made that is not to be
    served: any method under ``/api/``, or a state-changing one anywhere."""
    state_changing = method.upper() in STATE_CHANGING
    if not state_changing and not path.startswith(API_PREFIX):
        return False
    fetch_site = headers.get(b"sec-fetch-site")
    if fetch_site is not None and opened_by_another_site(fetch_site.decode("latin-1")):
        return True
    if not state_changing:
        return False
    origin = headers.get(b"origin")
    if origin is not None:
        host = headers.get(b"host", b"").decode("latin-1").strip().lower()
        if origin.decode("latin-1").strip().lower() != f"http://{host}":
            return True
    return False


class SameOriginWrites:
    """The middleware. Every HTTP request; the API and the state-changing
    ones are looked at."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and cross_site(
            scope["method"], scope.get("path", ""), dict(scope.get("headers") or [])
        ):
            response = JSONResponse(status_code=STATUS, content={"error": t("api.cross_site_refused")})
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
