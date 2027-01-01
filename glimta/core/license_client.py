"""The client half of docs/client-server-contract.md: one method per endpoint.

This module talks to glimta-server and nothing else. It holds no state - the
device token comes in as an argument and goes out in a result - and it decides
nothing: no retries, no fallback, no message. What it does decide is which of
three things went wrong, because that is the one question the caller cannot
answer afterwards:

- ``NetworkUnavailable`` - this machine has no way out: no resolver could
  be asked (the usual offline case), or there is no route. The fix is on
  the user's side.
- ``ServerUnreachable`` - the way out exists, but our server did not answer
  as a server: a timeout, a refused connection, a TLS failure, an HTTP
  error without a contract error body (a 502 from a proxy, an HTML page) -
  or a resolver that answered that our name does not exist. The fault is
  on our side, or somewhere in between.
- ``ContractError`` - the server answered, with a code from the closed list
  in section 6, and the extra field that code carries.

No other host is ever probed to tell the first two apart: "is the internet
up?" answered by asking someone else would be a guess dressed as a
measurement, and a request the user never agreed to.

**HTTP is the standard library's.** ``urllib.request`` with the default TLS
context (certificates verified), the environment's proxy settings honoured
(``https_proxy``, ``no_proxy`` - unlike the localhost probes in serve.py and
the desktop window, which skip the proxy on purpose), and redirects refused:
a redirected request would carry the device token to wherever the redirect
pointed. Plain http is refused before any connection unless the host is this
machine, which is what the test suite's local server needs and nothing else.

**A call has an end.** The timeout is the whole call's, from the name lookup
to the last byte, not the time between two bytes; and an answer is read up to
``ANSWER_MAX_BYTES``. What goes over either is the server's failure
(``ServerUnreachable``), like any other answer that is not one.
"""

from __future__ import annotations

import errno
import http.client
import json
import os
import socket
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from glimta.core import jsontext
from glimta.core import platform as _platform
from glimta.core.links import LOCAL_HOSTS
from glimta.version import version

#: Where the server is when nothing says otherwise, and what says otherwise.
#: The client appends ``/v1`` itself (contract section 1).
DEFAULT_SERVER_URL = "https://api.glimta.net"
SERVER_URL_ENV = "GLIMTA_SERVER_URL"
API_PREFIX = "/v1"

#: Contract section 1: ``User-Agent: glimta/<app_version> (<platform>)``.
#: glimta.core.platform says which platform this client is; the name is
#: kept here because license_state, hedy_request and the web layer import
#: it from this module.
PLATFORM = _platform.PLATFORM

#: Contract section 6, the closed list. A code outside it is still reported
#: as the server sent it (never renamed into one of these), so a caller can
#: tell "a code we know" from "a server newer than this list".
ERROR_CODES = frozenset(
    {
        "invalid_request",
        "invalid_license_key",
        "license_inactive",
        # v1.6: promo licences - the promotion is over; the promo key was
        # never activated within its redeem window.
        "promo_ended",
        "key_expired",
        "device_limit_reached",
        "device_not_found",
        "unauthorized",
        "credit_exhausted",
        "daily_limit_reached",
        "rate_limited",
        "payload_too_large",
        "upstream_unavailable",
        "unsupported_client",
        "server_error",
    }
)

#: Contract section 3.
LICENSE_STATUSES = frozenset({"active", "past_due", "inactive"})

#: Contract 5.3 (v1.6): what a licence is. A server before v1.6 sends no
#: `kind`, and that means a subscription.
KIND_SUBSCRIPTION = "subscription"
KIND_PROMO = "promo"

#: errno values that mean "no route from here" - the network half of L7.
_NO_ROUTE = frozenset({errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN})

#: getaddrinfo answers that mean a resolver WAS reached and said the name
#: does not exist: the user's network works, our name (or its DNS) is wrong.
#: EAI_NODATA is not defined on every platform, hence getattr.
_NAME_NOT_FOUND = frozenset(
    code for code in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None)) if code is not None
)


# --- failures ---------------------------------------------------------------


class LicenseError(Exception):
    """Base of the three failure classes. ``kind`` names the class as data,
    for a caller that maps it to a sentence."""

    kind = "license_error"

    @property
    def log_facts(self) -> tuple[str, ...]:
        """For a log line (glimta.core.logline): the reason this client gave
        or a code of the contract, and the HTTP status. A code that is not in
        the contract is the server's own text, and is not repeated."""
        code = getattr(self, "code", None)
        word = getattr(self, "reason", None) if code is None else code if code in ERROR_CODES else "unknown code"
        status = getattr(self, "http_status", None)
        return tuple(fact for fact in (word, None if status is None else f"HTTP {status:d}") if fact)


class NetworkUnavailable(LicenseError):
    """No way out of this machine: name resolution failed, or no route.

    ``reason`` is ``"name_resolution"`` or ``"no_route"``."""

    kind = "network_unavailable"

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


class ServerUnreachable(LicenseError):
    """The server did not answer as the contract says it would.

    ``reason`` is one of ``"timeout"``, ``"refused"``, ``"tls"``,
    ``"name_not_found"`` (a resolver answered that the name does not exist),
    ``"connection"`` or ``"unexpected_response"``: an HTTP answer that is not
    our server's - any status (a redirect, a Cloudflare error page, an HTML
    or empty body, JSON without a contract error and a server_version), or a
    success whose body is not the contract's shape (a captive portal's page,
    for one). ``http_status`` is set when there was an HTTP answer at all."""

    kind = "server_unreachable"

    def __init__(
        self, reason: str, detail: str = "", http_status: int | None = None
    ) -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail
        self.http_status = http_status


class ContractError(LicenseError):
    """An error body from section 6: ``{"error": {"code", "message"}, ...}``.

    ``message`` is the server's English for developers; the contract says the
    client does not show it. The extra fields are set only for the codes
    that carry them: ``retry_after_s`` (rate_limited), ``activations``
    (device_limit_reached, as ``Activation`` records), ``credit``
    (credit_exhausted, as the raw object)."""

    kind = "contract"

    def __init__(
        self,
        code: str,
        http_status: int,
        message: str = "",
        server_version: str | None = None,
        retry_after_s: int | float | None = None,
        activations: list["Activation"] | None = None,
        credit: dict | None = None,
    ) -> None:
        super().__init__(f"{code} (HTTP {http_status})")
        self.code = code
        self.http_status = http_status
        self.message = message
        self.server_version = server_version
        self.retry_after_s = retry_after_s
        self.activations = activations
        self.credit = credit


class InsecureServerURL(ValueError):
    """A server URL this client will not talk to: not https, and not this
    machine over http. Raised when the client is built, before any
    connection."""


# --- results ----------------------------------------------------------------


@dataclass(frozen=True)
class Credit:
    """``remaining_pct`` (contract v1.2) is what a client shows: an integer
    0-100, or None when the server sent none or it is out of that range.
    ``remaining_usd`` is kept for diagnostics only."""

    remaining_usd: str | None
    period_resets_at: str | None
    remaining_pct: int | None = None


@dataclass(frozen=True)
class Daily:
    used: int | None
    limit: int | None
    resets_at: str | None


@dataclass(frozen=True)
class Slots:
    used: int | None
    limit: int | None


@dataclass(frozen=True)
class License:
    """The <License> body of 5.3. Any field the server left out or sent as
    null is None - shown as unknown, never filled in. ``body`` is the object
    as received, which is what the local state stores."""

    status: str
    plan: str | None
    period_end: str | None
    cancels_at: str | None
    grace_ends_at: str | None
    credit: Credit
    daily: Daily
    activations: Slots
    server_version: str | None
    body: dict = field(repr=False, compare=False)
    #: v1.6: "subscription" or "promo" ("subscription" when the server sent
    #: none); a kind this build does not know is kept as it was sent.
    kind: str = KIND_SUBSCRIPTION
    #: v1.6, promo only: the UTC time the promotion ends (ISO 8601 with Z).
    promo_ends_at: str | None = None


@dataclass(frozen=True)
class Activation:
    """One record in the 5.4 shape. ``this_device`` is None where the
    contract's record has no such field (5.1 limit list, 5.2)."""

    device_id: str | None
    device_label: str | None
    platform: str | None
    activated_at: str | None
    last_seen_at: str | None
    this_device: bool | None


@dataclass(frozen=True)
class Activated:
    """5.1's 200: the device token and the licence it unlocks."""

    device_token: str
    license: License
    server_version: str | None


@dataclass(frozen=True)
class Activations:
    """5.2, 5.4 and 5.5's 200: the devices of the licence."""

    activations: list[Activation]
    server_version: str | None


@dataclass(frozen=True)
class HedyTurn:
    """5.7.5's 200: one new Hedy turn and what came with it.

    ``turn`` is the object as the server sent it - exactly one of
    ``answer``, ``tool_request``, ``declined`` - so the conversation can
    store and send it back unchanged (``{"role": "hedy", **turn}``).
    ``credit`` and ``daily`` are the objects as received (None when
    absent); ``cost_usd`` is the decimal string of ``usage``."""

    turn: dict
    sources: dict
    prompt_version: str | None
    cost_usd: str | None
    credit: dict | None
    daily: dict | None
    server_version: str | None


#: 5.7.3: what a hedy turn can be.
HEDY_TURN_KINDS = ("answer", "tool_request", "declined")

#: The most that is read of one answer. The longest is a Hedy turn, some tens
#: of kilobytes.
ANSWER_MAX_BYTES = 4 * 1024 * 1024

#: 5.7: a model turn takes far longer than a licence call; this call alone
#: waits this long (seconds).
HEDY_TIMEOUT_S = 150


@dataclass(frozen=True)
class Accepted:
    """5.8's 202: nothing but the server version - by design, the answer
    never says whether the address was known."""

    server_version: str | None


# --- parsing ----------------------------------------------------------------


def _opt(body: dict, key: str, kind: type) -> object:
    """``body[key]`` when it has the expected type, else None. A bool is not
    accepted as an int: ``"used": true`` is a malformed count, not 1."""
    value = body.get(key)
    if isinstance(value, bool) and kind is not bool:
        return None
    return value if isinstance(value, kind) else None


def _obj(body: dict, key: str) -> dict:
    value = body.get(key)
    return value if isinstance(value, dict) else {}


def _percent(value: object) -> int | None:
    """An integer 0..100, or None - a value outside the contract's range is
    not a percentage to show."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= 100 else None


def _server_version(body: dict) -> str | None:
    return _opt(body, "server_version", str)


def parse_license(body: object) -> License:
    """A <License> object, or ServerUnreachable("unexpected_response") when
    it has no status from section 3 - without a status there is nothing to
    report, and a guessed one would be the worst kind of wrong."""
    if not isinstance(body, dict) or body.get("status") not in LICENSE_STATUSES:
        raise ServerUnreachable("unexpected_response", "no licence status")
    credit, daily, slots = _obj(body, "credit"), _obj(body, "daily"), _obj(body, "activations")
    return License(
        status=body["status"],
        plan=_opt(body, "plan", str),
        period_end=_opt(body, "period_end", str),
        cancels_at=_opt(body, "cancels_at", str),
        grace_ends_at=_opt(body, "grace_ends_at", str),
        credit=Credit(
            remaining_usd=_opt(credit, "remaining_usd", str),
            period_resets_at=_opt(credit, "period_resets_at", str),
            remaining_pct=_percent(credit.get("remaining_pct")),
        ),
        daily=Daily(
            used=_opt(daily, "used", int),
            limit=_opt(daily, "limit", int),
            resets_at=_opt(daily, "resets_at", str),
        ),
        activations=Slots(used=_opt(slots, "used", int), limit=_opt(slots, "limit", int)),
        server_version=_server_version(body),
        body=body,
        kind=_opt(body, "kind", str) or KIND_SUBSCRIPTION,
        promo_ends_at=_opt(body, "promo_ends_at", str),
    )


def _parse_activation(record: object) -> Activation:
    if not isinstance(record, dict):
        raise ServerUnreachable("unexpected_response", "activation record is not an object")
    return Activation(
        device_id=_opt(record, "device_id", str),
        device_label=_opt(record, "device_label", str),
        platform=_opt(record, "platform", str),
        activated_at=_opt(record, "activated_at", str),
        last_seen_at=_opt(record, "last_seen_at", str),
        this_device=_opt(record, "this_device", bool),
    )


def parse_hedy_turn(body: dict) -> HedyTurn:
    """5.7.5's 200 body, or ServerUnreachable("unexpected_response") when it
    holds no single hedy turn - there is nothing to show, and nothing that
    could be sent back as the conversation's next turn."""
    turn = body.get("turn")
    if (
        not isinstance(turn, dict)
        or len(turn) != 1
        or next(iter(turn)) not in HEDY_TURN_KINDS
        or not isinstance(next(iter(turn.values())), dict)
    ):
        raise ServerUnreachable("unexpected_response", "no hedy turn")
    sources = body.get("sources")
    usage = _obj(body, "usage")
    return HedyTurn(
        turn=turn,
        sources={k: v for k, v in sources.items() if isinstance(v, dict)} if isinstance(sources, dict) else {},
        prompt_version=_opt(body, "prompt_version", str),
        cost_usd=_opt(usage, "cost_usd", str),
        credit=_opt(body, "credit", dict),
        daily=_opt(body, "daily", dict),
        server_version=_server_version(body),
    )


def _parse_activations(body: dict) -> list[Activation]:
    records = body.get("activations")
    if not isinstance(records, list):
        raise ServerUnreachable("unexpected_response", "no activations list")
    return [_parse_activation(record) for record in records]


def _contract_error(status: int, body: object) -> ContractError | None:
    """The section 6 error in ``body``, or None when it is not one. Only our
    server's answer counts: JSON with error.code AND its server_version (a
    JSON error from anything else in the path, a proxy or an edge, must not
    be read as ours: "unauthorized" from it would drop the activation)."""
    if not isinstance(body, dict):
        return None
    error = body.get("error")
    if not isinstance(error, dict) or not isinstance(error.get("code"), str):
        return None
    if not isinstance(body.get("server_version"), str) or not body["server_version"]:
        return None
    retry = body.get("retry_after_s")
    if isinstance(retry, bool) or not isinstance(retry, (int, float)):
        retry = None
    activations = body.get("activations")
    credit = body.get("credit")
    return ContractError(
        code=error["code"],
        http_status=status,
        message=error.get("message") if isinstance(error.get("message"), str) else "",
        server_version=_server_version(body),
        retry_after_s=retry,
        activations=(
            [_parse_activation(r) for r in activations]
            if isinstance(activations, list)
            else None
        ),
        credit=credit if isinstance(credit, dict) else None,
    )


def _json_or_none(raw: bytes) -> object:
    try:
        return jsontext.loads(raw.decode("utf-8"))
    except ValueError:  # UnicodeDecodeError and UnusableJson included
        return None


# --- transport --------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Every 3xx becomes an HTTPError instead of a second request. Nothing in
    the contract redirects, and following one would hand the Authorization
    header to the redirect's target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class _Connections(urllib.request.HTTPHandler, urllib.request.HTTPSHandler):
    """The two default handlers, keeping hold of the call's socket, so that a
    call given up on can be hung up as well (_Call). urllib itself lets go of
    it once the headers are read."""

    def __init__(self, call: "_Call") -> None:
        urllib.request.HTTPHandler.__init__(self)
        urllib.request.HTTPSHandler.__init__(self)
        self._call = call

    def do_open(self, http_class, req, **kwargs):
        call = self._call

        class Held(http_class):
            def connect(self):
                super().connect()
                call.sock = self.sock

        return super().do_open(Held, req, **kwargs)


class _Call:
    """One request and its whole answer, in a thread of its own: a caller
    waits ``limit`` seconds for all of it and no longer. ``timeout`` on the
    sockets bounds each single wait."""

    def __init__(self, request: urllib.request.Request, limit: float) -> None:
        self.sock: socket.socket | None = None
        self._request, self._limit = request, limit
        self._done = threading.Event()
        self._answer: tuple[int, bytes, bool] | None = None
        self._error: BaseException | None = None

    def run(self) -> tuple[int, bytes, bool]:
        """(status, body, whether it is an HTTP error's). Raises what urllib
        raised, TimeoutError when the time is up, or _TooLong."""
        threading.Thread(target=self._work, name="glimta-server-call", daemon=True).start()
        if not self._done.wait(self._limit):
            self._hang_up()
            raise TimeoutError("the whole call took too long")
        if self._error is not None:
            raise self._error
        return self._answer

    def _work(self) -> None:
        try:
            self._answer = self._exchange()
        except BaseException as exc:  # noqa: BLE001 - raised again in run()
            self._error = exc
        finally:
            self._done.set()

    def _exchange(self) -> tuple[int, bytes, bool]:
        # build_opener() keeps the default ProxyHandler, which reads the
        # environment's proxy settings; the HTTPS handler verifies
        # certificates against the system store.
        opener = urllib.request.build_opener(_NoRedirect(), _Connections(self))
        try:
            with opener.open(self._request, timeout=self._limit) as response:
                return response.status, _read(response), False
        except urllib.error.HTTPError as error:
            try:
                return error.code, _read(error), True
            except (OSError, http.client.HTTPException, _TooLong):
                return error.code, b"", True
            finally:
                error.close()

    def _hang_up(self) -> None:
        """End the thread too: its next read finds the connection closed."""
        if self.sock is not None:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except (OSError, ValueError):
                pass


class _TooLong(Exception):
    """An answer over ANSWER_MAX_BYTES."""


def _read(response) -> bytes:
    raw = response.read(ANSWER_MAX_BYTES + 1)
    if len(raw) > ANSWER_MAX_BYTES:
        raise _TooLong()
    left = getattr(response, "length", None)
    if left:  # read(n) does not say so itself, as read() does
        raise http.client.IncompleteRead(raw, left)
    return raw


def _classify(error: BaseException) -> LicenseError:
    """A transport failure as one of the two non-contract classes (L7)."""
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, socket.gaierror):
        # Who is at fault depends on what the resolver said. "No such name"
        # is an answer, so the network works and the name is ours to fix.
        # EAI_AGAIN (no resolver reachable - the usual offline case),
        # EAI_FAIL and any code not listed here stay the user's network:
        # the conservative reading, with the code kept for diagnosis.
        detail = f"gaierror {reason.errno}: {reason}"
        if reason.errno in _NAME_NOT_FOUND:
            return ServerUnreachable("name_not_found", detail)
        return NetworkUnavailable("name_resolution", detail)
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return ServerUnreachable("timeout", str(reason))
    if isinstance(reason, ssl.SSLError):
        return ServerUnreachable("tls", str(reason))
    if isinstance(reason, ConnectionRefusedError):
        return ServerUnreachable("refused", str(reason))
    if isinstance(reason, OSError) and reason.errno in _NO_ROUTE:
        return NetworkUnavailable("no_route", str(reason))
    return ServerUnreachable("connection", str(reason))


def server_url() -> str:
    """``$GLIMTA_SERVER_URL`` when set and not empty, else the default."""
    return os.environ.get(SERVER_URL_ENV) or DEFAULT_SERVER_URL


def default_user_agent() -> str:
    """``glimta/<version> (<platform>)``, the platform being
    glimta.core.platform's. The version is glimta.version.version(),
    which is ``"unknown"`` in a source tree that was never installed - sent
    as it is, not replaced by a plausible number."""
    return f"glimta/{version()} ({PLATFORM})"


def check_server_url(url: str) -> str:
    """``url`` without a trailing slash, or InsecureServerURL."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host:
        raise InsecureServerURL(f"no host in server URL {url!r}")
    if parts.scheme == "https":
        return url.rstrip("/")
    if parts.scheme == "http" and host in LOCAL_HOSTS:
        return url.rstrip("/")
    raise InsecureServerURL(
        f"refusing {parts.scheme or 'no scheme'}:// to {host}: only https, or http to this machine"
    )


class LicenseClient:
    """One method per endpoint of contract sections 5.1-5.8.

    ``base_url`` is the server without ``/v1`` (default: ``server_url()``).
    Every method returns a result dataclass or raises one of the three
    LicenseError classes; nothing is retried here - ``rate_limited`` carries
    ``retry_after_s`` for the caller to act on.
    """

    def __init__(
        self,
        base_url: str | None = None,
        timeout: float = 10,
        user_agent: str | None = None,
    ) -> None:
        self.base_url = check_server_url(base_url or server_url())
        self.timeout = timeout
        self.user_agent = user_agent or default_user_agent()

    # -- the endpoints --

    def activate(
        self, license_key: str, device_id: str, device_label: str, platform: str = PLATFORM
    ) -> Activated:
        """5.1 ``POST /v1/activations`` (no auth)."""
        body = self._call(
            "POST",
            "/activations",
            {
                "license_key": license_key,
                "device_id": device_id,
                "device_label": device_label,
                "platform": platform,
            },
        )
        token = body.get("device_token")
        if not isinstance(token, str) or not token:
            raise ServerUnreachable("unexpected_response", "no device token")
        return Activated(
            device_token=token,
            license=parse_license(body.get("license")),
            server_version=_server_version(body),
        )

    def release(self, license_key: str, device_id: str) -> Activations:
        """5.2 ``POST /v1/activations/release`` (no auth)."""
        body = self._call(
            "POST",
            "/activations/release",
            {"license_key": license_key, "device_id": device_id},
        )
        return Activations(_parse_activations(body), _server_version(body))

    def get_license(self, device_token: str) -> License:
        """5.3 ``GET /v1/license`` (Bearer)."""
        return parse_license(self._call("GET", "/license", token=device_token))

    def list_activations(self, device_token: str) -> Activations:
        """5.4 ``GET /v1/activations`` (Bearer)."""
        body = self._call("GET", "/activations", token=device_token)
        return Activations(_parse_activations(body), _server_version(body))

    def remove_activation(self, device_token: str, device_id: str) -> Activations:
        """5.5 ``DELETE /v1/activations/{device_id}`` (Bearer)."""
        body = self._call("DELETE", f"/activations/{_segment(device_id)}", token=device_token)
        return Activations(_parse_activations(body), _server_version(body))

    def rename_activation(
        self, device_token: str, device_id: str, device_label: str
    ) -> Activation:
        """5.6 ``PATCH /v1/activations/{device_id}`` (Bearer)."""
        body = self._call(
            "PATCH",
            f"/activations/{_segment(device_id)}",
            {"device_label": device_label},
            token=device_token,
        )
        return _parse_activation(body)

    def hedy_turn(self, device_token: str, body: dict, timeout: float = HEDY_TIMEOUT_S) -> HedyTurn:
        """5.7 ``POST /v1/hedy`` (Bearer): one Hedy turn. ``body`` is
        glimta.core.hedy_request's, sent as it is. ``timeout`` is this
        call's own - the client's shorter one stays for every other call."""
        return parse_hedy_turn(self._call("POST", "/hedy", body, token=device_token, timeout=timeout))

    def resend_key(self, email: str) -> Accepted:
        """5.8 ``POST /v1/key/resend`` (no auth)."""
        body = self._call("POST", "/key/resend", {"email": email})
        return Accepted(_server_version(body))

    # -- the one request path --

    def _call(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        token: str | None = None,
        timeout: float | None = None,
    ) -> dict:
        request = urllib.request.Request(
            self.base_url + API_PREFIX + path,
            data=None if payload is None else json.dumps(payload).encode("utf-8"),
            method=method,
        )
        request.add_header("User-Agent", self.user_agent)
        request.add_header("Accept", "application/json")
        if payload is not None:
            request.add_header("Content-Type", "application/json")
        if token is not None:
            # Unredirected as well as never redirected (_NoRedirect): two
            # locks on the one header that must not leave for another host.
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            status, raw, is_error = _Call(request, timeout or self.timeout).run()
        except _TooLong:
            raise ServerUnreachable("unexpected_response", "the answer is too long") from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as error:
            raise _classify(error) from None
        if is_error:
            contract = _contract_error(status, _json_or_none(raw))
            if contract is not None:
                raise contract from None
            raise ServerUnreachable("unexpected_response", "not our server's error", status) from None
        body = _json_or_none(raw)
        if not isinstance(body, dict):
            raise ServerUnreachable("unexpected_response", "body is not a JSON object", status)
        return body


def _segment(value: str) -> str:
    """A path segment, quoted so a device id can never add a path."""
    return urllib.parse.quote(value, safe="")
