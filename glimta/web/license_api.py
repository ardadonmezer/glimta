"""The licence routes, and which sentence each failure gets.

Core keeps the facts (glimta.core.license_client's three failure classes and
the contract codes); this module names the locale key for each, and the page
looks the key up. ``last_error`` and every error body carry
``{kind, reason|code, message_key, params}``: the key for the user, the
reason or code for whoever has to diagnose it.

**Bodies are parsed here, not by pydantic.** A pydantic body model answers a
malformed request with a 422 whose ``input`` is the request itself - for a
missing field, the whole body, licence key included. These routes read the
JSON themselves and answer with the field's name only. They keep the one
protection the existing mutating routes have: a JSON body is required
(``Content-Type: application/json``), which a cross-site form cannot send
without a preflight this server never answers. Unlike the existing bodyless
routes (``/api/walktests/stop``), that holds here for the bodyless ones too
(refresh, deactivate): the page sends ``{}``.

The key and the device token never appear in a response, a log line or an
error: the key is passed through to the service and dropped, the token never
leaves glimta.core.license_state.
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from glimta.core.license import TIER_AI
from glimta.core.license_client import (
    KIND_PROMO,
    ContractError,
    LicenseError,
    NetworkUnavailable,
    ServerUnreachable,
    parse_license,
)
from glimta.core.license_state import CACHE_EXPIRED, ActivatedLicense
from glimta.core.platform import PLATFORM
from glimta.web.license_service import (
    DeactivateOffline,
    LicenseService,
    LicenseUnavailable,
    ReleasedButNotActivated,
)

#: Every licence message the page may be asked to show. One tuple, read by
#: tests/test_i18n.py the way it reads the other code-side key families.
LICENSE_MESSAGE_KEYS = (
    "license.network_unavailable",
    "license.server_unreachable",
    "license.unexpected_response",
    "license.expired_offline",
    "license.invalid_key",
    "license.device_limit",
    "license.device_limit_unknown",
    "license.inactive",
    "license.past_due",
    "license.past_due_unknown",
    "license.rate_limited",
    "license.rate_limited_unknown",
    "license.unsupported_client",
    "license.unauthorized",
    "license.server_error",
    "license.resend_sent",
    "license.deactivate_offline",
    # Promo licences (contract v1.6, section 9).
    "license.trial_active",
    "license.trial_active_soon",
    "license.trial_ended",
    "license.trial_over",
    "license.trial_not_active",
    "license.key_expired",
)

#: A trial that ends within this long is shown with its time, not only its day.
TRIAL_ENDS_SOON = timedelta(hours=48)

#: Contract codes with a sentence of their own. Every other code - the rest of
#: section 6, and any code newer than it - is license.server_error, with the
#: code kept next to it for diagnosis.
_CODE_KEYS = {
    "invalid_license_key": "license.invalid_key",
    "device_limit_reached": "license.device_limit",
    "license_inactive": "license.inactive",
    "rate_limited": "license.rate_limited",
    "unsupported_client": "license.unsupported_client",
    "unauthorized": "license.unauthorized",
    "server_error": "license.server_error",
    "promo_ended": "license.trial_over",
    "key_expired": "license.key_expired",
}

LABEL_MAX = 64  # contract 2

#: Where buying and managing a subscription happen: our own
#: fixed addresses, defined once here and handed to the page in the licence
#: view - the page holds no address of its own. They are pointed at the
#: checkout and the customer portal; the app does not change after the tag.
BUY_URL = "https://glimta.app/buy"
MANAGE_URL = "https://glimta.app/manage"
_FIELD_MAX = {"key": 100, "device_id": 64, "email": 254, "label": LABEL_MAX}


def error_view(error: LicenseError, cache_state: str | None = None) -> dict:
    """``{kind, reason|code, message_key, params}`` for one failure.

    Who is at fault in an outage, said right:
    ``cache_state`` is given only for the stored refresh failure, and when
    the stored licence is past the 15 days AND our server could not be
    reached, the wording is expired_offline. The user's own network being
    down is never our side, however long it lasts: NetworkUnavailable keeps
    its own wording. A sign-in page (a 2xx that is not the contract) keeps
    its own too - the fix is the user's."""
    if isinstance(error, ContractError):
        key = _CODE_KEYS.get(error.code, "license.server_error")
        params: dict = {}
        if error.code == "rate_limited":
            # No Retry-After: the sentence without the wait, never
            # "unknown min".
            if error.retry_after_s is not None:
                params["minutes"] = math.ceil(error.retry_after_s / 60)
            else:
                key = "license.rate_limited_unknown"
        if error.code == "device_limit_reached":
            # "count": the number the one/other piece is chosen by. With no
            # list in the answer there is no number, and a sentence never
            # shows a missing one: the sentence without it.
            if error.activations is not None:
                params["count"] = len(error.activations)
            else:
                key = "license.device_limit_unknown"
        return {"kind": error.kind, "code": error.code, "message_key": key, "params": params}
    if isinstance(error, NetworkUnavailable):
        key = "license.network_unavailable"
    elif (isinstance(error, ServerUnreachable) and error.reason == "unexpected_response"
          and not (error.http_status or 0) >= 500):
        # A page that is not ours - a sign-in page, an answer from the wrong
        # host. A 5xx page (an edge's "origin down") is our server being
        # unreachable, and words like it below.
        key = "license.unexpected_response"
    elif cache_state == CACHE_EXPIRED:
        key = "license.expired_offline"
    else:
        key = "license.server_unreachable"
    return {"kind": error.kind, "reason": getattr(error, "reason", None), "message_key": key, "params": {}}


def _when(value) -> datetime | None:
    """A server time as an aware datetime, or None when it is not one."""
    if not isinstance(value, str):
        return None
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return at if at.tzinfo is not None else at.replace(tzinfo=timezone.utc)


def promo_ended(licence, now: datetime) -> bool:
    """A promo licence whose promotion is over: inactive, and past its
    `promo_ends_at` (contract v1.6, sections 3 and 9)."""
    ends = _when(licence.promo_ends_at) if licence is not None else None
    return (licence is not None and licence.kind == KIND_PROMO and licence.status == "inactive"
            and ends is not None and ends <= now)


def _notice(licence, now: datetime | None = None) -> dict | None:
    """A message the status itself calls for, with no failure behind it.

    A promo licence (v1.6) is a trial: while it runs, "Trial - ends <date>"
    (with the time when that is within 48 hours); once it is over, that it
    ended and when; inactive before its end (suspended by us), that it is
    not active - never the subscription's sentence. The Paddle lines (period end, cancellation) say nothing
    about a trial and are not shown for one - this notice is the status line."""
    if licence is None:
        return None
    now = now or datetime.now(timezone.utc)
    if licence.kind == KIND_PROMO:
        ends = _when(licence.promo_ends_at)
        if licence.status == "active" and ends is not None:
            if ends - now <= TRIAL_ENDS_SOON:
                return {"message_key": "license.trial_active_soon", "params": {"datetime": licence.promo_ends_at}}
            return {"message_key": "license.trial_active", "params": {"date": licence.promo_ends_at}}
        if promo_ended(licence, now):
            return {"message_key": "license.trial_ended", "params": {"date": licence.promo_ends_at}}
        if licence.status == "inactive":
            return {"message_key": "license.trial_not_active", "params": {}}
    if licence.status == "past_due":
        if not isinstance(licence.grace_ends_at, str):
            # No grace end known: the sentence without the date.
            return {"message_key": "license.past_due_unknown", "params": {}}
        return {"message_key": "license.past_due", "params": {"date": licence.grace_ends_at}}
    if licence.status == "inactive":
        return {"message_key": "license.inactive", "params": {}}
    return None


def license_view(service: LicenseService) -> dict:
    """GET /api/license: the licence as stored, never the key or the token."""
    snap = service.snapshot()
    state = snap.state
    licence = parse_license(state.license) if state.license is not None else None
    cache = ActivatedLicense(state).cache_state(snap.now)
    return {
        "source": snap.source,
        "tier": snap.checker.tier(),
        "ai": snap.checker.allows(TIER_AI),
        "activated": bool(state.device_token),
        "device_label": state.device_label,
        "status": licence.status if licence else None,
        # v1.6: "subscription" (also for a server that says nothing) or "promo".
        "kind": licence.kind if licence else None,
        "promo_ends_at": licence.promo_ends_at if licence else None,
        "plan": licence.plan if licence else None,
        "period_end": licence.period_end if licence else None,
        "cancels_at": licence.cancels_at if licence else None,
        "grace_ends_at": licence.grace_ends_at if licence else None,
        # The percentage and its reset date only: no amount leaves for the
        # page (contract v1.2); remaining_usd stays in the stored body.
        "credit": (
            {"remaining_pct": licence.credit.remaining_pct,
             "period_resets_at": licence.credit.period_resets_at}
            if licence else None
        ),
        "daily": asdict(licence.daily) if licence else None,
        "slots": asdict(licence.activations) if licence else None,
        "cache_state": cache,
        "fetched_at": state.fetched_at,
        "last_error": error_view(snap.last_error, cache) if snap.last_error else None,
        "notice": _notice(licence, snap.now) if state.device_token else None,
        "state_problem": snap.state_problem,
        # The purchase path: the page shows Subscribe while the licence
        # gives no AI or is a trial, Manage for a live subscription.
        "buy_url": BUY_URL,
        "manage_url": MANAGE_URL,
        # Which platform this client is (glimta.core.platform): the page
        # shows the device-name placeholder, which names a Linux device,
        # only where that is what an empty field sends.
        "platform": PLATFORM,
    }


class _BadRequest(Exception):
    def __init__(self, status: int, reason: str, field: str | None = None) -> None:
        super().__init__(reason)
        self.status, self.reason, self.field = status, reason, field


async def _json_body(request: Request) -> dict:
    kind = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if kind != "application/json":
        raise _BadRequest(415, "json_required")
    raw = await request.body()
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        raise _BadRequest(400, "bad_json") from None
    if not isinstance(data, dict):
        raise _BadRequest(400, "bad_json")
    return data


def _field(data: dict, name: str, required: bool = True) -> str | None:
    """A string field, trimmed; never echoed back when it is wrong."""
    value = data.get(name)
    if value is None:
        if required:
            raise _BadRequest(400, "missing", name)
        return None
    if not isinstance(value, str):
        raise _BadRequest(400, "type", name)
    value = value.strip()
    if not value or len(value) > _FIELD_MAX[name]:
        raise _BadRequest(400, "invalid", name)
    if name == "label" and any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise _BadRequest(400, "invalid", name)
    if name == "email" and ("@" not in value or any(c.isspace() for c in value)):
        raise _BadRequest(400, "invalid", name)
    return value


def _failure(service: LicenseService, error: Exception) -> JSONResponse:
    """One failure as a response: 503 when the server could not be reached,
    409 when it answered no (or the operation cannot run here), 400/415 for a
    malformed local request."""
    if isinstance(error, _BadRequest):
        content = {"error": {"kind": "bad_request", "reason": error.reason, "field": error.field}}
        return JSONResponse(status_code=error.status, content=content)
    if isinstance(error, LicenseUnavailable):
        content = {"error": {"kind": error.kind, "message_key": None, "params": {}},
                   "license": license_view(service)}
        return JSONResponse(status_code=409, content=content)
    extra: dict = {}
    if isinstance(error, DeactivateOffline):
        view = error_view(error.error)
        view["message_key"] = "license.deactivate_offline"
        return JSONResponse(status_code=503, content={"error": view, "license": license_view(service)})
    if isinstance(error, ReleasedButNotActivated):
        extra["released"] = True
        if error.activations is not None:
            extra["activations"] = [asdict(a) for a in error.activations]
        error = error.error
    if isinstance(error, ContractError) and error.activations is not None:
        extra["activations"] = [asdict(a) for a in error.activations]
    status = 409 if isinstance(error, ContractError) else 503
    content = {"error": error_view(error), **extra, "license": license_view(service)}
    return JSONResponse(status_code=status, content=content)


_HANDLED = (_BadRequest, LicenseUnavailable, LicenseError, DeactivateOffline, ReleasedButNotActivated)


def install(app: FastAPI, service: LicenseService) -> None:
    """Add the /api/license routes to ``app``."""

    @app.get("/api/license")
    def api_license() -> dict:
        return license_view(service)

    @app.post("/api/license/refresh")
    async def api_license_refresh(request: Request):
        try:
            await _json_body(request)
        except _BadRequest as error:
            return _failure(service, error)
        await run_in_threadpool(service.refresh)
        return license_view(service)

    @app.post("/api/license/activate")
    async def api_license_activate(request: Request):
        try:
            data = await _json_body(request)
            key = _field(data, "key")
            label = _field(data, "label", required=False)
            await run_in_threadpool(service.activate, key, label)
        except _HANDLED as error:
            return _failure(service, error)
        return license_view(service)

    @app.post("/api/license/release")
    async def api_license_release(request: Request):
        try:
            data = await _json_body(request)
            key = _field(data, "key")
            device_id = _field(data, "device_id")
            label = _field(data, "label", required=False)
            await run_in_threadpool(service.release_and_activate, key, device_id, label)
        except _HANDLED as error:
            return _failure(service, error)
        return license_view(service)

    @app.get("/api/license/activations")
    async def api_license_activations():
        try:
            result = await run_in_threadpool(service.list_activations)
        except _HANDLED as error:
            return _failure(service, error)
        return {"activations": [asdict(a) for a in result.activations]}

    @app.patch("/api/license/activations/{device_id}")
    async def api_license_rename(device_id: str, request: Request):
        try:
            data = await _json_body(request)
            label = _field(data, "label")
            record = await run_in_threadpool(service.rename_activation, device_id, label)
        except _HANDLED as error:
            return _failure(service, error)
        return {"activation": asdict(record), "license": license_view(service)}

    @app.delete("/api/license/activations/{device_id}")
    async def api_license_remove(device_id: str, request: Request):
        try:
            await _json_body(request)
            result = await run_in_threadpool(service.remove_activation, device_id)
        except _HANDLED as error:
            return _failure(service, error)
        activations = None if result is None else [asdict(a) for a in result.activations]
        return {"activations": activations, "license": license_view(service)}

    @app.post("/api/license/deactivate")
    async def api_license_deactivate(request: Request):
        try:
            await _json_body(request)
            await run_in_threadpool(service.deactivate)
        except _HANDLED as error:
            return _failure(service, error)
        return license_view(service)

    @app.post("/api/license/resend")
    async def api_license_resend(request: Request):
        try:
            data = await _json_body(request)
            email = _field(data, "email")
            await run_in_threadpool(service.resend_key, email)
        except _HANDLED as error:
            return _failure(service, error)
        return {"message_key": "license.resend_sent", "params": {}}
