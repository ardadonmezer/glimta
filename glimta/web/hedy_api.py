"""The local Hedy routes (/api/hedy/...), in front of glimta.web.hedy_service.

Same protections as the other write routes: the Host check and the
cross-site check (middleware), and a JSON body required on every POST, PATCH
and DELETE (``Content-Type: application/json``; the page sends ``{}`` where
there is nothing to say) - a cross-site form cannot send one without a
preflight this server never answers.

Every failure is ``{"error": {kind, code?, reason?, message_key, params}}``;
the page looks the key up. Nothing a user typed is echoed in an error.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from glimta.i18n import t
from glimta.web.hedy_service import TEXT_MAX, HedyFailure, HedyService, clean_title, display
from glimta.web.license_api import _BadRequest, _json_body


def _bad(reason: str, field: str | None = None) -> HedyFailure:
    failure = HedyFailure("bad_request", 400)
    failure.params = {"reason": reason, "field": field}
    return failure


def _optional_str(data: dict, name: str) -> str | None:
    value = data.get(name)
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise _bad("invalid", name)
    return value


def _turn_fields(data: dict) -> tuple:
    text = data.get("text", "")
    if not isinstance(text, str):
        raise _bad("type", "text")
    if len(text) > TEXT_MAX:
        raise _bad("invalid", "text")
    attach = data.get("attach")
    if attach is not None and not isinstance(attach, dict):
        raise _bad("type", "attach")
    return _optional_str(data, "conversation_id"), text, attach, _optional_str(data, "interface")


def _error(failure: HedyFailure) -> JSONResponse:
    return JSONResponse(status_code=failure.status, content={"error": failure.view()})


async def _body(request: Request) -> dict:
    try:
        return await _json_body(request)
    except _BadRequest as error:
        failure = HedyFailure("bad_request", error.status)
        failure.params = {"reason": error.reason, "field": None}
        raise failure from None


def install(app: FastAPI, service: HedyService) -> None:
    """Add the /api/hedy routes to ``app``."""

    def shown(conversation) -> dict:
        return display(conversation, t("web.hedy_hidden_network"), t("web.hedy_unnamed_network"),
                       service.progress(conversation),
                       intervals_s=service.series_intervals())

    @app.get("/api/hedy/conversations")
    def api_hedy_conversations():
        return {"conversations": service.conversations()}

    @app.get("/api/hedy/conversations/{conversation_id}")
    def api_hedy_conversation(conversation_id: str):
        try:
            return shown(service.load(conversation_id))
        except HedyFailure as failure:
            return _error(failure)

    @app.get("/api/hedy/conversations/{conversation_id}/cards/{turn}")
    def api_hedy_card(conversation_id: str, turn: str):
        """The data a card's charts draw - real names, this computer only."""
        try:
            index = int(turn) if turn.isdigit() else -1
            return service.card_data(conversation_id, index)
        except HedyFailure as failure:
            return _error(failure)

    @app.patch("/api/hedy/conversations/{conversation_id}")
    async def api_hedy_rename(conversation_id: str, request: Request):
        try:
            title = clean_title((await _body(request)).get("title"))
            if title is None:
                raise _bad("invalid", "title")
            conversation = await run_in_threadpool(service.rename, conversation_id, title)
        except HedyFailure as failure:
            return _error(failure)
        return {"id": conversation.id, "title": conversation.title}

    @app.delete("/api/hedy/conversations/{conversation_id}")
    async def api_hedy_delete(conversation_id: str, request: Request):
        try:
            await _body(request)
            await run_in_threadpool(service.delete, conversation_id)
        except HedyFailure as failure:
            return _error(failure)
        return {"deleted": True}

    @app.post("/api/hedy/turn")
    async def api_hedy_turn(request: Request):
        try:
            conversation_id, text, attach, interface = _turn_fields(await _body(request))
            conversation = await run_in_threadpool(service.send_turn, conversation_id, text, attach, interface)
        except HedyFailure as failure:
            return _error(failure)
        return shown(conversation)

    @app.post("/api/hedy/decline")
    async def api_hedy_decline(request: Request):
        try:
            data = await _body(request)
            conversation_id = _optional_str(data, "conversation_id")
            request_id = _optional_str(data, "request_id")
            if conversation_id is None or request_id is None:
                raise _bad("missing", "conversation_id" if conversation_id is None else "request_id")
            conversation = await run_in_threadpool(service.decline, conversation_id, request_id)
        except HedyFailure as failure:
            return _error(failure)
        return shown(conversation)

    @app.get("/api/hedy/attachables")
    def api_hedy_attachables(what: str = ""):
        try:
            return service.attachables(what)
        except HedyFailure as failure:
            return _error(failure)

    @app.post("/api/hedy/approve")
    async def api_hedy_approve(request: Request):
        try:
            data = await _body(request)
            conversation_id = _optional_str(data, "conversation_id")
            request_id = _optional_str(data, "request_id")
            if conversation_id is None or request_id is None:
                raise _bad("missing", "conversation_id" if conversation_id is None else "request_id")
            pick = data.get("pick")
            if pick is not None and not isinstance(pick, dict):
                raise _bad("type", "pick")
            interface = _optional_str(data, "interface")
            conversation = await run_in_threadpool(service.approve, conversation_id, request_id, pick, interface)
        except HedyFailure as failure:
            return _error(failure)
        return shown(conversation)

    async def _conversation_command(request: Request, command) -> object:
        try:
            conversation_id = _optional_str(await _body(request), "conversation_id")
            if conversation_id is None:
                raise _bad("missing", "conversation_id")
            conversation = await run_in_threadpool(command, conversation_id)
        except HedyFailure as failure:
            return _error(failure)
        return shown(conversation)

    @app.post("/api/hedy/cancel")
    async def api_hedy_cancel(request: Request):
        return await _conversation_command(request, service.cancel)

    @app.post("/api/hedy/resend")
    async def api_hedy_resend(request: Request):
        return await _conversation_command(request, service.resend)

    @app.post("/api/hedy/preview")
    async def api_hedy_preview(request: Request):
        try:
            conversation_id, text, attach, interface = _turn_fields(await _body(request))
            body = await run_in_threadpool(service.preview, conversation_id, text, attach, interface)
        except HedyFailure as failure:
            return _error(failure)
        return {"body": body}
