"""Hedy on this computer: one conversation turn at a time, and what the page
is shown of it (contract v1.3, 5.7).

One instance per app (``app.state.hedy``). A turn:

1. load the conversation (or start one), under that conversation's lock - a
   second turn while one is in flight is ``busy``, never a second request
   with the same history;
2. build the attached data block with the conversation's one token map,
   put every site and area name stored on this computer into that map,
   then tokenise the user's text with it, then append the turn;
3. build the request (glimta.core.hedy_request) with the capability object
   this server gives GET /api/capabilities, fit it to the size limit;
4. send it (LicenseClient.hedy_turn, with the licence's token);
5. only then append Hedy's turn exactly as returned, keep the sources,
   prompt version, credit and daily figures, the open tool request - and
   save. Any failure on the way saves nothing: the conversation on disk is
   what it was before the turn.

``preview`` runs 1-3 and returns the body: what would be sent, byte for byte,
and nothing saved or sent.

The display model (``display``) is built from the stored conversation every
time, with the real names put back item by item; it is never stored.

Errors are HedyFailure: a kind (or a contract code), the HTTP status, the
locale key and its parameters - no sentence is written here.
"""

from __future__ import annotations

import logging
import re
import threading
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from glimta import i18n
from glimta.core import hedy_store
from glimta.core.anonymise import Mapping, deanonymise, tokenise_addresses, tokenise_text
from glimta.core.capability import BLOCKED_REASONS, MAX_SERIES_S, UnknownCard
from glimta.core.card_label import card_of, without_card_names
from glimta.core.hedy_payload import (
    PayloadLeak,
    build_scan_payload,
    build_session_payload,
    check_payload,
    build_snapshot_payload,
    build_walktest_payload,
)
from glimta.core.hedy_request import (
    InvalidTurns,
    PayloadTooLarge,
    block_kind,
    build_request,
    fit_to_limit,
)
from glimta.core.hedy_store import (
    Conversation,
    ConversationNotFound,
    ConversationUnreadable,
    InvalidConversationId,
)
from glimta.core.history_source import (
    HistoryError,
    InvalidScanPath,
    InvalidScanRef,
    ScanNotFound,
    ScanRef,
    load_record,
)
from glimta.core.license_client import KIND_PROMO, PLATFORM, ContractError, LicenseError
from glimta.core.links import openable
from glimta.core.logline import failure as described
from glimta.core.recording import PLANNED_MAX, SESSION_META_NAME, BrokenSessionMeta, read_session_meta, scans_root
from glimta.core.scan_schema import ScanRecordError, read_record
from glimta.core.scanner.errors import ScanRefused
from glimta.core.session_summary import load_session, summarize_loaded
from glimta.core.snapshot_report import SnapshotUnreadable, read_snapshot_scans
from glimta.core.snapshots import (
    AREAS_DIRNAME,
    SNAPSHOT_META_NAME,
    SNAPSHOTS_DIRNAME,
    BrokenSnapshotMeta,
    UnknownArea,
    UnknownSite,
    read_snapshot_meta,
    sites_root,
    snapshot_is_readable,
)
from glimta.core.walktests import WALKTEST_META_NAME, BrokenWalktestAreaMeta, BrokenWalktestMeta, walktest_path
from glimta.i18n import t
from glimta.version import version
from glimta.web.hedy_labels import Labeller, nameless_labels
from glimta.web.license_api import error_view
from glimta.web.license_service import LicenseService, LicenseUnavailable

log = logging.getLogger(__name__)

#: The attach kinds this build takes. "live" and "scan" are both single scans;
#: the other three are what past_scan's params.what names them.
ATTACH_KINDS = ("live", "scan", "session", "snapshot", "walktest")
#: past_scan's params.what -> the attach kinds that answer it.
_WHAT = {"scan": ("live", "scan"), "session": ("session",), "snapshot": ("snapshot",),
         "walktest": ("walktest",)}
#: At most this many entries in one attachables list.
ATTACHABLES_MAX = 200
#: A record id as the stores write them: one path component, nothing that
#: could climb out of its folder.
_RECORD_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
#: Local history refs a conversation may point back to. A view-only upload
#: lapses after minutes, so a card could never open it again.
_SCAN_SCHEMES = ("local", "manual", "imported")

#: The rule results a data card names, when the block has them.
HIGHLIGHT_RULES = ("signal.connected", "own.all_weak", "load.connected",
                   "generation.connected", "security.consistency")

TITLE_MAX = 60
TEXT_MAX = 4000

#: Contract code -> (HTTP status, locale key). Every other code is ours.
_CONTRACT = {
    "credit_exhausted": (402, "web.hedy_error_credit_exhausted"),
    "daily_limit_reached": (429, "web.hedy_error_daily_limit"),
    "payload_too_large": (413, "web.hedy_error_too_large"),
    "upstream_unavailable": (503, "web.hedy_error_unavailable"),
    "unauthorized": (502, "license.unauthorized"),
    "license_inactive": (502, "license.inactive"),
    # v1.6: the promotion of a promo licence is over. Said as on the Licence
    # page, with the date when the stored licence has it (_failure).
    "promo_ended": (502, "license.trial_over"),
    "rate_limited": (502, "license.rate_limited"),
    "unsupported_client": (502, "license.unsupported_client"),
}
_OUR_SIDE = "web.hedy_error_our_side"

#: Every key this module can hand the page. Read by tests/test_i18n.py.
HEDY_MESSAGE_KEYS = (
    "web.hedy_error_not_activated",
    "web.hedy_error_busy",
    "web.hedy_error_credit_exhausted",
    "web.hedy_error_credit_exhausted_unknown",
    "web.hedy_error_daily_limit",
    "web.hedy_error_daily_limit_unknown",
    "web.hedy_error_too_large",
    "web.hedy_error_unavailable",
    "web.hedy_error_our_side",
    "web.hedy_error_nothing_to_attach",
    "web.hedy_error_attach_unsupported",
    "web.hedy_error_conversation_unreadable",
    "web.hedy_error_attach_not_found",
    "web.hedy_error_attach_unreadable",
    "web.hedy_error_attach_too_few_scans",
    "web.hedy_error_attach_not_finished",
    "web.hedy_error_pick_mismatch",
    "web.hedy_error_measuring",
    "web.hedy_error_series_too_long",
    "web.hedy_error_not_measuring",
    "web.hedy_error_nothing_to_resend",
    "web.hedy_error_no_card",
    "web.hedy_measuring",
    "web.hedy_interval_adjusted",
    "web.hedy_result_ready",
    "web.hedy_resend",
    "web.hedy_cancel_measurement",
    "web.hedy_declined",
    "web.hedy_title_default",
    "web.hedy_hidden_network",
    "web.hedy_unnamed_network",
    "web.hedy_measurement_unavailable.wifi_off_card",
)


#: The reasons new_measurement can be unavailable that have a sentence of
#: their own (web.hedy_measurement_unavailable.<reason>); every other reason
#: code reads as .failed.
MEASUREMENT_UNAVAILABLE_REASONS = ("wifi_off", "device_busy", "no_adapter", "permission_insufficient",
                                   "location_off", "failed")

#: How long a background step (a finished series being sent) waits for the
#: conversation's lock - a turn the user started can hold it for a while.
LOCK_WAIT_S = 300.0


def measurement_unavailable(reason: str | None, card_named: bool = False) -> "HedyFailure":
    """`card_named`: the request named the card the reason is about. Only then
    does "wifi_off" speak of that card; without it every card may be off, and
    the sentence speaks of the computer. The reason code is the same."""
    known = reason if reason in MEASUREMENT_UNAVAILABLE_REASONS else "failed"
    if known == "wifi_off" and card_named:
        known = "wifi_off_card"
    return HedyFailure("measurement_unavailable", 409, f"web.hedy_measurement_unavailable.{known}",
                       reason=reason or "failed")


def series_plan(count: int, interval_s: int, intervals_s, limit_s: int = MAX_SERIES_S,
                max_count: int = PLANNED_MAX) -> tuple[int, int]:
    """(count, interval) the runner will actually measure for a series of
    ``count`` scans every ``interval_s``. ``count * interval`` is a series'
    length, and the plan keeps the ASKED LENGTH, not the
    asked count:

    - the interval is the nearest one the runner offers that is not shorter
      than asked (the longest it offers if none is);
    - the count is as many scans as the asked length holds at that interval
      (20 every 120 s is 40 minutes: 8 every 300 s), at least 2 - a series
      of one scan is no series, so a short request can come out longer than
      asked - and within the caps: ``limit_s`` (one hour) and ``max_count``
      (an auto-scan session's 24 scans).

    The count used to be kept and only cut to the hour: 20 every 120 s
    became 12 every 300 s - 60 minutes for a 40-minute request."""
    longer = [i for i in sorted(intervals_s) if i >= interval_s]
    used = longer[0] if longer else max(intervals_s)
    planned = max(count * interval_s // used, 2)
    return min(planned, limit_s // used, max_count), used


def planned_series(params: dict, intervals_s) -> dict | None:
    """``{count, interval_s}`` a new_measurement request's series would be
    measured with - what the page says before it is approved - or None when
    there is no series to plan: another mode, numbers that are not whole and
    positive, a length over the limit (approving refuses that one), or a
    device that offers no intervals."""
    count, interval_s = params.get("count"), params.get("interval_s")
    if (params.get("mode") != "series" or not intervals_s
            or not isinstance(count, int) or isinstance(count, bool) or count < 1
            or not isinstance(interval_s, int) or isinstance(interval_s, bool) or interval_s < 1
            or count * interval_s > MAX_SERIES_S):
        return None
    planned, used = series_plan(count, interval_s, intervals_s)
    return {"count": planned, "interval_s": used}


@dataclass
class Measurements:
    """How a Hedy measurement is taken: the app's own scan and auto-scan
    paths, handed in (glimta.web.app).

    scan(interface)                    -> one scan on that card, the Rescan path
                                          (ScanService.scan; also refreshes the link view)
    intervals_s                        -> the auto-scan intervals, in seconds
    start_series(minutes, interface, count, on_finish) -> the session id
    stop_series()                      -> AutoScanController.stop
    series_status()                    -> AutoScanController.status()["session"]
    live_session_id()                  -> the running auto-scan session's id, or None
    block_is_remembered(interface)     -> whether what blocks a scan now is only what
                                          the last scan met (ScanRoute.remembered)
    """

    scan: Callable
    intervals_s: tuple
    start_series: Callable
    stop_series: Callable
    series_status: Callable
    live_session_id: Callable
    block_is_remembered: Callable = lambda interface: False


@dataclass
class Records:
    """Where attachable records come from: the app's own listing and reading
    code, handed in (glimta.web.app), so there is one of each.

    sessions()                 -> LocalFilesystemSource.list_sessions (live id applied)
    flat(subdir)               -> LocalFilesystemSource.list_flat
    sites() / areas(site)      -> glimta.core.snapshots.list_sites / list_areas
    snapshots(site, area)      -> glimta.core.snapshots.list_snapshots (live id applied)
    walktests()                -> GET /api/walktests' list, every site
    walktest_summary(id, site) -> GET /api/walktests/<id>'s body; with ages=True, for
                                  a data block, also how old the closing scans are
    scan_payload(result)       -> GET /api/scan's body for a scan
    area_report(site, area, snapshot) -> GET /api/snapshots/area's body, one snapshot
    places()                   -> glimta.core.snapshots.place_names: every stored
                                  site and area name, read before a typed text is tokenised
    """

    sessions: Callable[[], list]
    flat: Callable[[str], list]
    sites: Callable[[], list]
    areas: Callable[[str], list]
    snapshots: Callable[[str, str], list]
    walktests: Callable[[], list]
    walktest_summary: Callable[..., dict]
    scan_payload: Callable = None        # app.scan_payload: a scan as the pages draw it
    area_report: Callable = None         # (site, area, snapshot_id) -> AreaReport.to_dict()
    places: Callable[[], list] = None    # () -> [(site name or None, [area names])]


def _not_found() -> "HedyFailure":
    return HedyFailure("attach_not_found", 400, "web.hedy_error_attach_not_found")


def _unreadable(code: str | None) -> "HedyFailure":
    return HedyFailure("attach_unreadable", 400, "web.hedy_error_attach_unreadable", reason=code)


def _record_id(value) -> str:
    if not isinstance(value, str) or not _RECORD_ID.fullmatch(value) or ".." in value:
        raise _not_found()
    return value


class HedyFailure(Exception):
    """A turn that did not happen. ``view()`` is the error body's object."""

    def __init__(self, kind: str, status: int, message_key: str | None = None,
                 params: dict | None = None, code: str | None = None, reason: str | None = None):
        super().__init__(code or kind)
        self.kind, self.status, self.message_key = kind, status, message_key
        self.params, self.code, self.reason = params or {}, code, reason

    def view(self) -> dict:
        view: dict = {"kind": self.kind}
        if self.code is not None:
            view["code"] = self.code
        if self.reason is not None:
            view["reason"] = self.reason
        view["message_key"] = self.message_key
        view["params"] = self.params
        return view


def _title(text: str, now: datetime) -> str:
    """The first user text, whitespace folded, cut at TITLE_MAX characters at
    a word boundary (a single longer word is cut where it reaches it); an
    empty text gives the dated default."""
    words = text.split()
    if not words:
        return t("web.hedy_title_default", date=now.strftime("%Y-%m-%d"))
    title = ""
    for word in words:
        joined = f"{title} {word}" if title else word
        if len(joined) > TITLE_MAX:
            return title or word[:TITLE_MAX]
        title = joined
    return title


class HedyService:
    def __init__(
        self,
        license_service: LicenseService,
        capabilities: Callable[[str | None], dict],
        live: Callable[[], tuple | None],
        registry: Callable[[], object],
        cards: Callable[[], dict] = dict,
        records: Records | None = None,
        measurements: Measurements | None = None,
        root=None,
        clock: Callable[[], datetime] = datetime.now,
    ) -> None:
        """``capabilities(interface)`` is the app's own gathering (raises
        UnknownCard); ``live()`` gives ``(result, link, rssi, phy)`` for the
        last live scan, or None; ``registry()`` the history source registry;
        ``cards()`` this machine's interface names -> their card tokens
        (capability.card_tokens); ``root`` the store's folder (None:
        hedy_store's default)."""
        self._licence = license_service
        self._capabilities = capabilities
        self._live = live
        self._registry = registry
        self._cards = cards
        self._records = records
        self._measurements = measurements
        #: Conversation id -> the card its series is measured on. In memory
        #: only: the conversation's file holds the card's label.
        self._measured_on: dict[str, str] = {}
        #: Session ids a cancel is finishing itself: their end listener steps aside.
        self._cancelling: set[str] = set()
        #: Set by shutdown(): a series that ends now is kept as result_ready,
        #: not sent from a process on its way out.
        self._shutting_down = False
        # Resolved once, like LicenseService's state file: the folder this
        # service read is the folder it writes - also from a background step
        # finishing after the environment has changed (a test's XDG_DATA_HOME
        # restored under a series still being sent).
        self._root = root if root is not None else hedy_store.hedy_root()
        self._clock = clock
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    # -- the turns --

    def send_turn(self, conversation_id: str | None, text: str, attach: dict | None = None,
                  interface: str | None = None) -> Conversation:
        return self._run(conversation_id, interface,
                         lambda conversation: self._add_user_turn(conversation, text, attach), send=True)

    def decline(self, conversation_id: str, request_id: str) -> Conversation:
        def add(conversation: Conversation) -> None:
            _pending(conversation, request_id)
            _not_measuring(conversation)
            conversation.turns.append({"role": "tool", "request_id": request_id, "result": "user_declined"})

        if conversation_id is None:
            raise HedyFailure("conversation_not_found", 404)
        return self._run(conversation_id, None, add, send=True)

    def approve(self, conversation_id: str, request_id: str, pick: dict | None,
                interface: str | None = None) -> Conversation:
        """Answer a pending request. past_scan: the record the user picked,
        as a tool turn "completed" with its data block. new_measurement:
        single - one scan now, then sent; series - an auto-scan session is
        started and this returns at once, the result is sent when it ends."""
        if conversation_id is None:
            raise HedyFailure("conversation_not_found", 404)
        client, token = self._bearer()
        with self._locked(conversation_id):
            conversation = self._load(conversation_id)
            request = _pending(conversation, request_id)
            _not_measuring(conversation)
            if conversation.pending_result is not None:
                raise HedyFailure("measuring", 409, "web.hedy_error_measuring")
            tool = request.get("tool")
            params = request.get("params") if isinstance(request.get("params"), dict) else {}
            if tool == "past_scan":
                kind = pick.get("kind") if isinstance(pick, dict) else None
                if kind not in _WHAT.get(params.get("what"), ()):
                    raise HedyFailure("pick_mismatch", 400, "web.hedy_error_pick_mismatch")
                data, source = self._attach(pick, conversation.mapping)
                conversation.data_sources[len(conversation.turns)] = source
                conversation.turns.append({"role": "tool", "request_id": request_id, "result": "completed",
                                           "data": data})
                return self._send(conversation, interface, client, token)
            if tool != "new_measurement" or self._measurements is None:
                raise HedyFailure("tool_unsupported", 400, _OUR_SIDE)
            measurement = self._capabilities_for(interface)["tools"]["new_measurement"]
            scanned = False
            if not measurement.get("available"):
                scanned = self._block_is_gone(measurement.get("reason"), interface)
                if not scanned:
                    raise measurement_unavailable(measurement.get("reason"), card_named=interface is not None)
                measurement = self._capabilities_for(interface)["tools"]["new_measurement"]
            if params.get("mode") == "series":
                if not measurement.get("series"):
                    raise measurement_unavailable(measurement.get("reason") or "failed")
                return self._start_series(conversation, request_id, params, interface)
            return self._measure_once(conversation, request_id, interface, client, token, scanned=scanned)

    def _block_is_gone(self, reason: str | None, interface: str | None) -> bool:
        """Before the refusal: a block the scanner only remembers from the
        last scan is tried with one scan, for the user may have removed it
        since. True: that scan went through (it is the measurement of a
        single request). Any other reason - and a block the scanner has just
        looked up - is refused without a scan, and so is a try that fails."""
        if reason not in BLOCKED_REASONS or not self._measurements.block_is_remembered(interface):
            return False
        try:
            self._measurements.scan(interface)
        except Exception as exc:  # noqa: BLE001 - whatever it is, the measurement is still not possible
            log.info("hedy: a scan is still blocked: %s", described(exc))
            return False
        return True

    def preview(self, conversation_id: str | None, text: str, attach: dict | None = None,
                interface: str | None = None) -> dict:
        return self._run(conversation_id, interface,
                         lambda conversation: self._add_user_turn(conversation, text, attach), send=False)

    def _run(self, conversation_id, interface, add_turn, send: bool):
        if send:
            client, token = self._bearer()
        with self._locked(conversation_id) if conversation_id is not None else nullcontext():
            conversation = self._load(conversation_id) if conversation_id is not None else hedy_store.new()
            add_turn(conversation)
            if not send:
                return self._body(conversation, interface)
            return self._send(conversation, interface, client, token)

    @contextmanager
    def _locked(self, conversation_id: str, wait: bool = False):
        """The conversation's lock: refused at once (busy) for a request,
        waited for by a background step."""
        lock = self._lock_for(conversation_id)
        if not (lock.acquire(timeout=LOCK_WAIT_S) if wait else lock.acquire(blocking=False)):
            raise HedyFailure("busy", 409, "web.hedy_error_busy")
        gone = False
        try:
            yield
        except HedyFailure as failure:
            gone = failure.kind == "conversation_not_found"
            raise
        finally:
            lock.release()
            if gone:
                self._forget_lock(conversation_id, lock)

    def _capabilities_for(self, interface: str | None) -> dict:
        try:
            return self._capabilities(interface)
        except UnknownCard:
            raise HedyFailure("interface_unknown", 400, "api.capability_interface_unknown") from None

    def _body(self, conversation: Conversation, interface: str | None) -> dict:
        capabilities = self._capabilities_for(interface)
        try:
            return self._fit(build_request(conversation, capabilities, self._client_info()))
        except InvalidTurns as error:
            log.error("hedy: the conversation breaks the turn grammar: %s", described(error))
            raise HedyFailure("invalid_turns", 500, _OUR_SIDE) from None

    def _send(self, conversation: Conversation, interface: str | None, client, token) -> Conversation:
        """Send the conversation as it stands; on success append Hedy's turn
        exactly and save. Nothing is saved on a failure."""
        body = self._body(conversation, interface)
        self._check_data(body, conversation.mapping)
        try:
            result = client.hedy_turn(token, body)
        except LicenseError as error:
            raise self._failure(error, token, conversation) from None
        # What this request's card tokens stood for, kept beside the turn
        # that answers it (local only; the turn itself keeps the tokens).
        cards = self._card_map(body)
        if cards:
            conversation.card_maps[len(conversation.turns)] = cards
        conversation.turns.append({"role": "hedy", **result.turn})
        conversation.add_sources(result.sources)
        conversation.note_prompt_version(result.prompt_version)
        if result.credit is not None:
            conversation.last_credit = result.credit
        if result.daily is not None:
            conversation.last_daily = result.daily
        request = result.turn.get("tool_request")
        conversation.pending_request = request if isinstance(request, dict) else None
        # Whatever was measured or waiting has now been answered or left.
        conversation.measurement = None
        conversation.pending_result = None
        hedy_store.save(conversation, root=self._root)
        self._measured_on.pop(conversation.id, None)
        return conversation

    def _check_data(self, body: dict, mapping: Mapping) -> None:
        """Every data block of the request as it is about to go - the newest
        turn's and the earlier ones' alike - through hedy_payload.check_payload
        (fail closed): a hardware address or a real network, area
        or card name anywhere in it and nothing is sent. Only the path to the
        value is logged, never the value. The texts are not swept: they go
        through tokenise_text / tokenise_addresses when they are typed."""
        try:
            names = tuple(self._cards())
        except Exception as exc:  # noqa: BLE001 - a card list that cannot be read exempts no payload
            log.warning("hedy: the card list could not be read: %s", described(exc))
            names = ()
        for index, turn in enumerate(body.get("conversation", [])):
            data = turn.get("data") if isinstance(turn, dict) else None
            if not isinstance(data, dict) or data.get("omitted") is True:
                continue
            try:
                check_payload(data, mapping, names)
            except PayloadLeak as leak:
                log.error("hedy: the payload was not sent - %s at conversation[%d].data.%s",
                          leak.what, index, leak.path)
                raise HedyFailure("payload_refused", 500, _OUR_SIDE) from None

    # -- measurements (new_measurement) --

    def _measure_once(self, conversation: Conversation, request_id: str, interface, client, token,
                      scanned: bool = False) -> Conversation:
        """One scan on the card, the Rescan path; then the tool turn is sent.
        `scanned`: that scan has just been made (_block_is_gone).
        The polkit prompt dismissed is the user saying no (user_declined);
        any other scan failure is failed. Neither carries data."""
        turn: dict = {"role": "tool", "request_id": request_id}
        try:
            if not scanned:
                self._measurements.scan(interface)
            data, source = self._attach({"kind": "live"}, conversation.mapping)
        except ScanRefused as error:
            turn["result"] = "user_declined" if error.by_user else "failed"
        except HedyFailure:
            turn["result"] = "failed"
        except Exception as exc:  # noqa: BLE001 - any scan failure is a failed measurement, not a 500
            log.warning("hedy: the measurement scan failed: %s", described(exc))
            turn["result"] = "failed"
        else:
            turn["result"] = "completed"
            turn["data"] = data
            conversation.data_sources[len(conversation.turns)] = source
        conversation.turns.append(turn)
        return self._send(conversation, interface, client, token)

    def _start_series(self, conversation: Conversation, request_id: str, params: dict, interface) -> Conversation:
        count, interval_s = params.get("count"), params.get("interval_s")
        if (not isinstance(count, int) or isinstance(count, bool) or not isinstance(interval_s, int)
                or isinstance(interval_s, bool) or count < 1 or interval_s < 1):
            raise HedyFailure("measurement_unavailable", 409, "web.hedy_measurement_unavailable.failed",
                              reason="invalid_params")
        if count * interval_s > MAX_SERIES_S:
            raise HedyFailure("series_too_long", 409, "web.hedy_error_series_too_long")
        used_count, used_s = series_plan(count, interval_s, self._measurements.intervals_s)
        conversation_id = conversation.id
        session_id = self._measurements.start_series(
            used_s / 60, interface, used_count,
            lambda meta: self._on_series_end(conversation_id, request_id, meta))
        if interface is not None:
            self._measured_on[conversation_id] = interface
        conversation.measurement = without_card_names({
            "request_id": request_id, "mode": "series", "session_id": session_id, "interface": interface,
            "count": used_count, "count_asked": count, "interval_s": used_s, "interval_asked_s": interval_s,
            "started_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        })
        hedy_store.save(conversation, root=self._root)
        return conversation

    @staticmethod
    def _series_outcome(meta) -> tuple[str, dict | None]:
        """What a series' end means for Hedy: completed when every planned
        scan was recorded; partial with the session (2+ scans) or the one
        scan; failed with nothing."""
        n = meta.scan_count if meta is not None else 0
        ref = f"local:{meta.session_id}" if meta is not None else None
        if n >= 2:
            result = "completed" if meta.status == "completed" and n >= meta.planned_max else "partial"
            return result, {"kind": "session", "ref": ref}
        if n == 1:
            # A plan of one scan (the hour allows one at 3600 s, series_plan)
            # that recorded it is complete, not partial.
            result = "completed" if meta.status == "completed" and meta.planned_max == 1 else "partial"
            return result, {"kind": "scan", "ref": f"{ref}/1"}
        return "failed", None

    def _on_series_end(self, conversation_id: str, request_id: str, meta) -> None:
        """The auto-scan session ended (its own thread). A cancel finishes
        its own; at shutdown the result is kept, not sent; otherwise it is
        sent from a thread of its own."""
        if meta.session_id in self._cancelling:
            self._cancelling.discard(meta.session_id)
            return
        outcome = self._series_outcome(meta)
        if self._shutting_down:
            self._finish_series(conversation_id, request_id, meta.session_id, outcome, send=False)
            return
        threading.Thread(target=self._finish_series, name="glimta-hedy-result", daemon=True,
                         args=(conversation_id, request_id, meta.session_id, outcome, True)).start()

    def _finish_series(self, conversation_id, request_id, session_id, outcome, send: bool) -> None:
        completing = False
        try:
            with self._locked(conversation_id, wait=True):
                conversation = self._load(conversation_id)
                measurement = conversation.measurement or {}
                if (measurement.get("request_id") != request_id or measurement.get("session_id") != session_id
                        or conversation.pending_result is not None):
                    return  # already finished (a cancel, a restart), or no longer this request
                completing = True
                self._complete(conversation, request_id, outcome, send)
        except HedyFailure as failure:
            if completing:
                return  # kept as pending_result by _complete; the page offers resend
            # _complete never ran: the lock stayed busy past
            # LOCK_WAIT_S, or the conversation could not be read. Nothing is
            # kept, and the conversation still reads "measuring"; its Stop
            # (cancel) completes it from the session's own record, and so
            # does recover() at the next start. Said in the log, not lost.
            log.warning("hedy: the finished measurement of conversation %s could not be recorded (%s); "
                        "stopping it, or restarting, completes it", conversation_id, failure.kind)
        except Exception as exc:  # noqa: BLE001 - a background step must not die silently
            log.error("hedy: a finished measurement could not be handled: %s", described(exc))

    def _complete(self, conversation: Conversation, request_id: str, outcome, send: bool,
                  error: dict | None = None) -> Conversation:
        """Send a measurement's result as the tool turn - or keep it as
        pending_result (result_ready) when it is not to be sent now or the
        send fails. Called under the conversation's lock."""
        result, attach = outcome
        pending = {"request_id": request_id, "result": result, "attach": attach,
                   "error": error or {"kind": "interrupted", "message_key": "web.hedy_result_ready", "params": {}}}
        if not send:
            conversation.pending_result = pending
            hedy_store.save(conversation, root=self._root)
            return conversation
        interface = self._card_measured_on(conversation)
        try:
            client, token = self._bearer()
            turn: dict = {"role": "tool", "request_id": request_id, "result": result}
            if attach is not None:
                try:
                    data, source = self._attach(attach, conversation.mapping)
                except HedyFailure:
                    # What was recorded cannot be read back: nothing to send but the outcome.
                    turn["result"] = "failed"
                else:
                    turn["data"] = data
                    conversation.data_sources[len(conversation.turns)] = source
            conversation.turns.append(turn)
            return self._send(conversation, interface, client, token)
        except HedyFailure as failure:
            fresh = self._load(conversation.id)
            fresh.pending_result = {**pending, "error": failure.view()}
            hedy_store.save(fresh, root=self._root)
            raise

    def _card_measured_on(self, conversation: Conversation) -> str | None:
        """The card of the conversation's series, for the request that sends
        the result. After a restart only the file is left: a name in it that
        is a card of this machine is that card; a label, or a card that is
        gone, is no card, and the request is sent without one."""
        name = self._measured_on.get(conversation.id)
        if name is not None:
            return name
        name = (conversation.measurement or {}).get("interface")
        try:
            return name if name in self._cards() else None
        except Exception as exc:  # noqa: BLE001 - as _card_token: "not known", not a failed turn
            log.warning("hedy: the card list could not be read: %s", described(exc))
            return None

    def cancel(self, conversation_id: str) -> Conversation:
        """Stop the series being measured and send what it collected."""
        with self._locked(conversation_id):
            conversation = self._load(conversation_id)
            measurement = conversation.measurement
            if measurement is None or conversation.pending_result is not None:
                raise HedyFailure("not_measuring", 409, "web.hedy_error_not_measuring")
            session_id = measurement["session_id"]
            if self._measurements.live_session_id() == session_id:
                self._cancelling.add(session_id)
                self._measurements.stop_series()
            outcome = self._series_outcome(self._session_meta(session_id))
            return self._complete(conversation, measurement["request_id"], outcome, send=True)

    def resend(self, conversation_id: str) -> Conversation:
        """Send a result kept as pending_result again."""
        with self._locked(conversation_id):
            conversation = self._load(conversation_id)
            pending = conversation.pending_result
            if pending is None:
                raise HedyFailure("nothing_to_resend", 409, "web.hedy_error_nothing_to_resend")
            conversation.pending_result = None
            return self._complete(conversation, pending["request_id"], (pending["result"], pending["attach"]),
                                  send=True)

    @staticmethod
    def _session_meta(session_id: str):
        try:
            return read_session_meta(scans_root() / session_id)
        except BrokenSessionMeta:
            return None

    def recover(self) -> None:
        """At server start: a conversation still "measuring" whose session
        is no longer running gets what was collected as result_ready - kept,
        not sent, until the user resends it."""
        live = self._measurements.live_session_id() if self._measurements else None
        for entry in hedy_store.list_conversations(root=self._root):
            if entry.get("broken"):
                continue
            try:
                with self._locked(entry["id"], wait=True):
                    conversation = self._load(entry["id"])
                    measurement = conversation.measurement
                    if (measurement is None or conversation.pending_result is not None
                            or measurement.get("session_id") == live):
                        continue
                    outcome = self._series_outcome(self._session_meta(measurement["session_id"]))
                    self._complete(conversation, measurement["request_id"], outcome, send=False)
            except HedyFailure:
                log.warning("hedy: conversation %s could not be recovered", entry["id"])

    def shutdown(self) -> None:
        """Before the auto-scan stops at server shutdown: a series ending
        now is kept as result_ready, never sent on the way out."""
        self._shutting_down = True

    def series_intervals(self) -> tuple:
        """The intervals a series can be measured at, in seconds; empty when
        this service measures nothing. For display()'s plan."""
        return tuple(self._measurements.intervals_s) if self._measurements is not None else ()

    def progress(self, conversation: Conversation) -> dict | None:
        """{done, total, started_at, eta} of the series being measured, read
        live from the running session (from its record once it has ended)."""
        measurement = conversation.measurement
        if measurement is None:
            return None
        session = None
        if self._measurements is not None and self._measurements.live_session_id() == measurement["session_id"]:
            session = self._measurements.series_status()
        if session is not None:
            done = session.get("scan_count")
        else:
            meta = self._session_meta(measurement["session_id"])
            done = meta.scan_count if meta is not None else None
        started = measurement.get("started_at")
        eta = None
        try:
            eta = (datetime.fromisoformat(started)
                   + timedelta(seconds=(measurement["count"] - 1) * measurement["interval_s"])
                   ).isoformat(timespec="seconds")
        except (TypeError, ValueError):
            pass
        return {"done": done, "total": measurement["count"], "started_at": started, "eta": eta}

    def _lock_for(self, conversation_id: str) -> threading.Lock:
        """The conversation's lock. A string that cannot be a conversation id
        gets none - 404, what _load would answer - so a client's bad ids do
        not each leave a lock behind."""
        try:
            hedy_store.check_id(conversation_id)
        except InvalidConversationId:
            raise HedyFailure("conversation_not_found", 404) from None
        with self._locks_guard:
            return self._locks.setdefault(conversation_id, threading.Lock())

    def _forget_lock(self, conversation_id: str, lock: threading.Lock) -> None:
        """Drop the lock of a conversation that is not there (deleted, or
        never was): the table holds one per conversation, not one per id
        ever asked about."""
        with self._locks_guard:
            if self._locks.get(conversation_id) is lock:
                del self._locks[conversation_id]

    def _bearer(self):
        try:
            return self._licence.bearer()
        except LicenseUnavailable:
            raise HedyFailure("not_activated", 409, "web.hedy_error_not_activated") from None

    def _client_info(self) -> dict:
        return {"platform": PLATFORM, "app_version": version(), "locale": i18n.current().lang}

    @staticmethod
    def _fit(body: dict) -> dict:
        try:
            return fit_to_limit(body)
        except PayloadTooLarge:
            raise HedyFailure("payload_too_large", 413, "web.hedy_error_too_large") from None

    def _add_user_turn(self, conversation: Conversation, text: str, attach: dict | None) -> None:
        _not_measuring(conversation)
        first = not conversation.turns
        turn: dict = {"role": "user"}
        if attach is not None:
            data, source = self._attach(attach, conversation.mapping)
            conversation.data_sources[len(conversation.turns)] = source
        # The block first, then every place name stored on this computer,
        # then the text: the names the block brings into the map and the
        # names of every site and area are names the text can be tokenised
        # against. Then what a user may type that no map was given: hardware
        # addresses, and this machine's interface names (as the capability
        # object's cards).
        self._learn_stored_places(conversation.mapping)
        turn["text"] = tokenise_addresses(
            tokenise_text(text, conversation.mapping, others=self._cards()), conversation.mapping)
        if attach is not None:
            turn["data"] = data
        conversation.turns.append(turn)
        if first:
            conversation.title = _title(text, self._clock())

    def _card_map(self, body: dict) -> dict:
        """card token -> {"interface", "bands"} for the adapters of the
        capability object ``body`` carries: the names this machine's cards
        have right now - as the conversation's file may hold them
        (glimta.core.card_label) -, the bands as the object says them. Empty when the
        card list cannot be read - the tokens are then shown as written."""
        try:
            names = {token: name for name, token in self._cards().items()}
            adapters = body["capabilities"]["adapters"]
            return without_card_names({a["card"]: {"interface": names[a["card"]], "bands": a.get("bands")}
                                       for a in adapters if isinstance(a, dict) and a.get("card") in names})
        except Exception as exc:  # noqa: BLE001 - a label is a nicety; the turn is not
            log.warning("hedy: the card map could not be built: %s", described(exc))
            return {}

    def _card_token(self, interface, written: Path | None = None) -> str | None:
        """The capability object's token for the interface a record was
        taken on - the numbering every request's capability object uses
        (glimta.core.capability.card_tokens) - or None: the record names no
        interface, or one that is not a card of this machine (a record from
        another computer, a dongle since unplugged). ``written`` is the
        file the record was read from: a card's label in it is the card again
        when this process wrote the file and it has not changed
        (glimta.core.card_label.card_of). The name itself is never sent."""
        if not isinstance(interface, str):
            return None
        try:
            cards = self._cards()
            if interface not in cards and written is not None:
                interface = card_of(written, interface)
            return cards.get(interface)
        except Exception as exc:  # noqa: BLE001 - a card that cannot be named is "not known", not a failed turn
            log.warning("hedy: the card list could not be read: %s", described(exc))
            return None

    def _attach(self, attach: dict, mapping: Mapping) -> tuple[dict, dict]:
        kind = attach.get("kind") if isinstance(attach, dict) else None
        if kind == "live":
            live = self._live()
            if live is None:
                raise HedyFailure("nothing_to_attach", 400, "web.hedy_error_nothing_to_attach")
            result, link, rssi, phy = live
            data, _ = build_scan_payload(result.networks, link=link, rssi=rssi, source=result.source,
                                         phy=phy, mapping=mapping, scanned_at=result.scanned_at,
                                         card=self._card_token(result.interface))
            # The live scan is no record on disk, so the conversation keeps it
            # (the conversation with the data it used, in
            # one local file) - its card draws it later.
            return data, {"kind": "scan", "ref": "live", "captured_at": result.scanned_at,
                          "record": without_card_names(result.to_record())}
        if kind == "scan":
            ref = attach.get("ref")
            if not isinstance(ref, str):
                raise HedyFailure("attach_invalid", 400, "api.history_ref_invalid")
            try:
                if ScanRef.parse(ref).scheme not in _SCAN_SCHEMES:
                    raise HedyFailure("attach_unsupported", 400, "web.hedy_error_attach_unsupported")
                registry = self._registry()
                loaded = load_record(ref, registry)
                written = registry.path_of(ScanRef.parse(ref))
            except (InvalidScanRef, InvalidScanPath):
                raise HedyFailure("attach_invalid", 400, "api.history_ref_invalid") from None
            except ScanNotFound:
                raise HedyFailure("attach_not_found", 400, "api.history_not_found") from None
            except (ScanRecordError, HistoryError):
                raise HedyFailure("attach_unreadable", 400, "api.history_record_invalid") from None
            result = loaded.result
            data, _ = build_scan_payload(result.networks, source=result.source, mapping=mapping,
                                         scanned_at=result.scanned_at,
                                         card=self._card_token(result.interface, written))
            return data, {"kind": "scan", "ref": ref, "captured_at": result.scanned_at}
        if kind in ("session", "snapshot", "walktest") and self._records is not None:
            return getattr(self, f"_attach_{kind}")(attach, mapping)
        raise HedyFailure("attach_unsupported", 400, "web.hedy_error_attach_unsupported")

    def _attach_session(self, attach: dict, mapping: Mapping) -> tuple[dict, dict]:
        ref = attach.get("ref")
        if not isinstance(ref, str) or not ref.startswith("local:"):
            raise _not_found()
        session_id = _record_id(ref[len("local:"):])
        try:
            meta = read_session_meta(scans_root() / session_id)
            loaded = load_session(session_id)
        except BrokenSessionMeta as error:
            raise (_not_found() if error.code == "record_missing" else _unreadable(error.code)) from None
        if len(loaded.scans) < 2:
            raise HedyFailure("attach_invalid", 400, "web.hedy_error_attach_too_few_scans",
                              reason="too_few_scans")
        # local_hhmm in this machine's zone: the user says times in their own
        # clock. No tz: each instant takes its own offset (a summer scan
        # stays +02:00 in winter); a tzinfo taken from now() is one fixed offset.
        summary = summarize_loaded(loaded)
        if meta.interface:
            card = self._card_token(meta.interface, scans_root() / session_id / SESSION_META_NAME)
        else:
            last = ScanRef.parse(f"{ref}/{loaded.indices[-1]}")
            card = self._card_token(loaded.scans[-1].interface, self._registry().path_of(last))
        data, _ = build_session_payload(summary, last_scan=loaded.scans[-1], mapping=mapping,
                                        started_at=meta.started_at,
                                        ended_at=meta.ended_at or loaded.scans[-1].scanned_at,
                                        card=card)
        return data, {"kind": "session", "ref": ref, "captured_at": loaded.scans[-1].scanned_at,
                      "details": {"scan_count": summary.scan_count, "duration_s": summary.duration_s,
                                  "started_at": meta.started_at, "ended_at": meta.ended_at}}

    def _attach_snapshot(self, attach: dict, mapping: Mapping) -> tuple[dict, dict]:
        site_id, area_id, snapshot_id = (_record_id(attach.get(k)) for k in ("site_id", "area_id", "snapshot_id"))
        folder = sites_root() / site_id / AREAS_DIRNAME / area_id / SNAPSHOTS_DIRNAME / snapshot_id
        try:
            meta = read_snapshot_meta(folder)
        except BrokenSnapshotMeta as error:
            raise (_not_found() if error.code == "record_missing" else _unreadable(error.code)) from None
        if meta.status != "done":
            raise HedyFailure("attach_invalid", 400, "web.hedy_error_attach_not_finished", reason="not_finished")
        if not snapshot_is_readable(meta.formats):
            raise _unreadable("no_json")
        if meta.warmup_scans < 1 or meta.scan_count < 1:
            # detection_rate needs its reference scan and one more
            raise HedyFailure("attach_invalid", 400, "web.hedy_error_attach_too_few_scans",
                              reason="too_few_scans")
        read = read_snapshot_scans(folder, meta.warmup_scans, meta.scan_count)
        if isinstance(read, SnapshotUnreadable):
            raise _unreadable(read.code)
        # The scans exactly as the Snapshots page reads them (area_report):
        # the warm-up first, as detection_rate's unscored reference frame, so
        # N is the meta's scan_count and Hedy's X/N is the page's X/N. The
        # block's networks and findings are of the same access points.
        scans = read
        data, _ = build_snapshot_payload(scans, meta.snapshot_id, connection_start=meta.connection_start,
                                         connection_end=meta.connection_end, mapping=mapping,
                                         started_at=meta.started_at, ended_at=meta.ended_at,
                                         card=self._card_token(meta.interface, folder / SNAPSHOT_META_NAME))
        names = self._area_names(site_id)
        # Names the block does not carry, into the map after it, so a typed
        # question naming the area or the site is tokenised.
        self._learn_places(mapping, [names.get(area_id, meta.area_name)], site_id)
        return data, {"kind": "snapshot",
                      "ref": {"site_id": site_id, "area_id": area_id, "snapshot_id": snapshot_id},
                      "captured_at": scans[-1].scanned_at,
                      "details": {"area_name": names.get(area_id, meta.area_name), "scan_count": meta.scan_count,
                                  "started_at": meta.started_at, "ended_at": meta.ended_at}}

    def _attach_walktest(self, attach: dict, mapping: Mapping) -> tuple[dict, dict]:
        site_id, walktest_id = (_record_id(attach.get(k)) for k in ("site_id", "walktest_id"))
        try:
            summary = self._records.walktest_summary(walktest_id, site_id, ages=True)
        except UnknownSite:
            raise _not_found() from None
        except BrokenWalktestMeta as error:
            raise (_not_found() if error.code == "record_missing" else _unreadable(error.code)) from None
        except (BrokenWalktestAreaMeta, OSError, ValueError) as error:
            raise _unreadable(getattr(error, "code", None)) from None
        if summary.get("status") != "done":
            raise HedyFailure("attach_invalid", 400, "web.hedy_error_attach_not_finished", reason="not_finished")
        # In walking order: the run's planned order, the areas it finished.
        reports = {a["area_id"]: a["report"] for a in summary["areas"] if isinstance(a.get("report"), dict)}
        if not reports:
            raise _unreadable("no_area")
        names = self._area_names(site_id)
        data, _ = build_walktest_payload(reports, mapping=mapping,
                                         area_names={a: names[a] for a in reports if a in names},
                                         started_at=summary.get("started_at"),
                                         card=self._card_token(
                                             summary.get("interface"),
                                             walktest_path(site_id, walktest_id) / WALKTEST_META_NAME))
        # The run's other areas (planned, not read) and its site: their
        # names are not in the block, but a typed question may name them.
        self._learn_places(mapping, [names.get(a) for a in summary.get("planned_areas", []) if a not in reports],
                           summary.get("site_id") or site_id)
        return data, {"kind": "walktest", "ref": {"site_id": site_id, "walktest_id": walktest_id},
                      "captured_at": summary.get("ended_at"),
                      "details": {"started_at": summary.get("started_at"),
                                  "capture_mode": summary.get("capture_mode")}}

    def _learn_places(self, mapping: Mapping, area_names, site_id: str) -> None:
        """Area names, then the site's name, into the map as area tokens
        (Mapping.area_token_for: a name it holds keeps its token). Called
        after a block is built, so the block is unchanged and a new name
        takes the next number."""
        for name in area_names:
            if name:
                mapping.area_token_for(name)
        site = self._site_name(site_id)
        if site:
            mapping.area_token_for(site)

    def _learn_stored_places(self, mapping: Mapping) -> None:
        """Every site and area name stored on this computer into the map,
        attached or not: a typed question may name any room, not only the
        attached record's. After the block is built - the block is unchanged,
        a name the record brought keeps its token, a new name takes the next
        number - and before the text is tokenised. Areas, then the site, in
        the reader's order (snapshots.place_names; the stock default site
        lends its areas and not its name). Fail closed: a sites tree that
        cannot be read refuses the turn, and no name reaches the log."""
        if self._records is None:
            return  # a service built without records (tests): nothing stored to learn from
        try:
            places = self._records.places()
        except Exception as exc:  # noqa: BLE001 - whatever failed, a text that may hold a name is not sent
            log.error("hedy: the stored site and area names could not be read; the turn was refused: %s",
                      described(exc))
            raise HedyFailure("payload_refused", 500, _OUR_SIDE) from None
        for site_name, area_names in places:
            for name in area_names:
                if name:
                    mapping.area_token_for(name)
            if site_name:
                mapping.area_token_for(site_name)

    def _site_name(self, site_id: str) -> str | None:
        try:
            return next((s.get("site_name") for s in self._records.sites()
                         if s.get("site_id") == site_id and not s.get("broken")), None)
        except Exception as exc:  # noqa: BLE001 - as _area_names: the record still attaches
            log.warning("hedy: the name of a site could not be read: %s", described(exc))
            return None

    def _area_names(self, site_id: str) -> dict:
        try:
            return {a["area_id"]: a["area_name"] for a in self._records.areas(site_id) if not a.get("broken")}
        except Exception as exc:  # noqa: BLE001 - names are a nicety; the ids still attach
            log.warning("hedy: the area names of a site could not be read: %s", described(exc))
            return {}

    # -- what can be attached --

    def attachables(self, what: str) -> dict:
        """The records a picker offers for ``what`` (scan, session, snapshot,
        walktest), newest first, real names, at most ATTACHABLES_MAX - each
        with the attach body that attaches it."""
        if what not in _WHAT or self._records is None:
            raise HedyFailure("attach_unsupported", 400, "web.hedy_error_attach_unsupported")
        items = getattr(self, f"_attachable_{what}s")()
        items.sort(key=lambda item: item["sort"], reverse=True)
        for item in items:
            del item["sort"]
        return {"what": what, "items": items[:ATTACHABLES_MAX], "truncated": len(items) > ATTACHABLES_MAX}

    def _attachable_scans(self) -> list[dict]:
        items = []
        live = self._live()
        if live is not None:
            result = live[0]
            items.append({"attach": {"kind": "live"}, "source": "live", "at": result.scanned_at,
                          "network_count": len(result.networks), "sort": (result.scanned_at, 0)})
        for subdir in ("manual", "imported"):
            for record in self._records.flat(subdir):
                if record.get("broken"):
                    continue
                items.append({"attach": {"kind": "scan", "ref": record["ref"]}, "source": subdir,
                              "at": record.get("scanned_at"), "network_count": record.get("network_count"),
                              "sort": (record.get("scanned_at") or "", 0)})
        for session in self._records.sessions():
            if session.get("broken") or "json" not in session.get("formats", []):
                continue
            # One entry per scan of the session; a scan file's own time is
            # not read for a list, so the session's start orders them and
            # the number orders the scans within it.
            for number in range(session.get("scan_count") or 0, 0, -1):
                items.append({"attach": {"kind": "scan", "ref": f"local:{session['session_id']}/{number}"},
                              "source": "session", "at": None, "session_started_at": session.get("started_at"),
                              "number": number, "of": session.get("scan_count"), "network_count": None,
                              "sort": (session.get("started_at") or "", number)})
        return items

    def _attachable_sessions(self) -> list[dict]:
        return [
            {"attach": {"kind": "session", "ref": f"local:{s['session_id']}"}, "started_at": s.get("started_at"),
             "ended_at": s.get("ended_at"), "status": s.get("status"), "scan_count": s.get("scan_count"),
             "interval_minutes": s.get("interval_minutes"), "sort": s.get("started_at") or ""}
            for s in self._records.sessions()
            if not s.get("broken") and s.get("status") in ("completed", "stopped", "interrupted")
            and (s.get("scan_count") or 0) >= 2 and "json" in s.get("formats", [])
        ]

    def _attachable_snapshots(self) -> list[dict]:
        items = []
        for site in self._records.sites():
            if site.get("broken"):
                continue
            for area in self._records.areas(site["site_id"]):
                if area.get("broken"):
                    continue
                for snap in self._records.snapshots(site["site_id"], area["area_id"]):
                    if (snap.get("broken") or snap.get("status") != "done"
                            or not snapshot_is_readable(snap.get("formats", [])) or not snap.get("scan_count")):
                        continue
                    items.append({
                        "attach": {"kind": "snapshot", "site_id": site["site_id"], "area_id": area["area_id"],
                                   "snapshot_id": snap["snapshot_id"]},
                        "site_name": site.get("site_name"), "area_name": area.get("area_name"),
                        "started_at": snap.get("started_at"), "scan_count": snap.get("scan_count"),
                        "sort": snap.get("started_at") or ""})
        return items

    def _attachable_walktests(self) -> list[dict]:
        return [
            {"attach": {"kind": "walktest", "site_id": w["site_id"], "walktest_id": w["walktest_id"]},
             "site_name": w.get("site_name"), "started_at": w.get("started_at"),
             "capture_mode": w.get("capture_mode"),
             "area_names": [w.get("area_names", {}).get(a) for a in w.get("planned_areas", [])],
             "sort": w.get("started_at") or ""}
            for w in self._records.walktests()
            if not w.get("broken") and w.get("status") == "done"
        ]

    # -- the data a card's charts draw (real names, local only) --

    def card_data(self, conversation_id: str, turn: int) -> dict:
        """What the charts of the card on turn ``turn`` draw, rebuilt from the
        record on disk, in the shapes the pages use, with real names. A
        record that is gone is attach_not_found; a turn without data no_card."""
        conversation = self._load(conversation_id)
        source = conversation.data_sources.get(turn) if isinstance(turn, int) else None
        if source is None or not (0 <= turn < len(conversation.turns)) or "data" not in conversation.turns[turn]:
            raise HedyFailure("no_card", 400, "web.hedy_error_no_card")
        try:
            return self._card(source)
        except HedyFailure as failure:
            if failure.kind == "attach_not_found":
                failure.status = 404  # the record is gone: the card says so, the chat goes on
            raise

    def _card(self, source: dict) -> dict:
        kind, ref = source.get("kind"), source.get("ref")
        card = {"kind": kind, "ref": ref, "captured_at": source.get("captured_at")}
        if kind == "scan":
            card["scan"] = self._records.scan_payload(self._card_scan(ref, source))
        elif kind == "session":
            card.update(self._card_session(ref))
        elif kind == "snapshot":
            card["report"] = self._card_snapshot(ref)
        elif kind == "walktest":
            card.update(self._card_walktest(ref))
        else:
            raise HedyFailure("no_card", 400, "web.hedy_error_no_card")
        return card

    def _card_scan(self, ref, source: dict):
        if ref == "live":
            record = source.get("record")
            if not isinstance(record, dict):
                raise _not_found()  # attached before the conversation kept live scans
            try:
                return read_record(record).result
            except (ScanRecordError, ValueError):
                raise _unreadable("record_invalid") from None
        try:
            return load_record(ref, self._registry()).result
        except ScanNotFound:
            raise _not_found() from None
        except (InvalidScanRef, InvalidScanPath):
            raise _not_found() from None
        except (ScanRecordError, HistoryError, OSError, ValueError):
            raise _unreadable("record_invalid") from None

    def _card_session(self, ref) -> dict:
        if not isinstance(ref, str) or not ref.startswith("local:"):
            raise _not_found()
        session_id = _record_id(ref[len("local:"):])
        try:
            meta = read_session_meta(scans_root() / session_id)
            loaded = load_session(session_id)
        except BrokenSessionMeta as error:
            raise (_not_found() if error.code == "record_missing" else _unreadable(error.code)) from None
        if not loaded.scans:
            raise _not_found()
        summary = summarize_loaded(loaded)
        connected = {b for scan in summary.scans for b in scan.own_bssids}
        names = {ap.ssid for ap in summary.aps if ap.bssid in connected and ap.ssid}
        return {
            "session": {"scan_count": summary.scan_count, "duration_s": summary.duration_s,
                        "interval_s_median": summary.interval_s_median, "started_at": meta.started_at},
            # Per AP as the session summary computes it; "own" marks the APs
            # of the network(s) the computer was connected to.
            "aps": [{**ap.to_dict(), "own": ap.bssid in connected or ap.ssid in names} for ap in summary.aps],
            "last_scan": self._records.scan_payload(loaded.scans[-1]),
        }

    def _card_snapshot(self, ref) -> dict:
        if not isinstance(ref, dict):
            raise _not_found()
        site_id, area_id, snapshot_id = (_record_id(ref.get(k)) for k in ("site_id", "area_id", "snapshot_id"))
        try:
            report = self._records.area_report(site_id, area_id, snapshot_id)
        except (UnknownSite, UnknownArea, OSError):
            raise _not_found() from None
        if not report["sources"]:
            if report["excluded"]:
                raise _unreadable(report["excluded"][0].get("code"))
            raise _not_found()
        return report

    def _card_walktest(self, ref) -> dict:
        if not isinstance(ref, dict):
            raise _not_found()
        site_id, walktest_id = (_record_id(ref.get(k)) for k in ("site_id", "walktest_id"))
        try:
            summary = self._records.walktest_summary(walktest_id, site_id)
        except UnknownSite:
            raise _not_found() from None
        except BrokenWalktestMeta as error:
            raise (_not_found() if error.code == "record_missing" else _unreadable(error.code)) from None
        except (BrokenWalktestAreaMeta, OSError, ValueError) as error:
            raise _unreadable(getattr(error, "code", None)) from None
        return {"summary": summary, "area_names": self._area_names(site_id)}

    def _failure(self, error: LicenseError, token: str, conversation: Conversation) -> HedyFailure:
        if not isinstance(error, ContractError):
            view = error_view(error)
            return HedyFailure(view["kind"], 503, view["message_key"], view["params"],
                               reason=view.get("reason"))
        if error.code == "unauthorized":
            self._licence.forget_if_unauthorized(error, token)
        status, key = _CONTRACT.get(error.code, (502, _OUR_SIDE))
        params: dict = {}
        if error.code == "credit_exhausted":
            credit = error.credit or conversation.last_credit or {}
            # No renewal date known: the sentence without it.
            if isinstance(credit.get("period_resets_at"), str):
                params["date"] = credit["period_resets_at"]
            else:
                key = "web.hedy_error_credit_exhausted_unknown"
        elif error.code == "daily_limit_reached":
            daily = conversation.last_daily or self._licence_daily() or {}
            # "count" chooses the one/other form of the sentence. A sentence
            # never shows a missing number or time: with either
            # unknown, the short sentence without them.
            if isinstance(daily.get("limit"), int) and isinstance(daily.get("resets_at"), str):
                params["count"], params["time"] = daily["limit"], daily["resets_at"]
            else:
                key = "web.hedy_error_daily_limit_unknown"
        elif error.code == "rate_limited":
            # The Licence page's wording, with or without the wait.
            view = error_view(error)
            key, params = view["message_key"], view["params"]
        elif error.code == "promo_ended":
            ended = self._licence_promo_end()
            if ended is not None:
                key, params = "license.trial_ended", {"date": ended}
        elif error.code == "license_inactive" and self._licence_kind() == KIND_PROMO:
            # A suspended trial, said as the Licence page says it - not as
            # a subscription that lapsed.
            key = "license.trial_not_active"
        return HedyFailure("contract", status, key, params, code=error.code)

    def _licence_kind(self) -> str | None:
        body = self._licence.snapshot().state.license
        kind = body.get("kind") if isinstance(body, dict) else None
        return kind if isinstance(kind, str) else None

    def _licence_promo_end(self) -> str | None:
        body = self._licence.snapshot().state.license
        ended = body.get("promo_ends_at") if isinstance(body, dict) else None
        return ended if isinstance(ended, str) else None

    def _licence_daily(self) -> dict | None:
        body = self._licence.snapshot().state.license
        daily = body.get("daily") if isinstance(body, dict) else None
        return daily if isinstance(daily, dict) else None

    def _load(self, conversation_id: str) -> Conversation:
        try:
            return hedy_store.load(conversation_id, root=self._root)
        except (ConversationNotFound, InvalidConversationId):
            raise HedyFailure("conversation_not_found", 404) from None
        except ConversationUnreadable as error:
            raise HedyFailure("conversation_unreadable", 409, "web.hedy_error_conversation_unreadable",
                              reason=error.code) from None

    # -- the stored side, for the routes --

    def load(self, conversation_id: str) -> Conversation:
        return self._load(conversation_id)

    def conversations(self) -> list[dict]:
        return hedy_store.list_conversations(root=self._root)

    def rename(self, conversation_id: str, title: str) -> Conversation:
        with self._locked(conversation_id):
            conversation = self._load(conversation_id)
            conversation.title = title
            hedy_store.save(conversation, root=self._root)
            return conversation

    def delete(self, conversation_id: str) -> None:
        lock = self._lock_for(conversation_id)
        if not lock.acquire(blocking=False):
            raise HedyFailure("busy", 409, "web.hedy_error_busy")
        try:
            existed = hedy_store.delete(conversation_id, root=self._root)
            if not existed:
                raise HedyFailure("conversation_not_found", 404)
            self._measured_on.pop(conversation_id, None)
        finally:
            lock.release()
            self._forget_lock(conversation_id, lock)


def _not_measuring(conversation: Conversation) -> None:
    """A series being measured has the radio and the open request: nothing
    else may answer it until it ends or is stopped (cancel)."""
    if conversation.measurement is not None and conversation.pending_result is None:
        raise HedyFailure("measuring", 409, "web.hedy_error_measuring")


def _pending(conversation: Conversation, request_id: str) -> dict:
    """The open tool request ``request_id`` - the last turn, and the one
    the conversation has pending - or 409 request_not_pending."""
    pending = conversation.pending_request
    last = conversation.turns[-1] if conversation.turns else {}
    if (not isinstance(pending, dict) or pending.get("id") != request_id
            or not isinstance(last.get("tool_request"), dict) or last["tool_request"].get("id") != request_id):
        raise HedyFailure("request_not_pending", 409)
    return last["tool_request"]


# --- the display model ---------------------------------------------------------------


def _names(mapping: Mapping, nameless: dict[str, str]) -> Callable[[str], str]:
    return lambda text: deanonymise(text, mapping, nameless=nameless) if isinstance(text, str) else text


def _deep(value, name: Callable[[str], str]):
    if isinstance(value, str):
        return name(value)
    if isinstance(value, list):
        return [_deep(v, name) for v in value]
    if isinstance(value, dict):
        return {k: _deep(v, name) for k, v in value.items()}
    return value


def _card(data, source: dict | None, mapping: Mapping, nameless: dict[str, str]) -> dict | None:
    if not isinstance(data, dict):
        return None
    source = source or {}
    link = data.get("link") if isinstance(data.get("link"), dict) else {}
    token = link.get("token") if link.get("connected") else None
    connected = None
    if token is not None:
        connected = token
        if token in mapping.ssids:
            ssid = mapping.ssids[token]
            connected = ssid if ssid is not None else nameless.get(token)
    results = (data.get("findings") or {}).get("results") or {}
    highlights = [
        {"rule": rule, "class": results[rule]["class"]}
        for rule in HIGHLIGHT_RULES
        if isinstance(results.get(rule), dict) and results[rule].get("status") == "computed"
        and results[rule].get("class") is not None
    ]
    networks = data.get("networks")
    card = {
        "kind": source.get("kind") or block_kind(data),
        "captured_at": source.get("captured_at"),
        "ref": source.get("ref"),
        "network_count": len(networks) if isinstance(networks, list) else None,
        "connected": connected,
        "highlights": highlights,
    }
    details = source.get("details") if isinstance(source.get("details"), dict) else {}
    if card["kind"] == "session":
        card.update({k: details.get(k) for k in ("scan_count", "duration_s", "started_at", "ended_at")})
    elif card["kind"] == "snapshot":
        card.update({k: details.get(k) for k in ("area_name", "scan_count", "started_at", "ended_at")})
    elif card["kind"] == "walktest":
        areas = ((data.get("walktest") or {}).get("areas")) or []
        # The names come back through the map, so they are the names the
        # answer's area tokens restore to.
        card["area_names"] = [mapping.areas.get(a.get("area")) for a in areas if isinstance(a, dict)]
        card.update({k: details.get(k) for k in ("started_at", "capture_mode")})
    return card


def _source(source_id: str, details) -> dict:
    """One source of an answer for the page. An address that may not be
    opened (glimta.core.links) is left out; the title stays."""
    details = details if isinstance(details, dict) else {}
    url = details.get("url")
    return {"id": source_id, "title": details.get("title"), "publisher": details.get("publisher"),
            "url": url if openable(url) else None}


def _answer_items(items, sources: dict, labeller: Labeller, cards: dict | None = None) -> list[dict]:
    out = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        ids = item.get("sources") if isinstance(item.get("sources"), list) else []
        segments = labeller.segments(item.get("text", ""), cards)
        out.append({
            "text": labeller.joined(segments),
            "segments": segments,
            "label": item.get("label"),
            "sources": [_source(i, sources.get(i)) for i in ids if isinstance(i, str)],
        })
    return out


def _request_state(turns: list, index: int) -> str:
    following = turns[index + 1] if index + 1 < len(turns) else None
    if following is None:
        return "pending"
    if following.get("role") == "tool":
        return "declined" if following.get("result") == "user_declined" else "answered"
    return "unanswered"


def _request_view(request: dict, labeller: Labeller, cards: dict | None = None) -> dict:
    """A tool request's reason and params as the page shows them: Hedy's
    words with names and access-point labels, and the reason's and
    the instruction's segments beside them."""
    params = _deep(request.get("params") or {}, lambda text: labeller.text(text, cards))
    raw = request.get("params") if isinstance(request.get("params"), dict) else {}
    view = {"reason": labeller.text(request.get("reason", ""), cards),
            "reason_segments": labeller.segments(request.get("reason", ""), cards),
            "params": params}
    if isinstance(raw.get("instruction"), str):
        view["instruction_segments"] = labeller.segments(raw["instruction"], cards)
    return view


def display(conversation: Conversation, hidden_label: str, unnamed_label: str, progress: dict | None = None,
            intervals_s=None) -> dict:
    """What the page shows of ``conversation``: real names, item by item.
    ``hidden_label`` and ``unnamed_label`` name a network without a name
    (hedy_labels.nameless_labels).
    ``progress`` is HedyService.progress() for a series being measured;
    ``intervals_s`` the intervals a series can be measured at
    (HedyService.series_intervals()), for a request's ``plan``.

    What Hedy wrote carries ``segments`` (glimta.web.hedy_labels): an access
    point is a short label with its full BSSID beside it, for the tooltip.
    What the user wrote is shown as before, every token as its real name."""
    mapping = conversation.mapping
    turns = conversation.turns
    nameless = nameless_labels(turns, mapping, hidden_label, unnamed_label)
    name = _names(mapping, nameless)
    labeller = Labeller(turns, mapping, nameless)
    items: list[dict] = []
    for index, turn in enumerate(turns):
        role = turn.get("role")
        source = conversation.data_sources.get(index)
        if role == "user":
            items.append({"type": "user", "turn": index, "text": name(turn.get("text", "")),
                          "data": _card(turn.get("data"), source, mapping, nameless)})
        elif role == "tool":
            items.append({"type": "tool_result", "turn": index, "request_id": turn.get("request_id"),
                          "result": turn.get("result"),
                          "data": _card(turn.get("data"), source, mapping, nameless)})
        elif "answer" in turn:
            answer = turn["answer"] if isinstance(turn["answer"], dict) else {}
            items.append({"type": "answer", **{
                part: _answer_items(answer.get(part), conversation.sources, labeller,
                                    conversation.card_maps.get(index))
                for part in ("summary", "observations", "recommendations", "uncertainties")}})
        elif "tool_request" in turn:
            request = turn["tool_request"] if isinstance(turn["tool_request"], dict) else {}
            item = {"type": "tool_request", "id": request.get("id"), "tool": request.get("tool"),
                    **_request_view(request, labeller, conversation.card_maps.get(index)),
                    "state": _request_state(turns, index)}
            # The series as it would be measured (planned_series): what the
            # page's estimate says. Computed here, once - the page has no
            # copy of the rounding.
            raw = request.get("params") if isinstance(request.get("params"), dict) else {}
            plan = planned_series(raw, intervals_s) if request.get("tool") == "new_measurement" else None
            if plan is not None:
                item["plan"] = plan
            _measurement_state(item, conversation, progress)
            items.append(item)
        elif "declined" in turn:
            declined = turn["declined"] if isinstance(turn["declined"], dict) else {}
            items.append({"type": "declined", "category": declined.get("category")})
    credit = conversation.last_credit or {}
    daily = conversation.last_daily or {}
    pending = conversation.pending_request
    return {
        "id": conversation.id,
        "title": conversation.title,
        "created_at": conversation.created_at,
        "updated_at": conversation.updated_at,
        "credit_pct": credit.get("remaining_pct") if isinstance(credit.get("remaining_pct"), int) else None,
        "credit_resets_at": credit.get("period_resets_at"),
        "daily": {"used": daily.get("used"), "limit": daily.get("limit"), "resets_at": daily.get("resets_at")},
        "pending_request": None if pending is None else {
            "id": pending.get("id"), "tool": pending.get("tool"),
            **_request_view(pending, labeller, conversation.card_maps.get(len(turns) - 1))},
        "items": items,
    }


def _measurement_state(item: dict, conversation: Conversation, progress: dict | None) -> None:
    """A pending request being measured is "measuring" (with its progress
    and the interval and count actually used); one whose result is waiting
    to be sent is "result_ready" (with the result and why it waits)."""
    if item["state"] != "pending":
        return
    pending = conversation.pending_result
    if pending is not None and pending.get("request_id") == item["id"]:
        item["state"] = "result_ready"
        item["result"] = pending.get("result")
        item["error"] = pending.get("error")
        return
    measurement = conversation.measurement
    if measurement is not None and measurement.get("request_id") == item["id"]:
        item["state"] = "measuring"
        item["progress"] = progress
        item["interval"] = {"asked_s": measurement.get("interval_asked_s"), "used_s": measurement.get("interval_s")}
        item["count"] = {"asked": measurement.get("count_asked"), "used": measurement.get("count")}


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def clean_title(value) -> str | None:
    """A title from the page: a string, trimmed, 1-120 characters, no control
    characters. None when it is not one."""
    if not isinstance(value, str):
        return None
    value = " ".join(value.split())
    if not value or len(value) > 120 or _CONTROL.search(value):
        return None
    return value
