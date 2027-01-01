"""The FastAPI layer: serves the scan result and the spectrum geometry as JSON.

By design the HTTP layer does not scan; it calls the `Scanner` contract. The only
difference between real and mock is the scanner object handed to `create_app`,
so the two code paths never diverge.

The `source` field in the response body says where the data came from
("iw:wlp7s0" / "mock:<file name>"). The MOCK badge on the page reads it, which
also means anyone who saves the output of /api/scan can see it was mock data.
"""

from __future__ import annotations

import functools
import html
import inspect
import json
import logging
import os
import threading
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from glimta import i18n, messages
from glimta.i18n import t
from glimta.version import version
from glimta.core import intro
from glimta.core.anonymise import source_kind
from glimta.core.dirs import display_dir
from glimta.core.capability import UnknownCard, build_capabilities, card_tokens, failed_capabilities, known_block
from glimta.core import export, jsontext, securefile
from glimta.core.hedy_payload import build_scan_payload, scan_card_phy, scans_by_freshness
from glimta.core.license import LicenseChecker
from glimta.core.logline import failure, kind_of, own_name
from glimta.core.own_dirs import require_own_dirs
from glimta.core.history_source import (
    HistoryError,
    InvalidScanPath,
    InvalidScanRef,
    LocalFilesystemSource,
    ScanNotFound,
    ScanRef,
    SourceRegistry,
    UploadedBytesSource,
    load_record,
)
from glimta.core.package import (
    RUNNING as PACKAGE_RUNNING,
    Package,
    PackageRefused,
    session_package,
    snapshot_package,
    walktest_package,
)
from glimta.core.package_items import OpenedPackage, PackageItem, opened
from glimta.core.package_walktest import walktest_body
from glimta.core.package_reader import (
    DAMAGED as PACKAGE_DAMAGED,
    FILE_TOO_LARGE as PACKAGE_FILE_TOO_LARGE,
    MAX_PACKAGE_BYTES,
    PackageUnreadable,
    is_zip,
    read_package,
)
from glimta.core.package_store import BrokenPackagedRecord, PackageStore, PackageStoreFull
from glimta.core.recording import (
    FORMATS,
    IMPORTED_DIRNAME,
    MANUAL_DIRNAME,
    SESSION_META_NAME,
    scans_root,
    write_imported_scan,
    write_scan,
)
from glimta.core.detection_rate import Uncomputable
from glimta.core.snapshot_report import (
    SnapshotUnreadable,
    area_report,
    read_snapshot_scans,
    snapshot_aps,
)
from glimta.core.snapshot_capture import scan_with_retries
from glimta.core.snapshots import (
    AREAS_DIRNAME,
    DEFAULT_SITE_ID,
    SITE_META_NAME,
    SNAPSHOTS_DIRNAME,
    BrokenSnapshotMeta,
    ConnectionSnapshot,
    UnknownArea,
    UnknownSite,
    create_area,
    create_site,
    delete_area,
    delete_site,
    ensure_default_site,
    list_areas,
    list_sites,
    list_snapshots,
    place_names,
    read_snapshot_meta,
    rename_area,
    rename_site,
    safe_child,
    sites_root,
    slugify_name,
    snapshot_path,
)
from glimta.core import walktest_report
from glimta.core.walktests import (
    BrokenWalktestAreaMeta,
    BrokenWalktestMeta,
    UnknownWalktest,
    WalkSample,
    build_walk_sample,
    delete_walktest,
    list_walktests,
    read_walk_samples,
    read_walktest_area_meta,
    read_walktest_meta,
    readable_area_ids,
    walktest_path,
    walktests_dir,
)
from glimta.core.walktests import SAMPLES_NAME
from glimta.core.scan_import import AnonymisedExport, BeyondImportBounds, check_scan
from glimta.core.scan_schema import (
    InvalidScanRecord,
    ScanRecordError,
    SchemaFromNewerGlimta,
    UnsupportedSchemaVersion,
    read_record,
)
from glimta.core.sorting import sort_networks
from glimta.core.models import ScanResult
from glimta.core.models.frequency import band_for_freq, channel_for_freq
from glimta.core.models.link import Link
from glimta.core.network_name import hidden_key
from glimta.core.scanner.base import NO_ROUTE, ScanRoute, Scanner
from glimta.core.scanner.errors import (
    AmbiguousInterface,
    AmbiguousLinkInterface,
    LinkInterfaceUnread,
    NoInterfaceFound,
    NoWirelessHardware,
    ScanBusy,
    ScannerError,
    ScanTimedOut,
    ScanUnanswered,
)
from glimta.core.scanner.selection import scannable
from glimta.core import scan_age, spectrum
from glimta.web import chart, freshness
from glimta.web.answer_headers import AnswerHeaders, server_error
from glimta.web.autoscan import (
    INTERVALS_MINUTES,
    AutoScanBusy,
    AutoScanController,
    AutoScanRejected,
    TurnOutcome,
    TurnResult,
)
from glimta.web.history import RssiHistory
from glimta.web.cross_site import SameOriginWrites, opened_by_another_site
from glimta.web.host_check import LocalHostOnly
from glimta.web.kept_package import KeptPackage
from glimta.web.local_only import LocalOnlyActions
from glimta.web import hedy_api, license_api
from glimta.web.hedy_service import HedyService, Measurements, Records, measurement_unavailable
from glimta.web.license_service import CurrentLicense, LicenseService
from glimta.core.run_state import INTERRUPTED, displayed_status
from glimta.web.request_body import RequestBodies
from glimta.web.run_errors import ScanInProgress, StorageFailed, classify
from glimta.web.scan_activity import ScanActivity
from glimta.web.snapshot_runner import (
    PLANNED_SCANS,
    TRANSIENT_SCAN_ERRORS,
    WARMUP_SCANS,
    SnapshotBusy,
    SnapshotController,
    SnapshotRejected,
)
from glimta.web.walktest_runner import (
    WalkTestBusy,
    WalkTestController,
    WalkTestPhaseMismatch,
    WalkTestRejected,
)

log = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_HTML = STATIC_DIR / "index.html"
FAVICON_ICO = STATIC_DIR / "favicon.ico"


class NothingToExport(Exception):
    """An export was asked for before any scan had run."""


class SnapshotChanged(Exception):
    """The client asked for a snapshot the server no longer holds.

    Exports serve the LAST scan, so a page that has not refreshed since a newer
    scan would otherwise download a file that does not match what it shows.
    """


class NothingToSend(Exception):
    """The anonymised view was asked for before any scan had run.

    Structural, in core's style: it carries no sentence at all, so what the user
    reads is decided by the presentation layer from the locale. NothingToExport
    above still carries its text to the raise site; it predates that rule, and
    the two are deliberately not made to look alike - one of them is right.
    """


#: The largest file /api/history/import reads. A Glimta scan is
#: tens of kilobytes; past this, nothing is read further and the file is
#: refused as "could not be opened as a scan", with no reason of its own.
IMPORT_MAX_BYTES = 20 * 1024 * 1024


async def _opened_file(request: Request) -> bytes:
    """The file in the request's body. One that is too large is refused - told
    by Content-Length before reading, and counted while reading, since a
    chunked body carries no length: a zip past MAX_PACKAGE_BYTES as a package,
    anything else past IMPORT_MAX_BYTES as a file that is no scan."""
    declared = request.headers.get("content-length", "")
    length = int(declared) if declared.isdigit() else 0
    chunks, size, start = [], 0, b""
    async for chunk in request.stream():
        size += len(chunk)
        chunks.append(chunk)
        if len(start) < 4:
            start = b"".join(chunks)[:4]
            if len(start) < 4:
                continue
        if max(size, length) > (MAX_PACKAGE_BYTES if is_zip(start) else IMPORT_MAX_BYTES):
            raise PackageUnreadable(PACKAGE_FILE_TOO_LARGE) if is_zip(start) else ImportRejected()
    return b"".join(chunks)


#: The locale keys an ImportRejected may name - one per reason a file is
#: refused. Listed so tests/test_i18n.py knows these keys are looked up
#: (they reach t() through the handler, not as literal t("...") calls).
IMPORT_REJECTION_KEYS = (
    "api.import_not_json",
    "api.import_anonymised",
    "api.import_schema_unreleased",
    "api.import_schema_newer",
    "api.import_not_a_scan",
    "api.import_contradiction",
)


class ImportRejected(Exception):
    """An uploaded file is not something the history viewer can open.

    `key` names the reason in the locale (one of IMPORT_REJECTION_KEYS) and
    `params` fill its placeholders; the handler looks the sentence up, so
    the reason reaches the page in the page's language - the same split
    AreaNameRejected makes, with the key chosen at the raise site because
    six reasons would otherwise be six classes. The reasons: neither a scan
    file nor a package (a CSV, say), an anonymised payload (share-only, no schema_version / scanned_at /
    interface), a schema version this build does not read, simply not a
    Glimta scan, or a scan that contradicts itself. The sentences were once typed here in English and stayed
    English on a page in any other language; they now come from the locale.

    A file that is too large has no reason of its own: what is in it is not
    looked at.

    `text` is for the one refusal nobody translates: a `mode` that is
    neither import nor view, a programming error on the caller's side.
    """

    def __init__(self, key: str | None = None, *, text: str | None = None, **params) -> None:
        self.key = key
        self.params = params
        self.text = text
        super().__init__(key or text)


#: The name policy lives here, not in glimta.core.snapshots: create_area/
#: create_site themselves have no length limit and treat a repeated name
#: as a new one with a "-2" suffix. That is correct for core (a slug is
#: just a directory name), but wrong for a person creating an area or site
#: through the API - silently making "Salon-2" would split one physical
#: place's snapshots across two areas, unmergeable, discovered only when
#: X/N reads smaller than expected. Shared by both - a name is a name, the
#: same three checks apply regardless of what it names.
MAX_NAME_LENGTH = 80
#: A site's description: no field of the page types one, the API takes it.
MAX_DESCRIPTION_LENGTH = 1000

#: `POST /api/walktests/run`'s own area_ids bound: at least
#: one area, at most ten. Not enforced by WalkTestController.start() itself
#: (it only refuses zero and duplicates) - a walk-test tours several rooms
#: in one sitting, and an unbounded list is a request-shape problem, not a
#: storage-layer one, the same reasoning MAX_NAME_LENGTH already applies to
#: name length.
MAX_WALKTEST_AREAS = 10


class _NameInvalid(Exception):
    """Internal-only marker raised by ``_validated_slug`` - never reaches a
    client. ``_validate_new_area_name``/``_validate_new_site_name`` each
    convert it to their own public ``*Rejected`` exception, so the shared
    check does not have to know which domain is asking."""


class _NameTooLong(Exception):
    """Internal-only marker, same reason as ``_NameInvalid``."""


def _validated_slug(name: str | None) -> tuple[str, str]:
    """Trim + "has usable characters" + length check, shared by the area
    and site name policies (generalised from the area-only version rather
    than copying the same three checks a second time for sites).

    Collision checking is deliberately NOT here: what counts as "already
    taken" differs (an area name is unique WITHIN its site, a site name is
    unique GLOBALLY), so each caller does its own membership check against
    the slug this returns.

    Returns ``(trimmed name, slug)``. Raises ``_NameInvalid``/
    ``_NameTooLong``.
    """
    trimmed = (name or "").strip()
    try:
        slug = slugify_name(trimmed)
    except ValueError:
        raise _NameInvalid() from None
    if len(trimmed) > MAX_NAME_LENGTH:
        raise _NameTooLong()
    return trimmed, slug


class AreaNameRejected(Exception):
    """A `POST /api/snapshots` "create_area" name fails endpoint policy
    before core is even asked. `problem` is "invalid" (nothing alphanumeric
    survives - the same condition glimta.core.snapshots.slugify_name
    raises ValueError for) or "too_long" (over MAX_NAME_LENGTH) - one
    class, not two, since both are the same kind of refusal (400) and differ
    only in which locale key applies."""

    fields = ("problem",)

    def __init__(self, problem: str) -> None:
        self.problem = problem
        super().__init__()

    def __str__(self) -> str:
        return f"AreaNameRejected(problem={self.problem!r})"


class AreaNameTaken(Exception):
    """A `POST /api/snapshots` "create_area" name collides with an existing
    area's SLUG (Turkish-case-fold-safe - see the handler), not its raw
    name. `area_id` is the existing area's id, so the client can offer to
    use it instead of silently getting a second, unmergeable area."""

    fields = ("area_id",)

    def __init__(self, area_id: str) -> None:
        self.area_id = area_id
        super().__init__()

    def __str__(self) -> str:
        return f"AreaNameTaken(area_id={self.area_id!r})"


class SiteNameRejected(Exception):
    """A `POST /api/sites` "create_site" name fails endpoint policy -
    the site-name twin of `AreaNameRejected`, same two `problem` values."""

    fields = ("problem",)

    def __init__(self, problem: str) -> None:
        self.problem = problem
        super().__init__()

    def __str__(self) -> str:
        return f"SiteNameRejected(problem={self.problem!r})"


class SiteNameTaken(Exception):
    """A `POST /api/sites` "create_site" name collides with an existing
    site's SLUG - global, unlike an area's. `site_id` is the existing
    site's id."""

    fields = ("site_id",)

    def __init__(self, site_id: str) -> None:
        self.site_id = site_id
        super().__init__()

    def __str__(self) -> str:
        return f"SiteNameTaken(site_id={self.site_id!r})"


class SiteRejected(Exception):
    """A `POST /api/sites` request is malformed - an unknown action, or a
    "delete_site" with no site_id. The site-endpoint twin of
    `SnapshotRejected`."""

    fields = ("problem",)

    def __init__(self, problem: str) -> None:
        self.problem = problem
        super().__init__()

    def __str__(self) -> str:
        return f"SiteRejected(problem={self.problem!r})"


class DefaultSiteProtected(Exception):
    """A `POST /api/sites` "delete_site" targeted DEFAULT_SITE_ID.

    Endpoint-layer policy, not a core rule - core.snapshots.delete_site
    enforces nothing about which site is "special", the same way
    create_area enforces no name-length limit. The default site is what
    every other endpoint here falls back to when a client sends no site_id
    at all (ensure_default_site, called once at server startup) - deleting
    it out from under a client that has never heard of sites would silently
    break that fallback for everyone, not just the one request that deleted
    it.
    """

    def __str__(self) -> str:
        return "DefaultSiteProtected()"


# ScanInProgress is defined in glimta.web.run_errors (imported above) - the
# runners name it there without importing this module back.


class WalktestNotRunning(Exception):
    """`POST /api/walktests/area/done`, `/area/next` or `/stop` was called
    while no walk-test is active.

    409, not a silent no-op: the opposite half of the conflict space
    `WalkTestBusy` already covers - there `start()` failed because
    something already holds the activity flag, here an action that only
    makes sense against a running session was asked for when there is
    none. `GET /api/walktests/status` stays 200 either way (a client polls
    it on a schedule; "nothing is running" is a normal answer, not an
    error) - only the action endpoints raise this.
    """

    def __str__(self) -> str:
        return "WalktestNotRunning()"


class WalktestActive(Exception):
    """`DELETE /api/walktests/<id>` named the walk-test that is being
    recorded right now - 409, stop it first. The web layer knows this
    (it owns the session); core's delete_walktest does not."""

    fields = ("walktest_id",)

    def __init__(self, walktest_id: str) -> None:
        self.walktest_id = walktest_id
        super().__init__()

    def __str__(self) -> str:
        return f"WalktestActive(walktest_id={self.walktest_id!r})"


class UnknownWalktestArea(Exception):
    """One or more `area_ids` in a `POST /api/walktests/run` body do not
    exist under the given site.

    400, not 404 like `UnknownArea` - this validates the REQUEST before the
    controller (or the activity flag) is ever touched, same ordering rule
    as `AreaNameRejected`/`SnapshotRejected`. Every area_id is checked up
    front, same reasoning as `WalkTestController._area_name_for`'s own
    docstring: a typo in the third of five areas must not be reported
    after the first two already look fine.
    """

    fields = ("area_ids",)

    def __init__(self, area_ids: list[str]) -> None:
        self.area_ids = list(area_ids)
        super().__init__()

    def __str__(self) -> str:
        return f"UnknownWalktestArea(area_ids={self.area_ids!r})"


def scan_route_of(scanner, interface: str | None) -> ScanRoute:
    """The route a scan on `interface` would take now (Scanner.probe_route),
    for a scanner that may not have the method: a plain object standing in
    for a scanner answers the base class's default - no door, nothing
    asked, nothing to grant - rather than an AttributeError. The one place
    the server asks for a probe.

    What comes back is read for `authorisation` and `can_grant` only; its
    `route` and `reason` are passed on as they are, never compared, and its
    `blocked_by` is handed to the capability object as it is."""
    probe = getattr(scanner, "probe_route", None)
    return NO_ROUTE if probe is None else probe(interface)


def block_behind(scanner, error: BaseException, card: str | None) -> str | None:
    """The sentence for what kept `card` from being read (block_reason_behind)."""
    return messages.describe_block(block_reason_behind(scanner, error, card))


def block_reason_behind(scanner, error: BaseException, card: str | None) -> str | None:
    """What kept `card` from being read, asked of the scanner
    after `error`: its route names a block the capability object's table knows.
    None - the failure keeps its own words - for a failure that names its
    cause itself, for no block or one the table does not know, and when the
    question fails; and for one that is not the scanner's. `card` None: no
    card was named, and none is guessed."""
    if not isinstance(error, ScannerError) or not messages.names_no_cause(error):
        return None
    try:
        return known_block(blocked_by=scan_route_of(scanner, card).blocked_by)
    except Exception as exc:  # noqa: BLE001 - the failure already in hand is the one to report
        log.debug("what blocks the card could not be asked: %s", failure(exc))
        return None


def _named_block(error: ScannerError) -> str | None:
    """The block a failure names itself, or None."""
    return error.reason_id if messages.describe_block(error.reason_id) is not None else None


def permission_flow_of(scanner):
    """The scanner's permission flow (Scanner.permission_flow), or None: for
    a scanner that has none, and for a plain object standing in for a
    scanner, as scan_route_of. The one place the server asks for it."""
    return getattr(scanner, "permission_flow", None)


def scan_route_fields(route: ScanRoute) -> dict:
    """/api/interfaces' scan_route: the four fields the page is sent, by
    name - route, reason, authorisation, can_grant - so that a field added
    to ScanRoute (blocked_by among them) is not sent with them."""
    return {"route": route.route, "reason": route.reason,
            "authorisation": route.authorisation, "can_grant": route.can_grant}


class ScanService:
    """A thin wrapper around a scanner: one scan at a time.

    The lock is thread-based because FastAPI runs synchronous endpoints in a
    threadpool, so waiting on `iw` never blocks the event loop.
    """

    def __init__(
        self,
        scanner: Scanner,
        interface: str | None = None,
        history: RssiHistory | None = None,
    ) -> None:
        self.scanner = scanner
        self.interface = interface
        self.history = history
        # The most recent successful scan, kept so it can be exported without
        # scanning again - a downloaded file has to be the snapshot on screen.
        self.last_result: ScanResult | None = None
        self._lock = threading.Lock()
        # When the running scan started, or None when none is. Monotonic, for
        # the reason RssiHistory uses it: a clock step must not turn into a
        # negative age or a scan that appears to have finished before it began.
        self._started_at: float | None = None

    @property
    def busy(self) -> bool:
        return self._lock.locked()

    @property
    def busy_for(self) -> float | None:
        """Seconds the running scan has taken so far, or None if none is."""
        started = self._started_at
        return None if started is None else round(time.monotonic() - started, 1)

    def snapshot(self, scanned_at: str | None = None) -> ScanResult:
        """The scan an export refers to, or an explanation of why there is none."""
        result = self.last_result
        if result is None:
            raise NothingToExport(t("api.export_nothing_yet"))
        if scanned_at and scanned_at != result.scanned_at:
            raise SnapshotChanged(
                t("api.export_snapshot_changed", current=result.scanned_at)
            )
        return result

    def scan(self, requested: str | None = None) -> ScanResult:
        if not self._lock.acquire(blocking=False):
            raise ScanInProgress(t("api.scan_in_progress"), self.busy_for)
        self._started_at = time.monotonic()
        scan_mark = None
        try:
            # Mark the moment before scanning, not after: the dip belongs to the
            # start of the scan, and marking it here means a scan that fails
            # halfway through still explains the dip it caused.
            if self.history is not None:
                scan_mark = self.history.mark_scan()
            result = self.scanner.scan(requested or self.interface)
        finally:
            # Closing the mark and releasing the lock both happen whatever the
            # scanner did. A scan that ends in a timeout - a polkit prompt
            # nobody answered, or a scan NetworkManager accepted and did not
            # finish - must not leave the lock held, or every later
            # scan answers 409 and the screen cannot tell a hung server from a
            # busy one.
            if scan_mark is not None and self.history is not None:
                self.history.end_scan(scan_mark)
            self._started_at = None
            self._lock.release()
        # Same default order as the CLI: descending by signal strength.
        result.networks = sort_networks(result.networks, "signal")
        self.last_result = result
        return result

    def interfaces(self) -> list[dict]:
        # interfaces() rather than list_interfaces(): the picker shows which bands
        # each card can see, which is the point of choosing between them.
        return [i.to_dict() for i in self.scanner.interfaces()]

    def default_interface(self) -> str | None:
        """The card a scan runs on when the page names none: the startup
        --interface, the only managed card, or the mock recording's own.
        None when the server cannot say without being told (two cards, no
        flag) - then the page needs a pick before it asks for a scan, and
        it learns that here rather than from a 503. Resolved
        without root and without scanning, like the link view."""
        try:
            return self.scanner.resolve_interface(self.interface)
        except ScannerError:
            return None


class LinkService:
    """The connected-link view, plus the RSSI history it fills.

    No lock here, unlike ScanService: `iw link` returns immediately, does not
    disturb the connection and needs no root, so overlapping requests cost
    nothing. The history is filled here and only here - there is no background
    poller, so a closed tab means a hole in the window rather than invented data.
    """

    def __init__(
        self,
        scanner: Scanner,
        interface: str | None = None,
        history: RssiHistory | None = None,
        scan_service: "ScanService | None" = None,
    ) -> None:
        self.scanner = scanner
        self.interface = interface
        self.history = history or RssiHistory()
        # The last reading that actually happened, kept so /api/anonymised can
        # show the connection without reading the hardware again - a preview must
        # not add a sample to the chart it is previewing. None means the link view
        # has never produced an answer, which is not the same as "not connected".
        self.last_link: Link | None = None
        # Consulted only to say which view is reading which interface. The scan
        # choice never decides what this view reads.
        self.scan_service = scan_service

    def link(self, requested: str | None = None) -> tuple[Link, AmbiguousLinkInterface | LinkInterfaceUnread | None]:
        """The current link, or the reason there is no single answer.

        Ambiguity is NOT an error here. The link view needs no root and must not
        fail; "more than one interface is connected" is a fact about the machine,
        and the panel can state it.
        """
        try:
            result = self.scanner.link(requested or self.interface)
        except (AmbiguousLinkInterface, LinkInterfaceUnread) as exc:
            # Or no card is known to be connected and one could not be read:
            # nothing was measured either, for the same three reasons.
            #
            # No sample is recorded. A sample that is not connected means
            # "measured, and there was no connection" - it draws a dropout mark. Here there IS a
            # connection; we just cannot say which one, and marking that as a
            # dropout would report an outage that never happened.
            #
            # Nor is the placeholder remembered: storing it would tell
            # /api/anonymised "measured, not connected", and keeping an older
            # reading would file one adapter's numbers under an unknown name.
            self.last_link = None
            return Link(connected=False), exc

        # A sample without a signal goes in as None: it breaks the line instead
        # of being dropped. Whether it was connected goes in beside it, because
        # only a sample that was not is an outage.
        self.history.add(result.signal_dbm, connected=result.connected)
        self.last_link = result
        return result, None

    def reported_scans(self, card: str | None) -> list[dict]:
        """The scans on `card` that the scanner tells of and that did not go
        through ScanService, which marks its own in the history. None where
        the scanner cannot say which card a scan was on."""
        if card is None or not _tells_scans_per_card(self.scanner):
            return []
        now = time.monotonic()
        return self.history.reported_scans(card, self.scanner.scan_window(card), now)

    def scan_interface(self) -> str | None:
        """What was actually scanned last - not what is merely selected.

        The note has to describe what the user is looking at, and the table on
        screen came from the previous scan, not from the current selection.
        """
        if self.scan_service is not None and self.scan_service.last_result is not None:
            return self.scan_service.last_result.interface
        configured = self.scan_service.interface if self.scan_service else None
        try:
            return self.scanner.resolve_interface(configured)
        except ScannerError:
            # The link view must keep working when no scan interface can be
            # resolved - that is the whole point of it needing no root.
            return None

    def interface_note(
        self,
        link_interface: str | None,
        ambiguity: AmbiguousLinkInterface | LinkInterfaceUnread | None = None,
        requested: str | None = None,
    ) -> dict:
        """Which interface each view reads, how that was decided, and why.

        `choice` is what the page renders from. The two views can legitimately
        read different interfaces - scanning on a USB adapter while the panel
        follows the connected onboard card - and that has to be visible rather
        than looking like a mismatch.

        `requested` is a per-request pick from the page's own interface menu
        (not `--link-interface` at startup). If it was honoured - no ambiguity
        was raised - the choice is as explicit as a startup flag; `connected`
        still lists every candidate so the menu stays offered.

        `all` is the whole list, entry for entry what /api/interfaces returns
        (bands included). This poll already runs `iw dev` every two seconds,
        so it is where the page learns that a card was plugged in or pulled
        out without a reload; `iw phy` for the bands is as cheap (7 ms here)
        and needs no root either.
        """
        scan_interface = self.scan_interface()
        try:
            listed = self.scanner.interfaces()
        except ScannerError:
            listed = []
        candidates = scannable(listed)
        connected = [i for i in candidates if i.connected]

        if isinstance(ambiguity, LinkInterfaceUnread):
            choice = "unread"
        elif ambiguity is not None:
            choice = "ambiguous"
        elif self.interface is not None or requested:
            choice = "explicit"
        elif len(candidates) <= 1:
            choice = "single"
        elif len(connected) == 1:
            choice = "auto"
        elif connected:
            choice = "ambiguous"
        else:
            choice = "none"

        return {
            "link": link_interface,
            "scan": scan_interface,
            "differ": bool(
                scan_interface and link_interface and scan_interface != link_interface
            ),
            "choice": choice,
            "connected": [i.name for i in connected],
            "all": [i.to_dict() for i in listed],
        }


def connection_record(link: Link) -> ConnectionSnapshot:
    """What a snapshot records of the connection `link` reads."""
    return ConnectionSnapshot(
        connected=link.connected,
        bssid=link.bssid,
        ssid=link.ssid,
        band=link.band,
        channel=link.channel,
        **(hidden_key(link.ssid, link.hidden) if link.connected else {}),
        mld_address=link.mld_address,
        link_bssids=link.link_bssids,
    )


def link_payload(
    result: Link,
    service: LinkService,
    ambiguity: AmbiguousLinkInterface | LinkInterfaceUnread | None = None,
    requested: str | None = None,
) -> dict:
    """The link reading and its history.

    Same split as scan_payload: `to_dict()` is the raw reading, everything
    derived sits under separate keys. The chart is the page's
    (drawTimeStrip): the history snapshot is what it draws from.
    """
    data = result.to_dict()
    if result.links:
        data["links"] = [{**part.to_dict(), "band": band_for_freq(part.freq_mhz),
                          "channel": channel_for_freq(part.freq_mhz)} for part in result.links]
    # The scans beside the history, not in it: the history is also what the
    # data for an AI analysis is made from.
    data["rssi"] = {"history": service.history.snapshot(),
                    "reported_scans": service.reported_scans(result.interface)}
    data["interfaces"] = service.interface_note(result.interface, ambiguity, requested)
    return data


# Escaping for a <script> block, not for HTML text. Two things can end the
# block early and neither needs to be malicious: a "</script>" inside a string,
# and the U+2028/U+2029 line separators, which are literal newlines to a
# JavaScript parser but ordinary characters to JSON. Escaping every "<" covers
# the first and any "<!--" with it.
#
# We write the locale files today, so nothing here is user input. That is a
# reason to get it right now rather than later: community translations are on
# the roadmap, and by then this code will be years old and unread.
def _script_json(data) -> str:
    return (
        json.dumps(data, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


#: The page's root tag as the template spells it. render_page rewrites its
#: lang to the locale's, so the document says which language it is in
#: (screen readers, hyphenation, the browser's own Intl defaults); the
#: template keeps "en" because the file on disk is read as English by every
#: test that opens it directly. A test holds the template to exactly one.
HTML_ROOT_TAG = '<html lang="en">'


def render_page(template: str, *, header_intro: bool = False, splash: bool = False,
                scan_on_open: bool = True) -> str:
    """The page with its locale injected, and what the server decided about
    this one page load.

    Injected rather than fetched: one request instead of two, and no moment
    where the page is on screen in a language nobody chose. The root tag's
    ``lang`` is rewritten to the same value the locale carries (``LOCALE.lang``
    on the page), so the two never disagree.

    Two markers, two script blocks, so neither payload changes shape when
    the other grows: ``<!--i18n-->`` carries the locale, ``<!--boot-->``
    the per-load decisions. ``header_intro`` spins the header's logo once,
    ``splash`` plays the full-page opening; both only ever on the first
    page this process serves (``FirstPage``, ``core.intro.first_page``),
    and never both at once. ``scan_on_open`` is there, as
    false, only on a page that another website opened: Live then waits for
    its Rescan button. All go
    through ``_script_json`` so no value can end the block.
    """
    translator = i18n.current()
    payload = {"lang": translator.lang, "messages": translator.messages or translator.fallback}
    script = f"<script>window.__GLIMTA_I18N__ = {_script_json(payload)};</script>"
    decisions = {"header_intro": bool(header_intro), "splash": bool(splash)}
    if not scan_on_open:
        decisions["scan_on_open"] = False
    boot = f"<script>window.__GLIMTA_BOOT__ = {_script_json(decisions)};</script>"
    root = f'<html lang="{html.escape(translator.lang, quote=True)}">'
    return (
        template.replace(HTML_ROOT_TAG, root, 1)
        .replace("<!--i18n-->", script)
        .replace("<!--boot-->", boot)
    )


class FirstPage:
    """Is this the first page this server process serves?

    One answer of ``True``, then ``False`` for the life of the process, so
    the logo's startup turn plays once per launch - on whichever of the six
    page routes is opened first, and never on a reload. Only pages ask;
    the favicon and the API do not, so a probe or a poll before the first
    page cannot use the answer up. Under a lock: two first pages opened at
    once must not both be first. In memory on purpose - a restart is a new
    launch, and the turn plays again.
    """

    def __init__(self) -> None:
        self._pending = True
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            first, self._pending = self._pending, False
            return first


def _download(content: str, media_type: str, filename: str) -> Response:
    """A response the browser saves instead of showing."""
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


#: The sentence for each code a refused package can have; the page shows the
#: answer's own. record_invalid has two, as on the two pages: one of a session's
#: record - and of a walk-test's -, one of a snapshot's scan file. A code without a sentence gets the
#: general one, as a session that was saved without JSON files does.
_ANY_PACKAGE_REFUSALS = {
    "package_too_large": "web.package_too_large",
    "record_running": "web.package_record_running",
    "no_readable_scan": "web.package_no_readable_scan",
    "record_missing": "web.record_missing",
    "record_unreadable": "web.record_unreadable",
    "record_not_json": "web.record_not_json",
    "record_schema": "web.record_schema",
    "record_missing_field": "web.record_missing_field",
}
_SESSION_PACKAGE_REFUSALS = {**_ANY_PACKAGE_REFUSALS, "record_invalid": "web.record_invalid"}
_SNAPSHOT_PACKAGE_REFUSALS = {
    **_ANY_PACKAGE_REFUSALS,
    "record_invalid": "web.snapshots_excluded_record_invalid",
    "no_json": "web.snapshots_excluded_no_json",
    "file_missing": "web.snapshots_excluded_file_missing",
    "file_unreadable": "web.snapshots_excluded_file_unreadable",
    "file_not_json": "web.snapshots_excluded_file_not_json",
    "schema_unsupported": "web.snapshots_excluded_schema",
    "interrupted": "web.snapshots_excluded_interrupted",
}
_SNAPSHOT_PACKAGE_PATH = "/api/snapshots/package"

#: The sentence for each code a package is not opened with, or an item of one
#: is left out with (package_reader.REFUSALS, ITEM_LEFT_OUT).
_OPEN_PACKAGE_REFUSALS = {
    "package_file_too_large": "web.package_open_too_large",
    "package_over_limit": "web.package_open_too_large",
    "package_not_json": "api.import_rejected",
    "package_not_a_package": "api.import_rejected",
    "package_damaged": "web.package_open_damaged",
    "package_files_differ": "web.package_open_damaged",
    "package_manifest_invalid": "web.package_open_damaged",
    "package_encrypted": "web.package_open_encrypted",
    "package_entry_not_allowed": "web.package_open_entry",
    "package_from_newer_version": "web.package_open_newer",
    "package_kind_unknown": "web.package_open_kind",
    "package_no_readable_scan": "web.package_no_readable_scan",
}
#: The codes of a file that is no package at all: the reason beside the
#: sentence, as for a file that is neither JSON nor a zip.
_NO_PACKAGE = frozenset({"package_not_json", "package_not_a_package"})


class PackageNotStored(Exception):
    """A package that says it is masked is looked at and never stored; `key`
    is the sentence for it."""

    def __init__(self, key: str) -> None:
        self.key = key
        super().__init__(key)


def _package_notes(package: OpenedPackage) -> list[str]:
    """What has to be said of a package as a whole: that it is masked, how many
    items of it are left out, and each reason for that once. A package that
    says it is masked while an address in it is none of the made-up ones was
    not made correctly; that is said then, and not that its names are
    masked."""
    left_out = len(package.left_out)
    notes, codes = [], list(package.left_out)
    if package.masked:
        notes.append(t("web.package_masked"))
    elif package.says_masked:
        codes.insert(0, PACKAGE_DAMAGED)
    if left_out:
        notes.append(t("web.package_records_left_out", count=left_out, total=len(package.items) + left_out))
    return notes + [t(_OPEN_PACKAGE_REFUSALS[code]) for code in dict.fromkeys(codes)]


def _whole_payload(item: PackageItem, ref: str, samples: Callable, scan: Callable) -> dict:
    """All that is known of an item. A walk-test's ``walktest`` is what its
    page is drawn from (package_walktest.walktest_body)."""
    said = _item_payload(item, ref, whole=True)
    if item.walktest is not None:
        said["walktest"] = walktest_body(item, samples, scan)
    return said


def _item_payload(item: PackageItem, ref: str, *, whole: bool) -> dict:
    """An item as the page shows it: its line in a list, or all of it."""
    left_out = len(item.left_out)
    return {
        "ref": ref, **item.summary(), **(item.to_dict() if whole else {}),
        "notes": [t("web.package_scans_left_out", count=left_out, total=item.total)] if left_out else [],
    }


def _package_response(package: Package) -> Response:
    return Response(
        content=package.data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{package.filename}"', "Cache-Control": "no-store"},
    )


def ages_payload(result: ScanResult, *, of_delivery: bool = False) -> dict:
    """What the page writes about how old a scan's entries are, all of it
    decided by glimta.core.scan_age: `entries` holds one item per network, in
    the order of `networks` - the age as it is written (`unit`, `count`) and
    whether the entry is old, or null for an unknown age; `mostly_old` is the
    verdict on the whole scan, and `old_after` the threshold, written the same
    way.

    `of_delivery` (scan_age.is_delivery): the times are not of the hearing, so
    every age is unknown. The verdict stands: what was handed over long before
    the scan was read was heard no later."""
    return {
        "entries": [
            None if age is None or of_delivery else {**age._asdict(), "old": scan_age.is_old(network)}
            for network in result.networks
            for age in (scan_age.written_age(network.age_s),)
        ],
        "mostly_old": scan_age.is_mostly_old(result.networks),
        "old_after": scan_age.written_age(scan_age.OLD_AFTER_S)._asdict(),
    }


def elements_payload(result: ScanResult) -> list[dict | None]:
    """What the page needs to say why a value is unknown: one item per
    network, in the order of `networks` - whether its element list came
    `incomplete`, and whether it sent `no_name` - or null where nothing is
    known of the list (a scan read from text, an opened file). No record,
    export or payload has it."""
    return [
        None if heard is None else {"incomplete": not heard.whole, "no_name": heard.no_name}
        for heard in (network.elements for network in result.networks)
    ]


def scan_payload(result: ScanResult, *, of_delivery: bool = False) -> dict:
    """The CLI's JSON output plus the spectrum geometry.

    The `networks` field is what glimta-scan --json produces, but for what only
    a written record says in its own form (Network.to_record); the computed
    geometry the page needs goes under a separate `spectrum` key, what it
    says about the entries' ages under `ages`, and what is known of their
    element lists under `elements`, so raw data and derived data do not get
    mixed up.
    """
    data = result.to_dict()
    data["ages"] = ages_payload(result, of_delivery=of_delivery)
    data["elements"] = elements_payload(result)
    spans = spectrum.spans(result.networks)
    axes = {panel: spectrum.axis_for(spans, panel) for panel in spectrum.PANELS}
    dbm_axis = spectrum.dbm_axis_for(result.networks)
    data["spectrum"] = {
        "spans": spans,
        "axes": axes,
        "dbm_axis": dbm_axis,
        # Networks that fit on no panel at all. Normally empty; when it is not,
        # the page says so rather than letting the counts silently disagree.
        "unplaced": [span["bssid"] for span in spectrum.unplaced(spans)],
        # Drawing coordinates are computed here; the page only draws them.
        "panels": chart.panels(spans, data["networks"], axes, dbm_axis),
    }
    return data


class AutoScanCommand(BaseModel):
    """Body of ``POST /api/autoscan``. ``interval_minutes``, ``formats`` and
    ``interface`` are only read for ``action == "start"``.

    ``interface`` is the panel's own scan-interface picker (commit gap 3);
    None means the client has none to offer yet (an older page, or one that
    has not loaded ``/api/interfaces`` when Start was pressed), and the
    server falls back to whatever ``--interface`` was started with."""

    action: str
    interval_minutes: float | None = None
    formats: list[str] | None = None
    interface: str | None = None


class AuthorizeCommand(BaseModel):
    """Body of ``POST /api/authorize``. A closed vocabulary: the actions the
    scanner's permission flow lists (PermissionFlow.actions - for the Linux
    scanners the same rule ``glimta.core.authorize.main``'s argv enforces
    on its own privileged side) - a request body is exactly the kind of
    unprivileged input that check exists to distrust."""

    action: str


class SnapshotAreaCommand(BaseModel):
    """Body of ``POST /api/snapshots``. ``name`` is read only for
    ``"create_area"``; ``area_id`` only for ``"delete_area"``.
    ``site_id`` applies to both actions; ``None`` means DEFAULT_SITE_ID -
    existing clients that have never heard of sites send no ``site_id`` at
    all and keep working unchanged."""

    action: str
    name: str | None = None
    area_id: str | None = None
    site_id: str | None = None


class SnapshotRunCommand(BaseModel):
    """Body of ``POST /api/snapshots/run``. ``area_id``, ``formats`` and
    ``interface`` are only read for ``action == "start"`` - same shape as
    ``AutoScanCommand``, including the same interface fallback rule.
    ``site_id`` is also ``"start"``-only; ``None`` means DEFAULT_SITE_ID,
    same rule as ``SnapshotAreaCommand`` above."""

    action: str
    area_id: str | None = None
    formats: list[str] | None = None
    interface: str | None = None
    site_id: str | None = None


class SiteCommand(BaseModel):
    """Body of ``POST /api/sites``. ``name``/``description`` are read only
    for ``"create_site"``; ``site_id`` only for ``"delete_site"`` - same
    shape as ``SnapshotAreaCommand``."""

    action: str
    name: str | None = None
    description: str | None = None
    site_id: str | None = None


class SiteRenameCommand(BaseModel):
    """Body of ``POST /api/sites/rename``: the display name changes,
    the id never does."""

    site_id: str | None = None
    name: str | None = None


class AreaRenameCommand(BaseModel):
    """Body of ``POST /api/snapshots/area/rename`` - the area twin of
    ``SiteRenameCommand``; ``site_id`` None means DEFAULT_SITE_ID."""

    site_id: str | None = None
    area_id: str | None = None
    name: str | None = None


class WalktestRunCommand(BaseModel):
    """Body of ``POST /api/walktests/run``. No ``action`` field, unlike
    ``SnapshotRunCommand`` - starting is this endpoint's only job; stopping
    and moving between areas are their own endpoints
    (``/api/walktests/stop``, ``/finish``, ``/area/next``, ``/area/done``).

    ``site_id`` is ``None`` -> DEFAULT_SITE_ID, same rule as every other
    site-scoped command. ``ceiling_s`` has no fallback here (unlike
    ``interval_minutes`` on ``AutoScanCommand``) - the rule is "a positive
    number, no upper bound", which reads as the caller always
    stating one; ``None`` is rejected the same as a non-positive value, not
    silently defaulted to ``WalkTestController``'s own 30-minute ceiling.

    ``environment_scan`` is likewise required here even though
    ``WalkTestController.start()`` defaults it to True: the wizard always
    states the mode the user picked, and the server never guesses it. The
    pydantic default of ``None`` exists only so the omission is OUR 400
    with a reason, not FastAPI's generic 422. ``capture_mode`` follows
    the same rule: required, ``"single"`` or ``"snapshot"``; ``"snapshot"``
    with ``environment_scan`` false is refused by the controller (a closing
    snapshot IS an environment scan).
    """

    site_id: str | None = None
    area_ids: list[str] = []
    ceiling_s: float | None = None
    interface: str | None = None
    environment_scan: bool | None = None
    capture_mode: str | None = None


def _read_file(raw: bytes, *, kept: bool) -> bytes | OpenedPackage:
    """What a file somebody opened is: a scan (_validate_import) or a package,
    told apart by what is in it and never by its name. A package is a zip, or
    a JSON object that says its ``kind`` and is no scan record. Raises
    ImportRejected or PackageUnreadable."""
    if is_zip(raw):
        return opened(read_package(raw))
    try:
        data = jsontext.loads(raw)
    except ValueError:
        raise ImportRejected("api.import_not_json") from None
    if isinstance(data, dict) and "kind" in data and "schema_version" not in data:
        del data  # not beside what the reader makes of the same bytes
        return opened(read_package(raw))
    return _validate_import(raw, data, kept=kept)


def _validate_import(raw: bytes, data: object, *, kept: bool) -> bytes:
    """What an accepted file is held as; ``ImportRejected``, with what reason
    there is for the person, unless ``raw`` - ``data`` as a value - is a
    readable schema-current scan.

    A file that is `kept` is stored byte for byte, so that a round-trip is
    exact, and one with a text beyond its bound is refused: stored, it would
    bring the whole text back at every reading. One that is only looked at is
    accepted with such a text unknown where its field is optional, and held
    without it (scan_schema.without_long_texts).
    """
    try:
        checked = check_scan(data, kept=kept)
    except AnonymisedExport as exc:
        raise ImportRejected("api.import_anonymised", payload_version=exc.payload_version) from exc
    except UnsupportedSchemaVersion as exc:
        raise ImportRejected("api.import_schema_unreleased", version=exc.version) from exc
    except SchemaFromNewerGlimta as exc:
        raise ImportRejected("api.import_schema_newer", version=exc.version, current=exc.current) from exc
    except InvalidScanRecord as exc:
        if exc.contradictions:
            named = dict.fromkeys(found.field for found in exc.contradictions)
            raise ImportRejected("api.import_contradiction", count=len(named), field=", ".join(named)) from exc
        raise ImportRejected("api.import_not_a_scan", problems="; ".join(exc.problems)) from exc
    except BeyondImportBounds as exc:
        # Like a file over IMPORT_MAX_BYTES: refused, with no reason of its own.
        raise ImportRejected() from exc
    return json.dumps(checked.data).encode("ascii") if checked.shortened else raw


def _validate_new_area_name(site_id: str, name: str | None, exclude: str | None = None) -> str:
    """Endpoint-layer policy for a new area's name (generalised to take a
    site_id): trimmed, something alphanumeric survives,
    at most MAX_NAME_LENGTH characters, and not a match (case-insensitive)
    for an existing area IN THIS SITE. core.snapshots.create_area enforces
    none of this - it has no length limit and treats a repeated name as a
    brand new area with a "-2" suffix, which is exactly what silently
    splits one place's snapshots into two unmergeable areas.

    The collision check compares SLUGS, not raw names: Python's default
    str.lower() does not fold Turkish's dotted/dotless I pair the way
    Turkish itself does - a naive .lower() comparison can treat two
    spellings of the same Turkish word as different area names.
    slugify_name already carries the correct Turkish-aware fold (the
    same one create_area itself calls), so comparing through it makes this
    check and create_area's own directory naming impossible to disagree
    with each other.

    Checked within `site_id` only - an area name only has to be unique
    WITHIN its site, never across all sites; the SAME name in two
    different sites is not a collision at all
    (glimta.core.snapshots.create_area's own docstring/tests).

    Returns the trimmed name on success (what should be passed to
    create_area); raises AreaNameRejected or AreaNameTaken otherwise.
    """
    try:
        trimmed, slug = _validated_slug(name)
    except _NameInvalid:
        raise AreaNameRejected("invalid") from None
    except _NameTooLong:
        raise AreaNameRejected("too_long") from None
    # `exclude` (rename): the area being renamed is not its own
    # collision - a name that slugs to its own id is fine.
    for entry in list_areas(site_id):
        if not entry.get("broken") and entry["area_id"] == slug and slug != exclude:
            raise AreaNameTaken(entry["area_id"])
    return trimmed


def _validate_new_site_name(name: str | None, exclude: str | None = None) -> str:
    """Endpoint-layer policy for a new site's name - the site-name twin of
    `_validate_new_area_name` above, sharing the same trim/slug/length
    check (`_validated_slug`) but with a GLOBAL collision check (a site
    name is unique across the whole installation, not within a parent -
    there is no parent above a site)."""
    try:
        trimmed, slug = _validated_slug(name)
    except _NameInvalid:
        raise SiteNameRejected("invalid") from None
    except _NameTooLong:
        raise SiteNameRejected("too_long") from None
    for entry in list_sites():
        if not entry.get("broken") and entry["site_id"] == slug and slug != exclude:
            raise SiteNameTaken(entry["site_id"])
    return trimmed


#: Scanner failures that may succeed on the very next turn, so the scheduler
#: keeps retrying them and lets MAX_CONSECUTIVE_FAILURES be the backstop.
#: Everything else - every other ScannerError, present or future - is
#: STRUCTURAL: the identical failure would recur every turn until a human
#: changes something (an interface picked, iw installed, a permission
#: fixed), so the session aborts at once rather than spinning for up to
#: MAX_CONSECUTIVE_FAILURES x interval before saying so. An error type
#: nobody has looked at yet defaults to structural, not transient - a new
#: class is a visible abort with a clear reason, never a silent retry loop.
_TRANSIENT_SCANNER_ERRORS = (ScanBusy, ScanTimedOut, ScanUnanswered)

#: What an auto-scan turn retries before it counts a skip: our own
#: single-scan lock held by a manual scan (ScanInProgress)
#: and a radio the kernel reports busy (ScanBusy - measured on the
#: real machine 2026-09-25 19:47: a turn 1 that lost to a NetworkManager
#: scan and cost the session a whole interval). NOT ScanTimedOut: through
#: pkexec a scan that took the full timeout is a polkit prompt nobody
#: answered, and retrying it re-prompts; through NetworkManager it is a
#: scan NM accepted and did not finish in the wait, and asking again at
#: once asks the same radio that just did not answer. Nor ScanUnanswered, for
#: that same reason. Either way the next turn is soon enough. One try per second for ten seconds from the
#: turn's start, then the skip is recorded exactly as before.
AUTOSCAN_RETRY_ERRORS = (ScanInProgress, ScanBusy)
AUTOSCAN_RETRY_DELAY_S = 1.0
AUTOSCAN_RETRY_BUDGET_S = 10.0


def _card_to_scan(scanner: Scanner, requested: str | None) -> str:
    """The card a repeated scan runs on, for the two starters below. A scanner
    may answer None ("cannot be derived", Scanner.resolve_interface); a session
    that scans no named card cannot start, so that is no card found."""
    resolved = scanner.resolve_interface(requested)
    if resolved is None:
        raise NoInterfaceFound()
    return resolved


def build_autoscan_turn(service: "ScanService", interface: str | None = None):
    """The auto-scan turn factory: resolves `interface` once, then returns
    `(resolved, run_turn)` - the concrete interface name that will be
    scanned every turn, and the turn function itself.

    Resolving here, synchronously, before any session exists, is what lets
    `AutoScanController.start` refuse a request that could never succeed - no
    interface at all, or several with none chosen - as `AutoScanRejected`
    with the same sentence `/api/scan` would show for the identical
    ambiguity (`messages.describe`), rather than failing turn 1 five minutes
    into a session that has already started. It is the same resolution
    `Scanner.scan()` performs on every call; doing it once here just means
    every turn scans the interface this session actually committed to; a
    name that stops existing (unplugged mid-session) surfaces at that later
    turn as `UnknownInterface`, itself structural.

    `run_turn` is where a scanner failure becomes a scheduler outcome - and
    the only reason `glimta.web.autoscan` can stay clear of this module. The
    scheduler is handed this closure and never sees an exception:

    - `ScanInProgress` -> SKIPPED. A manual `/api/scan` holds `ScanService`'s
      lock; this turn steps aside, and the next one is already coming.
    - a TRANSIENT `ScannerError` (`_TRANSIENT_SCANNER_ERRORS`) -> SKIPPED,
      counted toward MAX_CONSECUTIVE_FAILURES.
    - any other `ScannerError` -> ABORT immediately. That covers
      `AmbiguousInterface`, `UnknownInterface`, a missing `iw`/helper, and
      `ScanNotAuthorised` regardless of `refused_by` - a refusal straight
      from iw or sudo is exactly as unfixable by retrying as a cancelled
      polkit prompt is.

    Both outcomes carry `messages.describe(exc)` - the same sentence
    `/api/scan` would show for the identical failure - as the reason, not
    the exception's class name: this is what a human reads in the panel, in
    `skipped_turns` and in `abort_reason`, not a developer's view of it.

    The scan file is written only on success, at `scan_<scan_index>` - the
    session keeps the numbering contiguous across skips.
    """
    try:
        resolved = _card_to_scan(service.scanner, interface)
    except ScannerError as exc:
        raise AutoScanRejected(messages.describe_for_web(exc)) from exc

    def run_turn(scan_index: int, session_dir: Path, formats: list[str], wait) -> TurnResult:
        # `wait` is the session's stop Event's wait (AutoScanSession passes
        # it to every turn): a stop during a retry delay ends the retrying
        # at once.
        try:
            result = scan_with_retries(
                lambda: service.scan(resolved),
                transient_errors=AUTOSCAN_RETRY_ERRORS,
                retry_delay_s=AUTOSCAN_RETRY_DELAY_S,
                budget_s=AUTOSCAN_RETRY_BUDGET_S,
                give_up_on_stop=True,
                index=scan_index,
                wait=wait,
            )
        except ScanInProgress as exc:
            # Not a ScannerError - its own message is already the clean,
            # translated api.scan_in_progress sentence with no raw command in
            # it, but that sentence tells a single-scan user to wait for a
            # button that does not exist here. Its own panel-only wording.
            return TurnResult(
                TurnOutcome.SKIPPED, str(exc), panel_reason=t("autoscan_error.scan_in_progress"),
                code=classify(exc),
            )
        except ScannerError as exc:
            transient = isinstance(exc, _TRANSIENT_SCANNER_ERRORS)
            outcome = TurnOutcome.SKIPPED if transient else TurnOutcome.ABORT
            return TurnResult(
                outcome,
                messages.describe(exc),
                exc.exit_code,
                panel_reason=messages.describe_for_panel(exc, transient=transient),
                code=classify(exc),
            )
        write_scan(session_dir, scan_index, result, formats)
        return TurnResult(TurnOutcome.RECORDED)

    return resolved, run_turn


def _ambiguity_marker(exc: BaseException) -> dict:
    """``{"ambiguous_interface": True}`` when ``exc`` is - or was raised from -
    an interface ambiguity, else ``{}``.

    The page shows its own "pick a card above" line for that case
    instead of the CLI sentence (``error.ambiguous_interface`` says
    ``--interface``, which is right on a terminal and wrong in a browser).
    Matching the sentence would tie the page to one locale's wording, so
    the fact travels as data. The three ``*Rejected`` wrappers raise
    ``from exc``, which is why ``__cause__`` is consulted: the wrapper
    carries only the sentence, the cause still knows what it was.
    """
    ambiguous = (AmbiguousInterface, AmbiguousLinkInterface)
    if isinstance(exc, ambiguous) or isinstance(exc.__cause__, ambiguous):
        return {"ambiguous_interface": True}
    return {}


def build_snapshot_scan(service: "ScanService", interface: str | None = None):
    """The snapshot scan factory: resolves `interface` once, then returns
    `(resolved, scan)` - same shape as `build_autoscan_turn`'s `(resolved,
    run_turn)`, but `scan` is a bare zero-argument callable with no retry or
    abort policy of its own. SnapshotSession
    (glimta/web/snapshot_runner.py) owns that decision entirely - `run_turn`
    is NOT shared between the two features (their failure policies
    differ), even though `service.scan()` is.

    Resolution failure is rejected here, before ownership or a directory is
    touched, same reasoning as `build_autoscan_turn`: a request that could
    never succeed is a client problem (400), not a scan problem (503).
    """
    try:
        resolved = _card_to_scan(service.scanner, interface)
    except ScannerError as exc:
        raise SnapshotRejected(messages.describe_for_web(exc)) from exc

    def scan() -> ScanResult:
        return service.scan(resolved)

    return resolved, scan


def _duration_s(started_at: str | None, ended_at: str | None) -> float | None:
    """Seconds between two of the walk-test layer's ISO 8601 timestamps, or
    None when either is missing - an area still running has no ended_at.
    This is the AREA's wall-clock span from its own meta (start to end of
    closing); walktest_report's connection.duration_s is the span the
    numbers are computed over - the samples' own, inclusive: N samples
    last N intervals."""
    if not started_at or not ended_at:
        return None
    try:
        span = datetime.fromisoformat(ended_at) - datetime.fromisoformat(started_at)
    except (TypeError, ValueError):
        # area-meta.json checks no timestamp's form: one edited by hand
        # is an unknown duration, not a 500 for the whole walk-test.
        return None
    return round(span.total_seconds(), 1)


def _freshness_of(result: ScanResult) -> str:
    """How old a scan is as a whole, one word (scan_age.freshness)."""
    return scan_age.freshness(result.networks, source_kind(result.source))


def _closing_snapshot_aps(
    root: Path, site_id: str, area_id: str, snapshot_id: str
) -> tuple[list | None, str | None, list[str]]:
    """The AP table of the closing snapshot a capture_mode="snapshot" area
    took - the snapshot side's own ``snapshot_aps``, so this row and
    the Snapshots screen agree - or ``(None, reason)`` when the
    snapshot is gone (deleted from the Snapshots screen since - the
    walk-test keeps no copy, by decision), unreadable, or has no
    computable detection rate (the same reason the Snapshots screen
    excludes it for). ``root`` is the sites root the walk-test directory
    sits under - the snapshot lives under the same root. Third, how old each
    scan the table counts is (scan_age.freshness); empty without a table."""
    snapshot_dir = root / site_id / AREAS_DIRNAME / area_id / SNAPSHOTS_DIRNAME / snapshot_id
    # The problem is a CODE the page words (snapshot_missing, or one of
    # snapshot_report.EXCLUDED_CODES) - never the exception's text or the
    # path, which go to the log. `scans.reason` used to be read here after
    # SnapshotUnreadable had lost that field (2906121): a 500 for a walk-test
    # whose closing snapshot had one bad scan file, until this was measured.
    if not snapshot_dir.is_dir():
        return None, "snapshot_missing", []
    try:
        meta = read_snapshot_meta(snapshot_dir)
    except BrokenSnapshotMeta as exc:
        log.warning("closing snapshot %s broken: %s", own_name(snapshot_id), exc.code)
        return None, exc.code, []
    if meta.status == "running":
        # Left "running" by a crash: not a complete measurement. (The
        # walk-test that owns it has ended, so it cannot be the live one.)
        return None, "interrupted", []
    scans = read_snapshot_scans(snapshot_dir, meta.warmup_scans, meta.scan_count)
    if isinstance(scans, SnapshotUnreadable):
        log.warning("closing snapshot %s excluded: %s in %s", own_name(snapshot_id), scans.code, scans.file)
        return None, scans.code, []
    aps = snapshot_aps(scans, snapshot_id)
    if isinstance(aps, Uncomputable):
        return None, aps.reason, []
    # The first scan is the reference frame, and no part of the count.
    return aps, None, [_freshness_of(scan) for scan in scans[1:]]


def _closing_scan_networks(area_dir: Path) -> tuple[list | None, str | None, list[str]]:
    """``scan_00.json``'s networks, or ``(None, reason)`` when the file is
    absent (no closing scan - by mode, or it failed) or unreadable. Read
    the same way the snapshot side reads its scans (``read_record``). Third,
    how old that scan is, as _closing_snapshot_aps gives it."""
    path = area_dir / "scan_00.json"
    if not path.is_file():
        return None, None, []
    # The problem is a code from the snapshot side's own vocabulary
    # (snapshot_report.EXCLUDED_CODES), worded by the page; the exception's
    # text goes to the log - it used to be the response (str(exc), path and all).
    try:
        result = read_record(jsontext.loads(path.read_text(encoding="utf-8"))).result
        return result.networks, None, [_freshness_of(result)]
    except OSError as exc:
        log.warning("closing scan %s unreadable: %s", path.name, kind_of(exc))
        return None, "file_unreadable", []
    except (UnsupportedSchemaVersion, SchemaFromNewerGlimta) as exc:
        log.warning("closing scan %s: %s", path.name, kind_of(exc))
        return None, "schema_unsupported", []
    except ScanRecordError as exc:
        log.warning("closing scan %s: %s", path.name, kind_of(exc))
        return None, "record_invalid", []
    except ValueError as exc:  # not JSON, or not UTF-8
        log.warning("closing scan %s not valid JSON: %s", path.name, kind_of(exc))
        return None, "file_not_json", []


def build_walktest_sample_factory(service: "ScanService", interface: str | None = None):
    """The walk-test `link_factory`: resolves the LINK interface once, then
    returns `(resolved, sample)` - `WalkTestController.start()`'s own
    `link_factory(requested) -> (resolved, sample)` contract
    (glimta/web/walktest_runner.py).

    Resolves via `resolve_link_interface`, not `resolve_interface` - a
    walk-test samples the CONNECTION (`iw link` + `station dump`), not a
    scan, so the same interface `/api/link` would pick is the right one
    here, including its "one candidate, connected or not" rule (see
    `glimta.core.scanner.selection.select_link_interface`). `None` back from
    that call means "several adapters, none connected" - not an error
    `iw` would raise, but nothing a walk-test can sample from without a
    guess, so it is rejected here rather than started against nothing.

    Same "refuse before touching anything" shape as `build_snapshot_scan`:
    a `ScannerError` (ambiguous, unknown, no hardware) becomes
    `WalkTestRejected` - a client problem (400), never a 503 - before the
    activity flag or a directory exists.
    """
    try:
        resolved = service.scanner.resolve_link_interface(interface)
    except ScannerError as exc:
        raise WalkTestRejected(messages.describe_for_web(exc)) from exc
    if resolved is None:
        raise WalkTestRejected(
            "no connected interface to sample - choose one explicitly"
        )

    # The scans of the card it samples: one on another card leaves this
    # connection alone. Temporary: an override in another package that does
    # not take the card yet is asked without it, and then tells of any card.
    # The second branch goes when every scanner takes the argument.
    if _tells_scans_per_card(service.scanner):
        def scan_window():
            return service.scanner.scan_window(resolved)
    else:
        # Optional: a scanner without the member cannot tell, and marks nothing.
        scan_window = getattr(service.scanner, "scan_window", lambda: None)

    def sample() -> WalkSample:
        # The card was resolved once, above; every tick reads only that card.
        # scanner.link() would list and re-resolve on each call, and a second
        # card busy in that listing stalled the sampler (observed 2026-09-30).
        began = time.monotonic()
        # Asked before and after: a scan can end during the reading and
        # another begin, and only the last one is told.
        before = scan_window()
        link = service.scanner.read_link(resolved)
        stations = service.scanner.stations(resolved)
        after = scan_window()
        ended = time.monotonic()
        taken = build_walk_sample(link, stations)
        if any(_overlaps(window, began, ended) for window in (before, after)):
            taken = replace(taken, during_scan=True)
        return taken

    return resolved, sample


def _tells_scans_per_card(scanner: Scanner) -> bool:
    """Whether scanner.scan_window() can be asked about one card. Read from
    its signature, not tried: a TypeError from inside it would look the same."""
    scan_window = getattr(scanner, "scan_window", None)
    if scan_window is None:
        return False
    try:
        inspect.signature(scan_window).bind("card")
    except (TypeError, ValueError):
        return False
    return True


def _overlaps(window: tuple[float, float | None] | None, began: float, ended: float) -> bool:
    """Whether a scan window (Scanner.scan_window) shares a moment with a
    reading. None - the scanner cannot tell, or has not scanned - does not."""
    if window is None:
        return False
    start, end = window
    return start <= ended and (end is None or end >= began)


#: How long /api/capabilities reuses the permanent-grant answer (the scanner's
#: permission flow; for the Linux scanners pkcheck).
CAPABILITY_AUTH_CACHE_S = 30.0


def _has_records() -> bool:
    """Whether anything recorded exists that "fetch a past scan" could
    return: a scan file in the recordings (a session's scan, a manual or
    imported record), a snapshot's scan or a walk-test's samples. Stops at
    the first one found; a missing directory is simply nothing recorded. A
    record from a package is no such scan: nothing there can fetch it."""
    for top, wanted in ((scans_root(), _is_recorded_scan), (sites_root(), _is_site_record)):
        for dirpath, dirnames, filenames in os.walk(top):
            if top == scans_root() and Path(dirpath) == top / IMPORTED_DIRNAME:
                dirnames.clear()  # the folders in it are packages' (package_store)
            if any(wanted(name) for name in filenames):
                return True
    return False


def _is_recorded_scan(name: str) -> bool:
    return name.endswith(".json") and name != SESSION_META_NAME


def _is_site_record(name: str) -> bool:
    return (name.startswith("scan_") and name.endswith(".json")) or name == SAMPLES_NAME


def create_app(
    scanner: Scanner,
    interface: str | None = None,
    link_interface: str | None = None,
    license: LicenseChecker | None = None,
    license_service: LicenseService | None = None,
    host: str | None = None,
) -> FastAPI:
    """`interface` selects the SCAN interface only.

    The connected-network view resolves its own: it follows whichever interface
    is associated, so scanning on a USB adapter while the panel reads the
    onboard card is the normal arrangement rather than a conflict.

    The tier comes from a LicenseService (glimta.web.license_service). With
    no `license`, it is the activation on this machine (source "activation"),
    read from the stored state and following every activation, refresh and
    deactivation without a restart. A `license` checker is a developer
    override (source "dev_override"): glimta.web.serve passes one for
    --edition / GLIMTA_EDITION, tests pass their own, and the service then
    makes no network call at all. `license_service` replaces the whole
    service (tests). `app.state.license` is always the checker in force.

    Every request must be addressed to this machine (glimta.web.host_check);
    `host` is the address the server was told to listen on, answered as well
    when it is not one of the local names. A state-changing request another
    website made is refused (glimta.web.cross_site). Hedy, the licence, the
    scan authorisation and every deletion are refused to a peer that is not
    this computer (glimta.web.local_only).
    """
    require_own_dirs()  # a script can serve this without the `glimta` command

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        # Guarantee the default site exists before any request can reach a
        # snapshot endpoint: a user must not have to create a site of their
        # own first. Idempotent (ensure_default_site's own contract), so this
        # costs nothing on every subsequent server start once the directory
        # already exists. On shutdown, stop any running auto-scan or
        # snapshot thread and join it - TestClient's context manager fires
        # this, so a test that starts a session and leaves the `with` block
        # cleans up here. Not @app.on_event("shutdown"), which is deprecated.
        # First the modes of the folders and files that are there
        # (securefile.close_existing; it logs what it could not do).
        securefile.close_existing()
        ensure_default_site()
        # A refresh in the background when this machine is activated; never
        # waited for here (glimta.web.license_service).
        _app.state.license_service.start()
        # A Hedy series left "measuring" by a stopped server: what it
        # collected is kept as result_ready, not sent (glimta.web.hedy_service).
        _app.state.hedy.recover()
        try:
            yield
            _app.state.license_service.shutdown()
            # Before the auto-scan stops: a Hedy series ending now is kept, not sent.
            _app.state.hedy.shutdown()
            _app.state.autoscan.shutdown()
            _app.state.snapshot.shutdown()
            # Same for a walk-test: without this its daemon thread outlives the
            # lifespan (in tests: into the next test; on a real server: killed
            # with the process, its record left saying "running" as if it had
            # crashed). stop() ends it as "aborted", the unfinished area's
            # directory discarded, the finished ones kept.
            _app.state.walktest.shutdown()
        finally:
            # Last, and whatever the lines above did: a listener that was
            # told an activity began is told that it is over.
            _app.state.scan_activity.close()

    app = FastAPI(
        title="Glimta",
        description="Simple, honest WiFi scanning and analysis for Linux.",
        version=version(),
        lifespan=_lifespan,
        # No interactive documentation pages: they load their script from
        # another host, and nothing here uses them. /openapi.json stays -
        # serve.running_glimta knows a running Glimta by it.
        docs_url=None,
        redoc_url=None,
    )
    # One history shared by both services: /api/link writes the samples,
    # /api/scan writes the scan marks onto the same timeline.
    history = RssiHistory()
    service = ScanService(scanner, interface, history)
    link_service = LinkService(scanner, link_interface, history, scan_service=service)
    app.state.service = service
    app.state.link_service = link_service
    app.state.history = history
    app.state.license_service = license_service or LicenseService(override=license)
    app.state.license = CurrentLicense(app.state.license_service)
    license_api.install(app, app.state.license_service)
    # The first page served spins the logo once (render_page's header_intro).
    app.state.first_page = FirstPage()
    # Added last runs first: the Host check, then the cross-site one, then
    # the size of the body (glimta.web.request_body), then the local-only one
    # (account, Hedy and deletion only from this computer -
    # glimta.web.local_only).
    app.add_middleware(LocalOnlyActions)
    app.add_middleware(RequestBodies)
    app.add_middleware(SameOriginWrites)
    app.add_middleware(LocalHostOnly, extra_host=host)
    # Around all of them: a refusal carries the headers as well.
    app.add_middleware(AnswerHeaders)
    app.add_exception_handler(Exception, server_error)
    # Shared "who is scanning right now" flag: one scan activity at a time.
    # Auto-scan, snapshot and walk-test controllers all acquire this same
    # instance.
    app.state.scan_activity = ScanActivity()
    listener = getattr(scanner, "activity_listener", None)
    if listener is not None:
        app.state.scan_activity.add_listener(listener)
    # Idle until POST /api/autoscan {"action": "start"}: no thread is spawned
    # here, so building an app - which every web test does - stays free. A
    # factory, not a single closure: which interface a session scans is
    # chosen at start time (per session), not fixed for the app's lifetime.
    app.state.autoscan = AutoScanController(
        lambda interface: build_autoscan_turn(service, interface=interface),
        activity=app.state.scan_activity,
    )
    # Same pattern as autoscan, same shared activity flag - only one of the
    # two can ever be running. scan_factory uses build_snapshot_scan, not
    # build_autoscan_turn - the two do not share a retry/abort policy.
    # transient_errors extends snapshot_runner's own default with
    # ScanInProgress (a manual scan stays outside the shared ownership
    # flag) - snapshot_runner.py cannot name that class itself (it lives
    # here, in app.py, and snapshot_runner.py never imports this module -
    # see its own docstring), so this is where the two sets are joined.
    def _read_connection(interface: str | None) -> ConnectionSnapshot:
        # The snapshot's connection state - injected because
        # snapshot_runner.py cannot import LinkService (this module) without
        # a circular import, same reason transient_errors is joined here
        # rather than in that module. `interface` is the snapshot's own
        # RESOLVED scan interface (glimta/web/snapshot_runner.py's
        # _safe_connection), not left to LinkService's own auto-pick - this
        # machine has TWO wireless cards, and auto-pick would silently name
        # whichever one happens to be connected, which need not be the one
        # the snapshot actually scanned on. Ambiguity (more than one
        # connected interface, only possible when `interface` is None)
        # already collapses to Link(connected=False) inside
        # LinkService.link() itself - nothing extra to handle here.
        link, _ambiguity = link_service.link(interface)
        return connection_record(link)

    app.state.snapshot = SnapshotController(
        scan_factory=lambda interface: build_snapshot_scan(service, interface=interface),
        activity=app.state.scan_activity,
        transient_errors=TRANSIENT_SCAN_ERRORS + (ScanInProgress,),
        connection_reader=_read_connection,
        platform=lambda: service.scanner.platform,
    )
    # Same shared activity flag as autoscan/snapshot - WalkTestController.
    # start() acquires "walktest" through it, so a running autoscan/snapshot,
    # or a walk-test already running, both refuse the same way
    # (WalkTestBusy, 409).
    app.state.walktest = WalkTestController(
        link_factory=lambda interface: build_walktest_sample_factory(service, interface=interface),
        scan_factory=lambda resolved: (lambda: service.scan(resolved)),
        activity=app.state.scan_activity,
        # Same extension as the SnapshotController above, for the closing
        # snapshot's retry policy: a manual /api/scan overlapping one
        # of its turns is recoverable, not a reason to abandon the snapshot.
        transient_errors=TRANSIENT_SCAN_ERRORS + (ScanInProgress,),
        # The closing snapshot of a capture_mode="snapshot" walk-test records
        # connection_start/_end through THE SAME reader as a direct snapshot.
        connection_reader=_read_connection,
        block_behind=lambda exc, card: block_behind(service.scanner, exc, card),
        platform=lambda: service.scanner.platform,
    )
    # Holds view-only uploads. Lives for the process; nothing to
    # clean up on shutdown - it is in memory and TTL-swept on read.
    app.state.uploads = UploadedBytesSource()
    app.state.kept_package = KeptPackage()
    #: One opened file is read at a time: a large one takes hundreds of
    #: megabytes while it is read.
    reading_a_file = threading.Lock()

    def _history_registry() -> SourceRegistry:
        # Built per request: scans_root() is derived from the environment on
        # every call, and only the uploads source has to persist.
        return SourceRegistry(
            [LocalFilesystemSource(scans_root()), PackageStore(), app.state.uploads]
        )

    def _of_delivery(ref: str, result: ScanResult) -> bool:
        """Whether the times of this recorded scan are of its delivery
        (scan_age.is_delivery). Asked only of what came from outside, never
        of what was measured here (local:, manual:)."""
        scan_ref = ScanRef.parse(ref)
        if scan_ref.scheme not in ("imported", "upload", "package"):
            return False
        basis, (item, _, _number) = None, scan_ref.rest.rpartition("/")
        try:
            if scan_ref.scheme == "package":
                basis = PackageStore().record(ScanRef("package", item)).item.last_heard_basis
            elif scan_ref.scheme == "upload" and item:
                package, place = app.state.uploads.package(ScanRef("upload", item))
                basis = package.items[place].item.last_heard_basis
        except (HistoryError, BrokenPackagedRecord):
            pass  # the scan itself was read: judged without what the record says
        return scan_age.is_delivery(result.networks, source_kind(result.source), basis)

    def _scanner_failure(exc: ScannerError, sentence: str, blocked: str | None = None) -> JSONResponse:
        # The scan could not run: the server is up but cannot serve. exit_code is
        # carried through so the client can tell an interface problem (2) from a
        # scan problem (3).
        # `detail` is the raw diagnostic - the command that ran and what iw
        # said - for the page's dim line under the sentence; absent when the
        # failure has no command behind it.
        # `blocked` names a known block outside the application, for the page
        # to tell when it is gone; absent for every other failure.
        diagnostic = messages.diagnostic_for_web(exc)
        return JSONResponse(
            status_code=503,
            content={
                # The web's wording: the CLI's `describe` may name a
                # flag or open with the command; a browser has the menu
                # instead, and the command goes to `detail`.
                "error": sentence,
                "exit_code": exc.exit_code,
                **({"detail": diagnostic} if diagnostic is not None else {}),
                **({"blocked": blocked} if blocked is not None else {}),
                **_ambiguity_marker(exc),
            },
        )

    @app.exception_handler(ScannerError)
    def _on_scanner_error(request: Request, exc: ScannerError) -> JSONResponse:
        return _scanner_failure(exc, messages.describe_for_web(exc), _named_block(exc))

    @app.exception_handler(ScanInProgress)
    def _on_scan_in_progress(request: Request, exc: ScanInProgress) -> JSONResponse:
        # elapsed_s is what separates "still scanning" from "waiting for a
        # person": the page says so past a threshold rather than repeating the
        # same sentence for two minutes.
        return JSONResponse(
            status_code=409,
            content={"error": str(exc), "busy": True, "elapsed_s": exc.elapsed_s},
        )

    @app.exception_handler(NothingToExport)
    def _on_nothing_to_export(request: Request, exc: NothingToExport) -> JSONResponse:
        return JSONResponse(status_code=404, content={"error": str(exc)})

    @app.exception_handler(NothingToSend)
    def _on_nothing_to_send(request: Request, exc: NothingToSend) -> JSONResponse:
        # Two keys and no more. An error body leaves the machine like any other
        # body, and the point of this endpoint is that everything it can emit has
        # been looked at - so its failure case is a closed list too, pinned by a
        # test. `scanned` is the fact; the sentence is the locale's business.
        return JSONResponse(
            status_code=404,
            content={"error": t("api.nothing_to_send"), "scanned": False},
        )

    @app.exception_handler(AutoScanBusy)
    def _on_autoscan_busy(request: Request, exc: AutoScanBusy) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"error": t("api.autoscan_busy"), "session_id": exc.session_id},
        )

    @app.exception_handler(AutoScanRejected)
    def _on_autoscan_rejected(request: Request, exc: AutoScanRejected) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={
                "error": t("api.autoscan_rejected"),
                "problem": exc.problem,
                **_ambiguity_marker(exc),
            },
        )

    @app.exception_handler(StorageFailed)
    def _on_storage_failed(request: Request, exc: StorageFailed) -> JSONResponse:
        # A run could not start because its directory or first record could
        # not be written. 503, the same code a scan pkexec refused gets: the
        # server is up but could not do this. The code is one of
        # run_errors.RUN_ERROR_CODES; the page words it. Never the path.
        return JSONResponse(
            status_code=503,
            content={"error": t("api.storage_failed"), "code": exc.code},
        )

    @app.exception_handler(SnapshotBusy)
    def _on_snapshot_busy(request: Request, exc: SnapshotBusy) -> JSONResponse:
        # Same status code as AutoScanBusy - same class of conflict, just a
        # different (possibly non-snapshot) owner.
        return JSONResponse(
            status_code=409,
            content={"error": t("api.snapshot_busy"), "owner": exc.owner},
        )

    @app.exception_handler(UnknownArea)
    def _on_unknown_area(request: Request, exc: UnknownArea) -> JSONResponse:
        # 404, not 409: this is not a conflict over who holds something, the
        # named area simply does not exist.
        return JSONResponse(
            status_code=404,
            content={"error": t("api.unknown_area"), "area_id": exc.area_id},
        )

    @app.exception_handler(SnapshotRejected)
    def _on_snapshot_rejected(request: Request, exc: SnapshotRejected) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={
                "error": t("api.snapshot_rejected"),
                "problem": exc.problem,
                **_ambiguity_marker(exc),
            },
        )

    @app.exception_handler(WalkTestBusy)
    def _on_walktest_busy(request: Request, exc: WalkTestBusy) -> JSONResponse:
        # Same shape as _on_snapshot_busy - covers BOTH conflict rules at
        # once: another activity (autoscan/snapshot) holding the flag, and a
        # walk-test already running, are the same ScanActivity refusal with
        # a different owner value ("autoscan"/"snapshot" vs "walktest").
        return JSONResponse(
            status_code=409,
            content={"error": t("api.walktest_busy"), "owner": exc.owner},
        )

    @app.exception_handler(WalkTestRejected)
    def _on_walktest_rejected(request: Request, exc: WalkTestRejected) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={
                "error": t("api.walktest_rejected"),
                "problem": exc.problem,
                **_ambiguity_marker(exc),
            },
        )

    @app.exception_handler(UnknownWalktestArea)
    def _on_unknown_walktest_area(request: Request, exc: UnknownWalktestArea) -> JSONResponse:
        # 400, not 404 like _on_unknown_area: this is a POST /api/walktests/run
        # REQUEST naming areas that do not exist under the given site, caught
        # before the controller is ever touched - "invalid area" alone is not
        # enough, so area_ids names every offender.
        return JSONResponse(
            status_code=400,
            content={"error": t("api.unknown_walktest_area"), "area_ids": exc.area_ids},
        )

    @app.exception_handler(WalktestNotRunning)
    def _on_walktest_not_running(request: Request, exc: WalktestNotRunning) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"error": t("api.walktest_not_running")},
        )

    @app.exception_handler(WalkTestPhaseMismatch)
    def _on_walktest_phase_mismatch(request: Request, exc: WalkTestPhaseMismatch) -> JSONResponse:
        # 409 like WalktestNotRunning - the same "nothing to act on right
        # now" conflict, one level finer: there IS a walk-test, it is just
        # not between two areas. `phase` names where it actually is.
        return JSONResponse(
            status_code=409,
            content={"error": t("api.walktest_wrong_phase"), "phase": exc.phase},
        )

    @app.exception_handler(UnknownWalktest)
    def _on_unknown_walktest(request: Request, exc: UnknownWalktest) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={"error": t("api.unknown_walktest"), "walktest_id": exc.walktest_id},
        )

    @app.exception_handler(WalktestActive)
    def _on_walktest_active(request: Request, exc: WalktestActive) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"error": t("api.walktest_active"), "walktest_id": exc.walktest_id},
        )

    @app.exception_handler(BrokenWalktestMeta)
    def _on_broken_walktest_meta(request: Request, exc: BrokenWalktestMeta) -> JSONResponse:
        # GET /api/walktests/<walktest_id>: the run does not exist, or its
        # walktest-meta.json is unreadable - both read as "not found" to a
        # client, same rule _on_unknown_area/_on_unknown_site already use.
        log.warning("walk-test record broken: %s", kind_of(exc))
        return JSONResponse(
            status_code=404,
            content={"error": t("api.unknown_walktest"), "code": exc.code},
        )

    @app.exception_handler(BrokenWalktestAreaMeta)
    def _on_broken_walktest_area_meta(request: Request, exc: BrokenWalktestAreaMeta) -> JSONResponse:
        # Same reasoning as _on_broken_walktest_meta, one level down - an
        # area readable_area_ids() said was safe but whose area-meta.json
        # turns out corrupt (not the aborted-directory case, which never
        # reaches this far - see readable_area_ids's own contract).
        log.warning("walk-test record broken: %s", kind_of(exc))
        return JSONResponse(
            status_code=404,
            content={"error": t("api.unknown_walktest"), "code": exc.code},
        )

    @app.exception_handler(AreaNameRejected)
    def _on_area_name_rejected(request: Request, exc: AreaNameRejected) -> JSONResponse:
        # Literal t(...) calls, not t(a_variable) - tests/test_i18n.py finds
        # keys by scanning for literal strings passed to t(), and a key
        # reached only through a variable would read as unused.
        message = t("api.area_name_invalid") if exc.problem == "invalid" else t("api.area_name_too_long")
        return JSONResponse(
            status_code=400,
            content={"error": message, "problem": exc.problem},
        )

    @app.exception_handler(AreaNameTaken)
    def _on_area_name_taken(request: Request, exc: AreaNameTaken) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"error": t("api.area_name_taken"), "area_id": exc.area_id},
        )

    @app.exception_handler(UnknownSite)
    def _on_unknown_site(request: Request, exc: UnknownSite) -> JSONResponse:
        # Same shape as _on_unknown_area: 404, not 409 - the named site
        # simply does not exist, no conflict over who holds anything.
        return JSONResponse(
            status_code=404,
            content={"error": t("api.unknown_site"), "site_id": exc.site_id},
        )

    @app.exception_handler(SiteRejected)
    def _on_site_rejected(request: Request, exc: SiteRejected) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"error": t("api.site_rejected"), "problem": exc.problem},
        )

    @app.exception_handler(SiteNameRejected)
    def _on_site_name_rejected(request: Request, exc: SiteNameRejected) -> JSONResponse:
        # Literal t(...) calls - same reasoning as _on_area_name_rejected.
        message = t("api.site_name_invalid") if exc.problem == "invalid" else t("api.site_name_too_long")
        return JSONResponse(
            status_code=400,
            content={"error": message, "problem": exc.problem},
        )

    @app.exception_handler(SiteNameTaken)
    def _on_site_name_taken(request: Request, exc: SiteNameTaken) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"error": t("api.site_name_taken"), "site_id": exc.site_id},
        )

    @app.exception_handler(DefaultSiteProtected)
    def _on_default_site_protected(request: Request, exc: DefaultSiteProtected) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"error": t("api.default_site_protected")},
        )

    def _on_bad_history_ref(request: Request, exc: Exception) -> JSONResponse:
        # A malformed ref, or one that resolves outside the scans root.
        log.warning("history ref rejected: %s", kind_of(exc))
        return JSONResponse(
            status_code=400,
            content={"error": t("api.history_ref_invalid")},
        )

    app.add_exception_handler(InvalidScanRef, _on_bad_history_ref)
    app.add_exception_handler(InvalidScanPath, _on_bad_history_ref)

    @app.exception_handler(ScanNotFound)
    def _on_scan_not_found(request: Request, exc: ScanNotFound) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={"error": t("api.history_not_found"), "ref": exc.ref},
        )

    @app.exception_handler(PackageRefused)
    def _on_package_refused(request: Request, exc: PackageRefused) -> JSONResponse:
        # 409 while the record is still being written - later it may work -
        # and 400 for a record no package can be made of.
        log.warning("no package: %s", exc.code)
        of_snapshot = request.url.path == _SNAPSHOT_PACKAGE_PATH
        sentences = _SNAPSHOT_PACKAGE_REFUSALS if of_snapshot else _SESSION_PACKAGE_REFUSALS
        return JSONResponse(
            status_code=409 if exc.code == PACKAGE_RUNNING else 400,
            content={"error": t(sentences.get(exc.code, "web.record_unknown")), "code": exc.code},
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(ImportRejected)
    def _on_import_rejected(request: Request, exc: ImportRejected) -> JSONResponse:
        # The reason is looked up here, in the page's language; t(exc.key)
        # rather than literal t("...") calls, so IMPORT_REJECTION_KEYS is what
        # tests/test_i18n.py reads to know these keys are used.
        reason = t(exc.key, **exc.params) if exc.key else exc.text
        return JSONResponse(
            status_code=400,
            content={"error": t("api.import_rejected"), "reason": reason},
        )

    @app.exception_handler(PackageNotStored)
    def _on_package_not_stored(request: Request, exc: PackageNotStored) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": t(exc.key), "reason": None, "code": "package_masked"})

    @app.exception_handler(PackageStoreFull)
    def _on_package_store_full(request: Request, exc: PackageStoreFull) -> JSONResponse:
        # 409: the same file is taken once a record was removed.
        return JSONResponse(
            status_code=409,
            content={"error": t("web.package_store_full"), "reason": None, "code": "package_store_full"},
        )

    @app.exception_handler(BrokenPackagedRecord)
    def _on_broken_packaged_record(request: Request, exc: BrokenPackagedRecord) -> JSONResponse:
        log.warning("package record %s broken: %s", exc.record_id, exc.code)
        return JSONResponse(status_code=400, content={"error": t(_SESSION_PACKAGE_REFUSALS[exc.code]), "code": exc.code})

    @app.exception_handler(PackageUnreadable)
    def _on_package_unreadable(request: Request, exc: PackageUnreadable) -> JSONResponse:
        log.warning("package not opened: %s", exc.code)
        return JSONResponse(
            status_code=400,
            content={"error": t(_OPEN_PACKAGE_REFUSALS[exc.code]),
                     "reason": t("api.import_not_json") if exc.code in _NO_PACKAGE else None, "code": exc.code},
        )

    @app.exception_handler(ScanRecordError)
    def _on_bad_scan_record(request: Request, exc: ScanRecordError) -> JSONResponse:
        # The ref pointed at something, but it is not a readable scan record:
        # corrupt, wrong schema version, or not a Glimta scan at all.
        log.warning("history record rejected: %s", kind_of(exc))
        return JSONResponse(
            status_code=400,
            content={"error": t("api.history_record_invalid")},
        )

    @app.exception_handler(SnapshotChanged)
    def _on_snapshot_changed(request: Request, exc: SnapshotChanged) -> JSONResponse:
        # Not an error in the data: the client is simply behind. It says so
        # rather than handing over a file that does not match the page.
        return JSONResponse(
            status_code=409,
            content={
                "error": str(exc),
                "scanned_at": service.last_result.scanned_at
                if service.last_result
                else None,
            },
        )

    @app.get("/api/scan")
    def api_scan(interface: str | None = None, on_open: bool = False):
        """A fresh scan on every call. In mock mode the fixture is re-read.

        `interface` overrides the one chosen at startup - it is what the
        selector on the page sends. It never affects the link view.

        If an auto-scan session is running, this manual scan is also saved
        under `manual/` in that session's formats - it does not enter the
        session and does not count toward the 24.

        `on_open=1` is what the page sends when it OPENS (not the Rescan
        button): while an auto-scan session is running it does not scan at
        all - the session owns the radio, and a scan here would collide with
        its next turn (measured 2026-09-25: a skipped turn, plus a manual
        record nobody asked for). It answers with the server's last result,
        which the session's own turns keep current; 202 with a sentence
        when the session has not completed a turn yet. Nothing is recorded
        under `manual/` on this path. With no session running, opening the
        page scans as it always did.

        The same holds for a snapshot or a walk-test: either one
        owns the radio as much as a session does, and a walk-test's samples
        would record the scan's dropped association as a real disconnect.
        The last result is answered, or the same 202.
        """
        if on_open and app.state.scan_activity.current is not None:
            last = service.last_result
            if last is None:
                # The sentence names what holds the radio - the Live panel's
                # own busy sentences for a snapshot or a walk-test, which
                # used to be told "Auto-scan is running" (G1b-M).
                activity = app.state.scan_activity.current
                if activity == "snapshot":
                    sentence = t("web.autoscan_busy_snapshot")
                elif activity == "walktest":
                    sentence = t("web.autoscan_busy_walktest")
                else:
                    sentence = t("api.scan_pending_autoscan")
                return JSONResponse(
                    status_code=202,
                    content={"pending": True, "activity": activity, "error": sentence},
                )
            return scan_payload(last)
        # Whether this scan is saved under manual/ is decided by the session
        # state at the moment it was ASKED for, not when it finished: a scan
        # already in flight when a session starts
        # is not a rescan taken during that session, and used to land in
        # manual/ as one nobody asked for (measured 2026-09-26).
        session_active = app.state.autoscan.active
        result = service.scan(interface)
        if session_active:
            try:
                app.state.autoscan.record_manual_if_active(result)
            except OSError as exc:
                # The scan happened; a disk that would not take its copy
                # under manual/ must not turn it into a 500.
                log.warning("a manual scan during an auto-scan session could not be saved: %s", failure(exc))
        return scan_payload(result)

    @app.get("/api/autoscan")
    def api_autoscan_status() -> dict:
        """The auto-scan session state, polled by the page on its own (slower)
        cadence - session data, separate from /api/link's connection data.
        `saved_to` is where a session records, for the panel's "Saved to"
        line."""
        # `activity` mirrors app.state.scan_activity.current, the way GET
        # /api/snapshots does: the Live panel turns Start off and says which
        # activity holds the radio before a click, not with a 409 after it.
        return {
            **app.state.autoscan.status(),
            "saved_to": display_dir(scans_root()),
            "activity": app.state.scan_activity.current,
        }

    @app.post("/api/autoscan")
    def api_autoscan_command(command: AutoScanCommand) -> dict:
        controller = app.state.autoscan
        if command.action == "start":
            # The panel's own pick wins when it sent one; --interface at
            # startup is the fallback for a client that has not (older page,
            # or Start pressed before /api/interfaces loaded) - not silently
            # ignored, just not always available yet.
            interface = (
                command.interface
                if command.interface is not None
                else service.interface
            )
            return controller.start(command.interval_minutes, command.formats, interface)
        if command.action == "stop":
            return controller.stop()
        raise AutoScanRejected(f"unknown action {command.action!r}")

    def _resolve_site_id(site_id: str | None) -> str:
        """``None`` -> DEFAULT_SITE_ID: a client that has never heard of
        sites sends none at all and gets the same site every
        `/api/snapshots*` endpoint has always used - the whole point of
        `ensure_default_site()` at startup. An EXPLICIT site_id that names
        nothing real raises `UnknownSite` here, before any of this
        function's callers touch disk - core's own `list_areas`/
        `list_snapshots` would otherwise just return an empty list for a
        typo'd site_id, which reads as "this site has nothing in it yet"
        rather than "this site does not exist", a different and less
        honest answer."""
        if site_id is None:
            return DEFAULT_SITE_ID
        for entry in list_sites():
            if not entry.get("broken") and entry["site_id"] == site_id:
                return site_id
        raise UnknownSite(site_id)

    def _site_entry(entry: dict) -> dict:
        """One GET /api/sites row, from a glimta.core.snapshots.list_sites()
        entry - the site-list twin of `_area_entry` below, same "broken is
        shown, not hidden" rule."""
        if entry.get("broken"):
            return {"site_id": entry["site_id"], "broken": True, "code": entry["code"]}
        return {
            "site_id": entry["site_id"],
            "broken": False,
            "site_name": entry["site_name"],
            "description": entry["description"],
            "area_count": entry["area_count"],
            "snapshot_count": entry.get("snapshot_count", 0),
            "walktest_count": entry.get("walktest_count", 0),
        }

    @app.get("/api/sites")
    def api_sites_status() -> dict:
        # `default_site_id` rides along so the page never carries a copy of
        # DEFAULT_SITE_ID (glimta/core/snapshots.py) to drift from it: the
        # snapshots picker falls back to it, the Sites page marks it as the
        # one that cannot be deleted. Top-level rather than a flag on every
        # row - one new key, every existing row untouched.
        return {
            "sites": [_site_entry(entry) for entry in list_sites()],
            "default_site_id": DEFAULT_SITE_ID,
        }

    @app.post("/api/sites")
    def api_sites_command(command: SiteCommand) -> dict:
        if command.action == "create_site":
            name = _validate_new_site_name(command.name)
            if len(command.description or "") > MAX_DESCRIPTION_LENGTH:
                raise SiteRejected("the description is too long")
            meta = create_site(name, description=command.description)
            return _site_entry({
                "broken": False,
                "site_id": meta.site_id,
                "site_name": meta.site_name,
                "description": meta.description,
                "area_count": 0,
            })
        if command.action == "delete_site":
            # Same ordering rule as delete_area below: malformed (400)
            # before "not allowed" (400, DefaultSiteProtected) before a
            # real conflict (409) before a real "does not exist" (404,
            # raised by delete_site itself).
            if not command.site_id:
                raise SiteRejected("no site_id given")
            if command.site_id == DEFAULT_SITE_ID:
                raise DefaultSiteProtected()
            # A running snapshot writes into SOME area under SOME site -
            # same reasoning as delete_area's own busy check: pulling any
            # site out from under it risks a half-written file, so this
            # blocks on ANY running snapshot, not only one that happens to
            # belong to the site being deleted. A walk-test writes under its
            # site too (walktests/, and its closing snapshots under areas):
            # the same refusal. An auto-scan writes elsewhere.
            if app.state.scan_activity.current in ("snapshot", "walktest"):
                raise SnapshotBusy(app.state.scan_activity.current)
            delete_site(command.site_id)
            return api_sites_status()
        raise SiteRejected(f"unknown action {command.action!r}")

    @app.post("/api/sites/rename")
    def api_sites_rename(command: SiteRenameCommand) -> dict:
        """Rename a site - display name only, the id stays. The same
        name policy as create (trimmed, usable characters, length) and the
        same global collision rule, minus the site itself."""
        if not command.site_id:
            raise SiteRejected("no site_id given")
        resolved_site = _resolve_site_id(command.site_id)
        name = _validate_new_site_name(command.name, exclude=resolved_site)
        rename_site(resolved_site, name)
        entry = next(e for e in list_sites() if e.get("site_id") == resolved_site)
        return _site_entry(entry)

    @app.post("/api/snapshots/area/rename")
    def api_snapshots_area_rename(command: AreaRenameCommand) -> dict:
        """Rename an area - display name only, the id stays. Same
        policy and within-site collision rule as create, minus itself."""
        if not command.area_id:
            raise SnapshotRejected("no area_id given")
        resolved_site = _resolve_site_id(command.site_id)
        name = _validate_new_area_name(resolved_site, command.name, exclude=command.area_id)
        rename_area(resolved_site, command.area_id, name)
        entry = next(e for e in list_areas(resolved_site) if e.get("area_id") == command.area_id)
        return _area_entry(resolved_site, entry)

    def _area_entry(site_id: str, entry: dict) -> dict:
        """One GET /api/snapshots area row, from a glimta.core.snapshots.
        list_areas() entry - every number straight from that one entry.
        `last_at` used to be computed here from a second list_snapshots()
        pass over the same directory (every meta read twice per request);
        list_areas() now carries it, from the same pass as the counts, so
        the two can never disagree. `unreadable_count` is the snapshots the
        counts leave out because they recorded no json. A broken area.json
        is shown, not hidden - same rule as /api/history's sessions.
        """
        if entry.get("broken"):
            return {"area_id": entry["area_id"], "broken": True, "code": entry["code"]}
        return {
            "area_id": entry["area_id"],
            "broken": False,
            "area_name": entry["area_name"],
            "snapshot_count": entry["snapshot_count"],
            "measurement_count": entry["measurement_count"],
            "unreadable_count": entry["unreadable_count"],
            "interrupted_count": entry["interrupted_count"],
            "last_at": entry["last_at"],
        }

    @app.get("/api/snapshots")
    def api_snapshots_status(site_id: str | None = None) -> dict:
        """The area list plus the constants the "new snapshot" panel needs
        before it can even ask about a running one. `activity` mirrors
        app.state.scan_activity.current directly, so the panel can show
        "busy" without a failed POST first. `site_id` defaults to
        DEFAULT_SITE_ID when not given."""
        resolved_site = _resolve_site_id(site_id)
        live_snapshot = app.state.snapshot.live_snapshot_id
        return {
            "areas": [
                _area_entry(resolved_site, entry)
                for entry in list_areas(resolved_site, live_snapshot_id=live_snapshot)
            ],
            "activity": app.state.scan_activity.current,
            "formats_available": list(FORMATS),
            "planned_scans": PLANNED_SCANS,
            "warmup_scans": WARMUP_SCANS,
            # The selected site's own folder, for the "Saved to" line - per
            # site, so it follows the picker without the page joining paths.
            "saved_to": display_dir(sites_root() / resolved_site),
        }

    @app.post("/api/snapshots")
    def api_snapshots_command(command: SnapshotAreaCommand) -> dict:
        resolved_site = _resolve_site_id(command.site_id)
        if command.action == "create_area":
            name = _validate_new_area_name(resolved_site, command.name)
            meta = create_area(resolved_site, name)
            return _area_entry(resolved_site, {
                "broken": False,
                "area_id": meta.area_id,
                "area_name": meta.area_name,
                "snapshot_count": 0,
                "measurement_count": 0,
                "unreadable_count": 0,
                "interrupted_count": 0,
                "last_at": None,
            })
        if command.action == "delete_area":
            # A malformed request (400) before a real conflict (409) before
            # a real "does not exist" (404) - same ordering rule the start
            # branch of POST /api/snapshots/run already follows.
            if not command.area_id:
                raise SnapshotRejected("no area_id given")
            # A running snapshot writes into its own area's directory -
            # pulling any area out from
            # under it, not only the one it is writing to, risks a half-
            # written file and an unexplained failure. app.state.
            # scan_activity already answers "is one running right now" -
            # the same flag the area-list screen disables "Take snapshot"
            # from, so this is never the FIRST place a user learns a
            # snapshot is in the way. A walk-test's closing snapshots write
            # into area directories too: refused the same way.
            if app.state.scan_activity.current in ("snapshot", "walktest"):
                raise SnapshotBusy(app.state.scan_activity.current)
            delete_area(resolved_site, command.area_id)
            return api_snapshots_status(site_id=resolved_site)
        raise SnapshotRejected(f"unknown action {command.action!r}")

    @app.get("/api/snapshots/area")
    def api_snapshots_area(area_id: str, site_id: str | None = None) -> dict:
        """The merged X/N table for one area (glimta.core.snapshot_report).

        NOT for polling - called when an area is opened and again once a
        snapshot finishes, never on a timer. Every call re-reads every
        included snapshot's scan files from disk; there is no cache, and
        that is deliberate - a report requested this
        rarely does not need one, and a cache is one more thing that can go
        stale the moment a new snapshot lands. `site_id` defaults to
        DEFAULT_SITE_ID when not given, same rule as GET /api/snapshots.
        """
        resolved_site = _resolve_site_id(site_id)
        return area_report(
            resolved_site, area_id, live_snapshot_id=app.state.snapshot.live_snapshot_id
        ).to_dict()

    @app.get(_SNAPSHOT_PACKAGE_PATH)
    def api_snapshots_package(area_id: str, snapshot_id: str, site_id: str | None = None) -> Response:
        """One finished snapshot as a package, like GET /api/history/package.
        A walk-test's closing snapshot is not the snapshot controller's, so
        while a walk-test runs, a snapshot that says "running" may be its."""
        live = (snapshot_id == app.state.snapshot.live_snapshot_id
                or app.state.scan_activity.current == "walktest")
        site = _resolve_site_id(site_id)
        folder = snapshot_path(site, area_id, snapshot_id)
        # The site's name is in the package too.
        made_of = None if folder is None else [folder, folder.parents[3] / SITE_META_NAME]
        return _package_response(app.state.kept_package.get(
            made_of, lambda: snapshot_package(site, area_id, snapshot_id, live=live)))

    @app.get("/api/snapshots/run")
    def api_snapshots_run_status() -> dict:
        """The running snapshot's progress - polled by the panel's progress
        bar, the same role /api/autoscan's GET plays for auto-scan."""
        return app.state.snapshot.status()

    @app.post("/api/snapshots/run")
    def api_snapshots_run_command(command: SnapshotRunCommand) -> dict:
        controller = app.state.snapshot
        if command.action == "start":
            # A missing area_id is a malformed REQUEST (400), not a request
            # naming something that does not exist (404) - UnknownArea stays
            # reserved for an area_id that was actually given and actually
            # does not match anything. Checked before site_id resolution
            # for the same reason - a completely empty request should not
            # even get as far as asking "does that site exist".
            if not command.area_id:
                raise SnapshotRejected("no area_id given")
            resolved_site = _resolve_site_id(command.site_id)
            # Same fallback rule as /api/autoscan's own start: the panel's
            # own pick wins when it sent one, --interface at startup covers
            # a client that has not.
            interface = (
                command.interface
                if command.interface is not None
                else service.interface
            )
            return controller.start(
                site_id=resolved_site,
                area_id=command.area_id,
                formats=command.formats or [],
                interface=interface,
            )
        if command.action == "stop":
            return controller.stop()
        raise SnapshotRejected(f"unknown action {command.action!r}")

    @app.get("/api/walktests/status")
    def api_walktests_status() -> dict:
        """The active walk-test's live state - always 200, same "active
        tells you whether there is one" contract as GET /api/snapshots/run
        and GET /api/autoscan. A client (the wizard) polls this on a
        schedule; "nothing is running" is data, not an error."""
        return app.state.walktest.status()

    def _require_active_walktest() -> None:
        """Shared guard for the four action endpoints below: unlike GET
        status, "there is nothing to act on" is a real
        conflict for an action that only makes sense against a running
        session."""
        if not app.state.walktest.active:
            raise WalktestNotRunning()

    @app.post("/api/walktests/run")
    def api_walktests_run(command: WalktestRunCommand) -> dict:
        """Start a walk-test. Every request-shape rule is
        checked here, in full, before app.state.walktest.start() is ever
        called - so ownership of the activity flag and a directory on disk
        are both still untouched when any of these fail."""
        resolved_site = _resolve_site_id(command.site_id)

        area_ids = list(command.area_ids or [])
        if not area_ids:
            raise WalkTestRejected("no areas selected")
        if len(area_ids) > MAX_WALKTEST_AREAS:
            raise WalkTestRejected(
                f"too many areas: {len(area_ids)} (max {MAX_WALKTEST_AREAS})"
            )
        if len(set(area_ids)) != len(area_ids):
            raise WalkTestRejected(f"duplicate area in area_ids: {area_ids}")
        # Checked up front for ALL of them, same reasoning as
        # WalkTestController._area_name_for's own docstring - a typo in the
        # third of five areas must not be reported after the first two
        # already look fine.
        known_ids = {
            entry["area_id"]
            for entry in list_areas(resolved_site)
            if not entry.get("broken")
        }
        missing = [area_id for area_id in area_ids if area_id not in known_ids]
        if missing:
            raise UnknownWalktestArea(missing)
        if command.ceiling_s is None or command.ceiling_s <= 0:
            raise WalkTestRejected(f"ceiling_s must be positive: {command.ceiling_s!r}")
        if command.environment_scan is None:
            raise WalkTestRejected(
                "environment_scan is required: true (closing scan per area) or false"
            )
        if command.capture_mode is None:
            raise WalkTestRejected(
                "capture_mode is required: 'single' (one closing scan per area) "
                "or 'snapshot' (a closing snapshot per area)"
            )

        # Same fallback rule as /api/autoscan's and /api/snapshots/run's
        # start: the page's pick wins when it sent one, --interface
        # at startup covers a client that has not. One value for the whole
        # walk-test - build_walktest_sample_factory resolves it once and the
        # closing scan runs on that same resolved card.
        interface = (
            command.interface
            if command.interface is not None
            else service.interface
        )
        return app.state.walktest.start(
            area_ids=area_ids,
            ceiling_s=command.ceiling_s,
            interface=interface,
            site_id=resolved_site,
            environment_scan=command.environment_scan,
            capture_mode=command.capture_mode,
        )

    @app.post("/api/walktests/area/done")
    def api_walktests_area_done() -> dict:
        _require_active_walktest()
        return app.state.walktest.finish_area()

    @app.post("/api/walktests/area/next")
    def api_walktests_area_next() -> dict:
        _require_active_walktest()
        return app.state.walktest.next_area()

    @app.post("/api/walktests/stop")
    def api_walktests_stop() -> dict:
        _require_active_walktest()
        return app.state.walktest.stop()

    @app.post("/api/walktests/finish")
    def api_walktests_finish() -> dict:
        """End the walk-test as "done" from between two areas - the user's
        "that is enough" after N of M planned areas, which is NOT a stop:
        no half area is discarded and the record is not marked aborted.
        409 with `phase` when the session is in any other phase
        (WalkTestSession.finish); 409 "not running" when there is none."""
        _require_active_walktest()
        return app.state.walktest.finish()

    def _walktests_of(site: dict) -> list[dict]:
        """One site's runs (glimta.core.walktests.list_walktests), each
        stamped with its site and the site's CURRENT area names - the entry
        list shows names, and a deleted area's id falls through unnamed."""
        names = {
            a["area_id"]: a["area_name"]
            for a in list_areas(site["site_id"]) if not a.get("broken")
        }
        runs = list_walktests(site["site_id"], live_walktest_id=app.state.walktest.live_walktest_id)
        for run in runs:
            run["site_id"] = site["site_id"]
            run["site_name"] = site["site_name"]
            if not run.get("broken"):
                run["area_names"] = {
                    area_id: names[area_id] for area_id in run["planned_areas"] if area_id in names
                }
        return runs

    @app.get("/api/walktests/package")
    def api_walktests_package(walktest_id: str, site_id: str | None = None) -> Response:
        """One walk-test as a package, like GET /api/history/package."""
        site = _resolve_site_id(site_id)
        return _package_response(app.state.kept_package.get(
            _walktest_made_of(site, walktest_id),
            lambda: walktest_package(site, walktest_id, live_walktest_id=app.state.walktest.live_walktest_id)))

    def _walktest_made_of(site: str, walktest_id: str) -> list[Path] | None:
        """The files and folders a walk-test's package is made of: its own, the
        names of the site and its areas, and their closing snapshots."""
        folder = walktest_path(site, walktest_id)
        if not folder.is_dir():
            return None  # walktest_package says so
        site_dir = folder.parents[1]
        areas = [path for path in (site_dir / AREAS_DIRNAME).glob("*") if path.is_dir()]
        snapshots = [path for area in areas for path in (area / SNAPSHOTS_DIRNAME).glob("*") if path.is_dir()]
        return [folder, *(path for path in folder.iterdir() if path.is_dir()), site_dir / SITE_META_NAME,
                *areas, *snapshots]

    @app.get("/api/walktests")
    def api_walktests_list(site_id: str | None = None) -> dict:
        """Walk-tests, newest first (glimta.core.walktests.list_walktests) -
        of ONE site when `site_id` is given, of EVERY site when it is not
        (the entry page lists them all, with a Site column). That is
        the one place in this file where a missing site_id does not mean
        the default site: no client older than the walk-test screens
        exists to keep that fallback for, and a list across sites is what
        the screen asks for.

        INCLUDING runs whose status is still "running", unlike GET
        /api/snapshots. A walk-test area's ceiling defaults to 30 minutes
        and a run tours several of them, so "running" is not a brief
        instant here the way it is for a snapshot - it can mean a real one
        is genuinely in progress, or that the process behind it crashed and
        never got to write "done"/"aborted". Either way the entry must stay
        visible (a crashed one must not disappear from every endpoint at
        once); the caller tells the two apart using GET
        /api/walktests/status, which names the ACTIVE walktest_id, if any."""
        if site_id is not None:
            resolved_site = _resolve_site_id(site_id)
            site = next(s for s in list_sites() if s.get("site_id") == resolved_site)
            return {"walktests": _walktests_of(site)}
        runs: list[dict] = []
        for site in list_sites():
            if not site.get("broken"):
                runs.extend(_walktests_of(site))
        runs.sort(key=lambda item: item["walktest_id"], reverse=True)
        return {"walktests": runs}

    @app.delete("/api/walktests/{walktest_id}")
    def api_walktests_delete(walktest_id: str, site_id: str | None = None) -> dict:
        """Delete one walk-test run whole. 404 for an unknown id, 409
        while that run is the one being recorded (stop it first) - the
        controller knows, core's delete_walktest does not."""
        resolved_site = _resolve_site_id(site_id)
        controller = app.state.walktest
        if controller.active and controller.status()["walktest"]["walktest_id"] == walktest_id:
            raise WalktestActive(walktest_id)
        delete_walktest(resolved_site, walktest_id)
        return {"deleted": walktest_id, "site_id": resolved_site}

    def _walktest_area_summary(walktest_dir: Path, area_id: str, status: str | None, ages: bool) -> dict:
        """One area's row for GET /api/walktests/<id> - called ONLY for an
        area_id readable_area_ids() already cleared (never "aborted", never
        unstarted). No directory-existence guard HERE on purpose: if
        readable_area_ids() is ever wrong and hands back an area whose
        directory is gone, the guard belongs at the source that reads the
        directory, not duplicated here - read_walktest_area_meta already
        raises BrokenWalktestAreaMeta for a missing directory, and
        read_walk_samples (glimta/core/walktests.py) now does the same,
        raising a bare FileNotFoundError, closing the gap a prior turn
        patched here instead (see the report's negative control)."""
        area_dir = walktest_dir / area_id
        if status == "done":
            area_meta = read_walktest_area_meta(area_dir)
            entry = area_meta.to_dict()
            if entry.get("scan_error") and not entry.get("scan_error_code"):
                # Recorded before failures had codes: free text, possibly a
                # path. The page gets the general code; the log says that there
                # is a text, which stays where it is, in area-meta.json.
                log.warning("walk-test %s: an area's legacy scan_error is kept out of the response",
                            own_name(walktest_dir.name))
                entry["scan_error"] = None
                entry["scan_error_detail"] = None
                entry["scan_error_code"] = "run_error_legacy"
            entry["status"] = status  # every row carries its status, not only the unread ones
            entry["incomplete"] = False
            entry["duration_s"] = _duration_s(area_meta.started_at, area_meta.ended_at)
            # The numbers (glimta.core.walktest_report): computed on
            # read from samples.jsonl - the source of truth - never cached;
            # the closing scan's networks come along when scan_00.json is
            # there. Pure functions in core; this layer only reads the files.
            read = read_walk_samples(area_dir)
            # what the file actually holds - not the count the meta remembers
            # (the two differ after a crash or a damaged file, and the file is
            # what the report below is computed from)
            entry["sample_count"] = len(read.samples)
            entry["truncated"] = read.truncated
            entry["bad_line_count"] = read.bad_line_count
            # scan_00.json is simply absent for a "connected network only"
            # area or a failed closing scan - both read as "no surroundings".
            # A capture_mode="snapshot" area has no scan_00.json either: its
            # closing scans are the snapshot area-meta names, read from
            # the AREA's own tree with the snapshot side's reader.
            scan_problem: str | None
            if area_meta.snapshot_id is not None:
                # walktest_dir is <sites root>/<site>/walktests/<id>; the
                # snapshot sits under the same sites root, three levels up.
                aps, scan_problem, verdicts = _closing_snapshot_aps(
                    walktest_dir.parent.parent.parent, area_meta.site_id, area_id, area_meta.snapshot_id
                )
                entry["report"] = walktest_report.area_report(
                    read.samples, snapshot_aps=aps, ended_at=area_meta.ended_at
                )
            else:
                scan_networks, scan_problem, verdicts = _closing_scan_networks(area_dir)
                entry["report"] = walktest_report.area_report(
                    read.samples, scan_networks, ended_at=area_meta.ended_at
                )
            if scan_problem:
                entry["report"]["surroundings_error"] = scan_problem
            if ages and verdicts:
                entry["report"]["surroundings"]["scans_by_freshness"] = scans_by_freshness(verdicts)
            # The original result table's own three keys, kept as thin views
            # of the report so that screen keeps working: names in share
            # order, and the event kinds counted.
            entry["networks"] = [
                # Without a name: the BSSID, of several links the first one's.
                n["ssid"] or n["bssid"] or next(iter(n.get("link_bssids") or ()), None)
                for n in entry["report"]["connection"]["networks"]
            ]
            kinds = [e["kind"] for e in entry["report"]["events"]]
            entry["events"] = {
                "drops": kinds.count("drop"),
                "roams": kinds.count("roam"),
                "reconnects": kinds.count("reconnect"),
                "link_changes": kinds.count("link_change"),
            }
            return entry
        # status == "running": area-meta.json is written only once an area
        # finishes (glimta/web/walktest_runner.py's _finish_area_normally),
        # so a still-running area is read from its raw samples instead -
        # samples.jsonl is the source of truth (this turn's own IS 0 fix to
        # WalktestAreaMeta's docstring). "incomplete" tells the caller this
        # is not the final shape a finished area's row has.
        if not area_dir.is_dir():
            # "running" in the meta, no directory: the crash came before the
            # first sample was written (or the directory is gone). Nothing to
            # read, and no reason for a 500 (measured 2026-09-25).
            return {
                "area_id": area_id,
                "status": status,
                "sample_count": 0,
                "truncated": False,
                "bad_line_count": 0,
                "incomplete": True,
                "missing": True,
            }
        samples = read_walk_samples(area_dir)
        return {
            "area_id": area_id,
            "status": status,
            "sample_count": len(samples.samples),
            "truncated": samples.truncated,
            "bad_line_count": samples.bad_line_count,
            "incomplete": True,
            "missing": False,
        }

    @app.get("/api/walktests/{walktest_id}")
    def api_walktest_summary(walktest_id: str, site_id: str | None = None) -> dict:
        """One walk-test's full summary: every area, but
        ALWAYS filtered through readable_area_ids() - never a filter
        written here. An "aborted" area shows only its status, its data
        never attempted; a "running" one is read but marked
        ``"incomplete": true``; an area not yet started (absent from
        area_status) shows ``"status": null``.

        ``block_error`` (WalkTestSession.block_error) comes with the run the
        controller ran last, where it has one: it is not in the record, and
        not in what walktest_summary gives a Hedy attachment."""
        body = walktest_summary(walktest_id, site_id)
        last = app.state.walktest.status()["walktest"]
        if last is not None and (last["site_id"], last["walktest_id"]) == (body["site_id"], body["walktest_id"]):
            body.update({key: last[key] for key in ("block_error",) if key in last})
        return body

    def walktest_summary(walktest_id: str, site_id: str | None = None, ages: bool = False) -> dict:
        """The body of GET /api/walktests/<id>, for the route and for a Hedy
        walk-test attachment alike - one computation of the area reports.
        `ages`, for the attachment alone: what is around an area also says how
        old its closing scans are."""
        resolved_site = _resolve_site_id(site_id)
        # The id came over HTTP: a direct child of <site>/walktests/ or 404
        # (walktests.walktest_path) - never "<site>/walktests/.." read as a
        # record.
        walktest_dir_ = walktest_path(resolved_site, walktest_id)
        meta = read_walktest_meta(walktest_dir_)
        # "running" on disk with no live session behind it is "interrupted"
        # (glimta.core.run_state) - for the run, and for the area it was in.
        run_status = displayed_status(
            meta.status, meta.ended_at, live=walktest_id == app.state.walktest.live_walktest_id
        )

        readable = set(readable_area_ids(meta))
        areas = []
        for area_id in meta.planned_areas:
            status = meta.area_status.get(area_id)
            if status == "running" and run_status == INTERRUPTED:
                status = INTERRUPTED
            if area_id not in readable:
                areas.append({"area_id": area_id, "status": status})
                continue
            areas.append(_walktest_area_summary(walktest_dir_, area_id, status, ages))

        return {
            "walktest_id": meta.walktest_id,
            "site_id": meta.site_id,
            "status": run_status,
            "last_error_code": meta.last_error_code,
            "started_at": meta.started_at,
            "ended_at": meta.ended_at,
            "abort_reason": meta.abort_reason,
            "interface": meta.interface,
            "capture_mode": meta.capture_mode,
            "environment_scan": meta.environment_scan,
            "duration_cap_s": meta.duration_cap_s,
            "planned_areas": list(meta.planned_areas),
            "areas": areas,
        }

    def permanently_authorised() -> bool | None:
        """Whether this account holds the permanent scan grant, as the
        scanner's permission flow answers it now (PermissionFlow.granted:
        true, false, or None when it cannot be told - and None for a scanner
        with no flow, which is asked nothing). The one place in the server
        that asks: GET /api/authorize calls it on every request, the
        capability object through the cache below."""
        flow = permission_flow_of(service.scanner)
        return None if flow is None else flow.granted()

    # The flow again (for the Linux scanners pkcheck): the capability object
    # is asked for often and the answer changes only when the user grants or
    # revokes.
    authorised_cache: dict = {"at": None, "value": None}

    def _authorised_for_capabilities(probe: ScanRoute) -> bool | None:
        """needs_authorisation's input, from the route a scan would take: a
        route that asks nothing is as good as authorised; one that asks and
        has a permanent grant to give is what the scanner's permission flow
        says about the grant;
        one that asks and has nothing to give cannot be told."""
        if probe.authorisation != "none":
            if not probe.can_grant:
                return None
            now = time.monotonic()
            if authorised_cache["at"] is None or now - authorised_cache["at"] > CAPABILITY_AUTH_CACHE_S:
                authorised_cache["value"] = permanently_authorised()
                authorised_cache["at"] = now
            return authorised_cache["value"]
        return True

    def route_card(requested: str | None = None) -> str | None:
        """The card a route is probed for, and the capability object's card
        in use: the one asked for, else the last scan's, else the default
        (ScanService.default_interface), else None."""
        last = service.last_result
        return requested or (last.interface if last is not None else None) or service.default_interface()

    def gather_capabilities(interface: str | None = None) -> dict:
        """The capability object as this server describes itself now - the
        one gathering behind GET /api/capabilities and every Hedy request.
        The builder is pure and never raises.

        The card list is read first. No wireless hardware or no card
        (NoWirelessHardware, NoInterfaceFound) is not a failure: the list is
        empty, and the same two from card_bands() leave the bands empty.
        Any other exception while gathering the inputs - from the card list,
        the band listing, the route probe or the record check - gives the
        minimal "failed" object (failed_capabilities()) and one WARNING: a
        scanner failure (ScannerError) naming its class and reason, anything
        else with where in the program it happened (glimta.core.logline).
        That object still says why where the scanner knows: the system can
        refuse the card list for the reason it refuses a scan, and the route
        names it. It is asked for no card, since none can be chosen then.

        `interface` names the card the page will measure on (the header's
        pick): that card is the one marked in_use. Without it, the last
        scan's card, else the default. A name that is not in the card list
        raises UnknownCard, checked right after the list is read - so it
        is raised when the list is empty for lack of hardware, but a card
        list that fails gives the "failed" object for any name. The name is
        never part of the object."""
        scanner = service.scanner
        try:
            try:
                interfaces = scanner.interfaces()
            except (NoWirelessHardware, NoInterfaceFound):
                interfaces = []
            if interface is not None and interface not in {i.name for i in interfaces}:
                raise UnknownCard()
            try:
                card_bands = scanner.card_bands()
            except (NoWirelessHardware, NoInterfaceFound):
                # No card list, as above: nothing to join the bands to. A
                # band listing that fails still fails the object - card_bands()
                # reads it before it asks for the cards (tests/test_card_bands.py).
                card_bands = {}
            scan_interface = route_card(interface)
            probe = scan_route_of(scanner, scan_interface)
            return build_capabilities(
                interfaces=interfaces,
                scan_interface=scan_interface,
                card_bands=card_bands,
                radio=scanner.radio_state,
                authorised=_authorised_for_capabilities(probe),
                blocked_by=probe.blocked_by,
                activity=app.state.scan_activity.current,
                has_records=_has_records(),
            )
        except UnknownCard:
            raise
        except ScannerError as exc:
            # Expected: a scanner failure says what it is in its own words.
            log.warning("capability inputs could not be gathered: %s", kind_of(exc))
            return failed_capabilities(blocked_by=scan_route_of(scanner, None).blocked_by)
        except Exception as exc:  # noqa: BLE001 - see the docstring
            log.warning("capability inputs could not be gathered: %s", failure(exc))
            return failed_capabilities(blocked_by=scan_route_of(scanner, None).blocked_by)

    app.state.gather_capabilities = gather_capabilities

    @app.get("/api/capabilities")
    def api_capabilities(interface: str | None = None):
        """The capability object (glimta.core.capability):
        what this device can do for Hedy right now. GET only - it describes,
        it changes nothing. A name that is not a card here is 400 - and the
        name is not echoed back, the object stays free of interface names
        either way."""
        try:
            return gather_capabilities(interface)
        except UnknownCard:
            return JSONResponse(status_code=400, content={"error": t("api.capability_interface_unknown")})

    def _live_attach():
        """The live scan as a Hedy turn attaches it: the same inputs as
        /api/anonymised (scan, link, RSSI summary, card flags), or None
        before the first scan."""
        result = service.last_result
        if result is None:
            return None
        link = link_service.last_link
        return (result, link, history.snapshot() if link is not None else None,
                scan_card_phy(service.scanner, result.interface))

    def _card_names() -> dict:
        """This machine's interface names -> card tokens, numbered as the
        capability object numbers them. Empty when the list cannot be read."""
        try:
            return card_tokens(service.scanner.interfaces())
        except Exception as exc:  # noqa: BLE001 - a turn must not fail on this
            log.warning("hedy: the card list could not be read; card names stay untokenised: %s", failure(exc))
            return {}

    # The records a Hedy turn can attach, read by the code that lists and
    # reads them for their own pages.
    hedy_records = Records(
        sessions=lambda: LocalFilesystemSource(scans_root()).list_sessions(app.state.autoscan.live_session_id),
        flat=lambda subdir: LocalFilesystemSource(scans_root()).list_flat(subdir),
        sites=list_sites,
        areas=lambda site_id: list_areas(site_id, live_snapshot_id=app.state.snapshot.live_snapshot_id),
        snapshots=lambda site_id, area_id: list_snapshots(
            site_id, area_id, live_snapshot_id=app.state.snapshot.live_snapshot_id),
        walktests=lambda: api_walktests_list()["walktests"],
        walktest_summary=walktest_summary,
        scan_payload=scan_payload,
        area_report=lambda site_id, area_id, snapshot_id: area_report(
            site_id, area_id, live_snapshot_id=app.state.snapshot.live_snapshot_id,
            only_snapshot_id=snapshot_id).to_dict(),
        places=place_names,
    )

    def _hedy_scan(interface: str | None) -> None:
        """One scan for Hedy: the Rescan path, then a fresh link reading for
        the block (a failed reading leaves the last one)."""
        service.scan(interface)
        try:
            link_service.link(None)
        except Exception as exc:  # noqa: BLE001 - the scan is what was asked for
            log.warning("hedy: no link reading after the measurement scan: %s", failure(exc))

    def _hedy_block_is_remembered(interface: str | None) -> bool:
        """Whether what keeps a scan from happening now is only what the last
        scan met (ScanRoute.remembered) - so that a scan may go through."""
        try:
            card = route_card(interface)
        except Exception:  # noqa: BLE001 - the block may keep the cards from being listed as well
            card = interface
        probe = scan_route_of(service.scanner, card)
        return probe.blocked_by is not None and probe.remembered

    def _hedy_start_series(minutes, interface: str | None, count: int, on_finish) -> str:
        """A Hedy series as an auto-scan session of `count` turns, json only,
        on the card asked for (else the startup one, as the panel's Start)."""
        try:
            status = app.state.autoscan.start(
                minutes, ["json"], interface if interface is not None else service.interface,
                planned_max=count, on_finish=on_finish)
        except AutoScanBusy:
            raise measurement_unavailable("device_busy") from None
        except (AutoScanRejected, ScannerError, StorageFailed) as exc:
            log.warning("hedy: the series could not be started: %s", failure(exc))
            raise measurement_unavailable("failed") from None
        return status["session"]["session_id"]

    hedy_measurements = Measurements(
        scan=_hedy_scan,
        block_is_remembered=_hedy_block_is_remembered,
        # The offered intervals in seconds - nominal, whatever a test sets the
        # minute to (autoscan.SECONDS_PER_MINUTE).
        intervals_s=tuple(int(m * 60) for m in INTERVALS_MINUTES),
        start_series=_hedy_start_series,
        stop_series=lambda: app.state.autoscan.stop(),
        series_status=lambda: app.state.autoscan.status()["session"],
        live_session_id=lambda: app.state.autoscan.live_session_id,
    )

    # Hedy: one service, its local routes (glimta.web.hedy_api).
    app.state.hedy = HedyService(app.state.license_service, gather_capabilities, _live_attach,
                                 _history_registry, cards=_card_names, records=hedy_records,
                                 measurements=hedy_measurements)
    hedy_api.install(app, app.state.hedy)

    @app.get("/api/authorize")
    def api_authorize_status(interface: str | None = None) -> dict:
        """Is THIS account permanently authorised to scan right now, and
        would a scan ask for anything? Asks the scanner's permission flow
        (permanently_authorised) - for the Linux scanners polkit (pkcheck),
        not the rule file: an unprivileged process cannot read
        /etc/polkit-1/rules.d/ at all on a real machine, whatever the file's
        own mode is (measured on Ubuntu 26: the directory is root:polkitd,
        0750). No pkexec, no password prompt of its own.

        `active` is `true`, `false`, or `null` when the flow could not be
        asked at all, or the scanner has none - see authorize.is_authorised's
        docstring for why a confident wrong answer here is worse than an
        honest "don't know".
        `authorisation`, `can_grant` and `reason` are the probed route's
        (scan_route_of, for `interface` or route_card's choice): whether a
        scan asks for authorisation, whether a permanent grant exists for
        that route, and why NetworkManager is not the route, or null.
        `can_revoke` is whether there is a grant to withdraw - whatever the
        route, so a grant made earlier can be withdrawn while scans go
        through NetworkManager. Polled by the page before offering the
        grant at Start, and to decide which footer line shows."""
        active = permanently_authorised()
        probe = scan_route_of(service.scanner, route_card(interface))
        return {
            "active": active,
            "authorisation": probe.authorisation,
            "can_grant": probe.can_grant,
            "can_revoke": active is True,
            "reason": probe.reason,
        }

    @app.post("/api/authorize")
    def api_authorize_command(command: AuthorizeCommand):
        # A scanner with no permission flow offers no action at all.
        flow = permission_flow_of(service.scanner)
        if flow is None or command.action not in flow.actions:
            return JSONResponse(
                status_code=400,
                content={
                    "error": t(
                        "web.error_authorize_unknown_action", action=command.action
                    )
                },
            )
        # Imported here, not with the module: importing the web app loads
        # no permission-flow module.
        from glimta.core.permission_flow import PermissionFlowFailed

        try:
            flow.request(command.action)
        except PermissionFlowFailed as exc:
            # 503, the same code the ScannerError handler above uses for a
            # scan pkexec refused: the server is up but could not complete
            # this particular request.
            return JSONResponse(
                status_code=503,
                content={"error": messages.describe_authorize_failure(
                    exc.reason_id, exc.reason_params)},
            )
        return api_authorize_status()

    @app.get("/api/history")
    def api_history() -> dict:
        """Everything on disk, read-only: the recorded auto-scan sessions, and
        the flat manual / imported records - the flat ones as individual
        records, never wrapped as one-scan sessions - and `packages`, the
        records imported from packages (package_store.PackageStore.records).

        The live auto-scan session's id goes to the listing so that a
        directory still "running" on disk reads "interrupted" unless it is
        that one. `saved_to` is the scans folder as the page shows it under
        the file box ("Recordings live in ..."), spelled by the server like
        every other "Saved to" path."""
        source = LocalFilesystemSource(scans_root())
        return {
            "sessions": source.list_sessions(app.state.autoscan.live_session_id),
            "manual": source.list_flat(MANUAL_DIRNAME),
            "imported": source.list_flat(IMPORTED_DIRNAME),
            "packages": PackageStore().records(),
            "saved_to": display_dir(scans_root()),
        }

    @app.get("/api/history/scan")
    def api_history_scan(ref: str) -> dict:
        """One recorded scan, by opaque ref (local:<session>/<nn>,
        imported:<file>, manual:<file>, upload:<id>, package:<record>/<nn>).

        The `scan` block is what /api/scan returns, so the viewer draws it
        with the live components; only the `ages` of a scan from outside whose
        times are not of the hearing are all unknown (_of_delivery). `original_schema_version`
        rides in the envelope, never inside the scan - it is a fact about this
        read, not about the measurement, and on the model it would leak into
        every export.
        """
        loaded = load_record(ref, _history_registry())
        return {
            "scan": scan_payload(loaded.result, of_delivery=_of_delivery(ref, loaded.result)),
            "original_schema_version": loaded.original_schema_version,
        }

    @app.get("/api/history/package")
    def api_history_package(session_id: str) -> Response:
        """One recorded session as a package (glimta.core.package): a zip for
        another program. Refused while it is still recording. Not `async`: it
        is built in a worker thread, and the page goes on."""
        try:
            made_of = [safe_child(scans_root(), session_id)]
        except ValueError:
            made_of = None  # no session's id: session_package says so
        return _package_response(app.state.kept_package.get(made_of, lambda: session_package(
            session_id, live_session_id=app.state.autoscan.live_session_id)))

    @app.post("/api/history/import")
    async def api_history_import(request: Request, mode: str = "import") -> dict:
        """Open a file the user picked: a scan (JSON) or a package.

        `mode=import` (default): copy a scan into `imported/`, permanently, and
        return `imported:<file>`. `mode=view`: keep it in memory for 15
        minutes under an unguessable id, never listed, and return
        `upload:<id>`. Only there may an optional text be longer than its
        bound: it is not known then (_validate_import).

        A package is looked at the same way, as `upload:package/<id>`, or
        each snapshot, session and walk-test of it is stored as a record of its own
        (package_store): `package` holds their `records`, each with its `ref`
        and whether it is `new` - the one that is there already is not
        written again - and the `notes` that belong to the package as a
        whole; `ref` is the first. /api/history/record describes either. A
        package that says it is masked is not stored. What is stored of
        packages is bounded (package_store.MAX_RECORDS, MAX_BYTES): past
        either bound nothing is written, 409 `package_store_full`.

        A CSV, an anonymised export, a file from a newer or a never-released
        schema, or anything that is not a Glimta scan is rejected, with the
        reason stated where there is a sentence for it. A package that cannot
        be opened is refused with the reader's `code` and its sentence.

        The body is read straight off the request rather than through a
        `bytes` body parameter: a `Body(...)` of `bytes` is parsed differently
        across FastAPI versions and 422s on the one the distribution build
        uses. What it holds is read in a worker thread.
        """
        payload = await _opened_file(request)
        if mode not in ("import", "view"):
            raise ImportRejected(text=f"unknown mode {mode!r}")
        return await run_in_threadpool(_open_file, payload, mode)

    def _open_file(raw: bytes, mode: str) -> dict:
        with reading_a_file:
            held = _read_file(raw, kept=mode != "view")
        if isinstance(held, OpenedPackage) and mode == "import":
            return _store_package(held)
        if mode == "view":
            return {"ref": f"upload:{app.state.uploads.put(held)}", "mode": "view"}
        path = write_imported_scan(held, datetime.now(), root=scans_root())
        return {"ref": f"imported:{path.name}", "mode": "import"}

    def _store_package(package: OpenedPackage) -> dict:
        if package.says_masked:
            raise PackageNotStored("web.package_masked" if package.masked else "web.package_open_damaged")
        try:
            records = PackageStore().store(package.items)
        except OSError as exc:
            log.warning("package not stored: %s", kind_of(exc))
            raise StorageFailed(classify(exc)) from exc
        return {"ref": records[0][0], "mode": "import",
                "package": {"records": [{"ref": ref, "new": new} for ref, new in records],
                            "notes": _package_notes(package)}}

    @app.get("/api/history/record")
    def api_history_record(ref: str) -> dict:
        """What an opened package, or a record stored from one
        (`package:<record>`), holds, without its scans' networks: `items`,
        one line for each, and `item`, all that is known of the one the ref
        names or of the only one there is, else null. A scan of it is read by
        `<the item's ref>/<number>` (/api/history/scan). `notes` are the
        sentences that belong beside it."""
        scan_ref = ScanRef.parse(ref)
        if scan_ref.scheme == "package":
            store = PackageStore()
            item = store.record(scan_ref).item
            return {"ref": ref, "notes": [], "items": [_item_payload(item, ref, whole=False)],
                    "item": _whole_payload(item, ref, functools.partial(store.area_samples, scan_ref),
                                           functools.partial(store.scan_bytes, scan_ref))}
        if scan_ref.scheme != "upload":
            raise InvalidScanRef(ref)
        package, place = app.state.uploads.package(scan_ref)
        held = None
        base = f"upload:{'/'.join(scan_ref.rest.split('/')[:2])}"
        if place is None and len(package.items) == 1 and not package.left_out:
            place = 0
        if place is not None:
            held = package.items[place]
        return {
            "ref": ref,
            "notes": _package_notes(package),
            "items": [_item_payload(one.item, f"{base}/{number}", whole=False)
                      for number, one in enumerate(package.items)],
            "item": (None if held is None
                     else _whole_payload(held.item, f"{base}/{place}", held.area_samples, held.scan)),
        }

    @app.delete("/api/history/record")
    def api_history_record_remove(ref: str) -> dict:
        """Remove one record that was imported from a package, whole
        (package_store.PackageStore.remove). `ref` is `package:<record>` and
        nothing else: no other kind of record is removed here (400). 404 when
        there is no such record, any more or at all; 400 with the record's
        `code` for a folder that is not as the store wrote it; 503 with a
        run_errors code when the disk refuses."""
        scan_ref = ScanRef.parse(ref)
        if scan_ref.scheme != "package":
            raise InvalidScanRef(ref)
        try:
            PackageStore().remove(scan_ref)
        except OSError as exc:
            log.warning("package record not removed: %s", kind_of(exc))
            raise StorageFailed(classify(exc)) from exc
        return {"deleted": ref}

    @app.get("/api/link", response_model=None)
    def api_link(interface: str | None = None) -> dict | JSONResponse:
        """The current connection plus the last 60 seconds of RSSI.

        Every call adds one sample. Unlike /api/scan it needs no privilege on
        any route and does not disturb the connection, so the page may poll it
        freely.

        `interface` picks which connection this view follows - the page's own
        menu sends it when more than one adapter is associated. It is NOT the
        scan selection, and it does not persist on the server: every request
        stands alone, so the page repeats its pick on each poll.

        A read that fails is answered as any scanner failure is, with the
        connection's own sentence instead of a scan's - or with what blocks
        the card, where the failure or the scanner's route names a known block.
        """
        try:
            result, ambiguity = link_service.link(interface)
        except ScannerError as exc:
            blocked = (_named_block(exc)
                       or block_reason_behind(service.scanner, exc, interface or link_service.interface))
            return _scanner_failure(exc, messages.describe_block(blocked) or messages.describe_link_for_web(exc),
                                    blocked)
        return link_payload(result, link_service, ambiguity, requested=interface)

    @app.get("/api/export.json")
    def api_export_json(scanned_at: str | None = None) -> Response:
        """The last scan as JSON. Does NOT scan again."""
        result = service.snapshot(scanned_at)
        return _download(
            export.scan_to_json(result.to_record()),
            "application/json; charset=utf-8",
            export.export_filename(result.scanned_at, "json"),
        )

    @app.get("/api/export.csv")
    def api_export_csv(scanned_at: str | None = None) -> Response:
        """The last scan as a flat table. Does NOT scan again."""
        result = service.snapshot(scanned_at)
        return _download(
            export.scan_to_csv(result.to_dict()),
            "text/csv; charset=utf-8",
            export.export_filename(result.scanned_at, "csv"),
        )

    @app.get("/api/anonymised")
    def api_anonymised() -> dict:
        """Exactly what would leave this machine - the response body IS the payload.

        No wrapper around it on purpose: what the page shows is byte for byte
        what an analysis feature would receive, so the privacy claim can be
        audited today, with no cloud on the other end. The token map is not part
        of it and never will be - handing it over would be the file
        `glimta.core.anonymise` exists to avoid, delivered over HTTP instead.

        Does not scan. It describes the scan the server already holds, and unlike
        the export routes it takes no `scanned_at` guard: nothing is downloaded
        or sent here, so there is no file to end up disagreeing with the screen.
        What the server holds now is what would be sent now, and that is the
        honest answer to the question the button asks.

        Absent key versus null field, so nobody reading this shape has to guess:
        `link` and `rssi` are missing ENTIRELY until the link view has produced a
        reading, because nothing about the connection has been measured yet.
        Once it has, both are present, with nulls inside for whatever `iw link`
        did not report. Same rule as everywhere else in the model - a missing
        field means "never measured", a null means "measured, unknown".
        """
        result = service.last_result
        if result is None:
            raise NothingToSend()
        # One condition for both, because they come from the same measurement:
        # the history is filled by the link view and by nothing else, so "no link
        # reading yet" and "no history yet" are the same fact said twice.
        link = link_service.last_link
        # The card's channel flags refine channel.dfs / channel.candidates;
        # without them (no match, a replugged card, any error) the rules say
        # basis "none" and the preview still answers.
        payload, _ = build_scan_payload(
            result.networks,
            link=link,
            rssi=history.snapshot() if link is not None else None,
            source=result.source,
            phy=scan_card_phy(service.scanner, result.interface),
        )
        return payload

    @app.get("/api/interfaces")
    def api_interfaces() -> dict:
        # `server` and `license` ride along here rather than on routes of their
        # own: the page already calls this before every scan, and one endpoint
        # fewer is one fewer thing an older build can be missing.
        #
        # The tier question is asked here and answered as data. Nothing is
        # switched off anywhere - there is no tier 2 feature yet to switch - so
        # this is a statement about the build, not a gate in front of anything.
        return {
            "interfaces": service.interfaces(),
            # What a scan without a pick would run on, or null: with two cards
            # the page shows "(choose one)" and sends nothing until picked.
            "scan_interface": service.default_interface(),
            "server": freshness.status(),
            "license": app.state.license.to_dict(),
            # Rides along here for the same reason as `license`: the page reads
            # this once at load, and it is the one place the footer's version
            # can come from without a route of its own. `version()` is the
            # single source (glimta/version.py); nothing here repeats the number.
            "version": version(),
            # Which door a scan goes through: the setting. None for the mock,
            # where nothing is authorised at all and the MOCK badge already
            # says so.
            "scan_via": service.scanner.scan_via,
            # And the door a scan on route_card's card would take now
            # (scan_route_of): the page reads `authorisation` from it, and
            # passes `route` and `reason` on without reading them.
            "scan_route": scan_route_fields(scan_route_of(service.scanner, route_card())),
        }

    def page(request: Request) -> HTMLResponse:
        # The page is read from disk on every request - for a single-user local
        # tool the cost is irrelevant. The locale it gets injected with is NOT:
        # i18n loads it once, at import, so a page newer than the process can
        # carry sentences from the old release. That gap is what
        # freshness.status() exists to report (web.notice_stale_server).
        # Every page route serves through here, so "the first page" means the
        # first of any of them (FirstPage); the favicon and the API never ask.
        # The first page decides between the opening and the header's turn
        # (core.intro: once per installed version, remembered in intro.json)
        # and writes the file while the page is being served - the client
        # asks for nothing. Every later page gets neither.
        opening = intro.first_page(version()) if app.state.first_page.take() else None
        return HTMLResponse(render_page(
            INDEX_HTML.read_text(encoding="utf-8"),
            header_intro=opening.header_intro if opening else False,
            splash=opening.splash if opening else False,
            scan_on_open=not opened_by_another_site(request.headers.get("sec-fetch-site")),
        ))

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        return page(request)

    @app.get("/history", response_class=HTMLResponse)
    def history_page(request: Request) -> HTMLResponse:
        """The read-only history viewer.

        The SAME page as `/`, served the same way. The JavaScript switches into
        history mode on `location.pathname` - live data (from the server, now)
        and recorded data (from disk) never share a page, so a mode switch is
        cleaner than a tab; and a cosmetic pass then touches one file, not
        two. Same precedent as the `?client=desktop` branch.
        """
        return page(request)

    @app.get("/snapshots", response_class=HTMLResponse)
    def snapshots_page(request: Request) -> HTMLResponse:
        """The area list / snapshot-taking screen.

        The SAME page as `/`, served the same way - same precedent as
        `/history` above. The JavaScript switches into snapshots mode on
        `location.pathname`.
        """
        return page(request)

    @app.get("/walktests", response_class=HTMLResponse)
    def walktests_page(request: Request) -> HTMLResponse:
        """The walk-test wizard and its running/result screens.

        The SAME page as `/`, served the same way - same precedent as
        `/snapshots` above. The JavaScript switches into walktests mode on
        `location.pathname`, and on load asks GET /api/walktests/status
        first: a walk-test already running is shown at its current phase,
        never the wizard's first step.
        """
        return page(request)

    @app.get("/hedy", response_class=HTMLResponse)
    def hedy_page(request: Request) -> HTMLResponse:
        """The AI analysis page - Hedy's conversations.

        The SAME page as `/`, served the same way - same precedent as the
        other views. The JavaScript switches into hedy mode on
        `location.pathname`; on the Community tier it shows what the page
        is for and makes no Hedy call at all.
        """
        return page(request)

    @app.get("/license", response_class=HTMLResponse)
    def license_page(request: Request) -> HTMLResponse:
        """The licence on this computer: status, activation, devices.

        The SAME page as `/`, served the same way - same precedent as the
        other views. Not in the nav: the edition badge and the footer link
        lead here.
        """
        return page(request)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> FileResponse:
        """The tab icon, on the one path browsers ask for without being told.

        There is deliberately no <link rel="icon"> in the page. Browsers request
        /favicon.ico on their own, so a link tag would add a second place that
        has to name the same file - and the page is already the file most likely
        to be edited by someone who does not know this route exists.

        A route rather than a StaticFiles mount. The mount would serve a
        directory, and this application serves exactly one page and some JSON;
        one named file is what is wanted, not a door onto static/.

        media_type is given rather than guessed. Starlette guesses from the
        suffix through `mimetypes`, which reads the system MIME database - and
        when that database is absent, as it can be in a minimal build root, the
        guess fails and the fallback is text/plain. The icon would still be
        served, with a content type that says it is not an icon.
        """
        return FileResponse(FAVICON_ICO, media_type="image/vnd.microsoft.icon")

    return app
