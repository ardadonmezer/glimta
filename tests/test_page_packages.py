"""The download of a package on the session, the snapshot and the walk-test
page, in a headless browser: where the link is, what stands beside it, that a refusal is
read on the page, and the address the browser is given to save."""

from __future__ import annotations

import json
from datetime import datetime
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

import package_records as records
from package_check import check
from glimta import i18n
from glimta.core import package
from glimta.core.package import session_package, snapshot_package, walktest_package
from glimta.core.package_reader import read_package
from glimta.core.recording import write_imported_scan
from glimta.core.scanner.mock import MockScanner
from glimta.web import app as web_app
from glimta.web.app import create_app
from test_page_pins import render

LANGUAGES = ("en", "de", "sv", "tr")
WIDTHS = (1400, 800, 600, 390)

SEEN = """
    const shown = (id) => { const e = d.getElementById(id); return e.getClientRects().length ? e.textContent : null; };
    const settled = (id) => wait(() => shown(id));
    // The link that is followed in the end is where the browser takes over: its
    // address is kept, and no download is begun (a headless --dump-dom may not end after one).
    out.followed = [];
    d.addEventListener("click", (event) => {
      const link = event.target.closest("a.download");
      if (!link || event.defaultPrevented) return;
      event.preventDefault();
      out.followed.push([link.getAttribute("href"), link.hasAttribute("download")]);
    });
"""
OPEN_SESSION = SEEN + """
    await wait(() => !d.getElementById("history-selected").hidden && d.querySelector("#table tbody tr"));
"""
OPEN_WALKTEST = SEEN + """
    await wait(() => d.querySelector("#walktests-end-table tbody tr"));
"""
OPEN_AREA = SEEN + """
    await wait(() => d.querySelector("#snapshots-sources-table tbody tr"));
"""


@pytest.fixture(params=LANGUAGES)
def words(request):
    """The page and the server's answers in one language."""
    before = i18n.current().lang
    i18n.use(request.param)
    yield i18n.t
    i18n.use(before)


def session_page(name=records.SESSION) -> str:
    return "/history#/history/" + quote(f"local:{name}", safe="")


def snapshot_page(folder) -> str:
    site, area, snapshot = records.ids(folder)
    return f"/snapshots#/snapshots/{site}/{area}/{snapshot}"


def walktest_page(folder) -> str:
    site, walktest = records.walktest_ids(folder)
    return f"/walktests#/walktests/{site}/{walktest}"


def _snapshot():
    """A snapshot that counts in its area: every network of it says when it
    was heard. One that does not is among the excluded, and has no row."""
    folder = records.snapshot(measured=2)
    for path in folder.glob("scan_*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["networks"] = [network for network in data["networks"] if "last_seen_boottime_s" in network]
        path.write_text(json.dumps(data), encoding="utf-8")
    return folder


def saved(app, followed) -> bytes:
    """What the one followed link gives."""
    ((href, is_download),) = followed
    assert is_download
    with TestClient(app) as client:
        answer = client.get(href)
    assert answer.status_code == 200
    return answer.content


def test_the_session_page(words):
    records.session()
    app = create_app(MockScanner())
    out = render(session_page(), OPEN_SESSION + """
    const link = d.getElementById("history-package");
    out.link = shown("history-package");
    out.note = shown("history-package-note");
    link.click();
    await wait(() => out.followed.length);
    out.error = shown("history-package-error");
    out.where = w.location.pathname;
    out.busy = link.hasAttribute("aria-busy");
""", app=app)
    assert out["link"] == words("web.package_download")
    assert out["note"] == words("web.package_hint_session") + " " + words("web.package_warning")
    assert (out["error"], out["where"], out["busy"]) == (None, "/history", False)
    raw = saved(app, out["followed"])
    assert raw == session_package(records.SESSION).data
    assert check(raw, writer=True) and read_package(raw).items[0].kind == "session"


def test_the_snapshot_page(words):
    first = _snapshot()
    second = _another_snapshot(first)
    app = create_app(MockScanner())
    out = render(snapshot_page(first), OPEN_AREA + """
    const links = [...d.querySelectorAll("#snapshots-sources-table tbody a.download")];
    out.rows = d.querySelectorAll("#snapshots-sources-table tbody tr").length;
    out.links = links.map((link) => link.textContent);
    out.note = shown("snapshots-package-note");
    out.notes = d.body.innerText.split(out.note).length - 1;
    links[1].click();
    await wait(() => out.followed.length);
    out.error = shown("snapshots-package-error");
""", app=app)
    assert out["rows"] == 2 and out["links"] == [words("web.package_download")] * 2
    assert out["note"] == words("web.package_hint_snapshot") + " " + words("web.package_warning")
    assert out["notes"] == 1 and out["error"] is None
    raw = saved(app, out["followed"])
    assert raw == snapshot_package(*records.ids(second)).data
    assert check(raw, writer=True) and read_package(raw).items[0].kind == "snapshot"


def test_the_walktest_page(words):
    folder = records.walktest()
    app = create_app(MockScanner())
    out = render(walktest_page(folder), OPEN_WALKTEST + """
    const link = d.getElementById("walktests-package");
    out.link = shown("walktests-package");
    out.note = shown("walktests-package-note");
    link.click();
    await wait(() => out.followed.length);
    out.error = shown("walktests-package-error");
    out.where = w.location.pathname;
""", app=app)
    assert (out["link"], out["note"]) == (words("web.package_download"), words("web.package_warning"))
    assert (out["error"], out["where"]) == (None, "/walktests")
    raw = saved(app, out["followed"])
    assert raw == walktest_package(*records.walktest_ids(folder)).data and check(raw, writer=True)


def test_a_walktest_without_a_finished_area_has_no_link():
    left = records.walktest(done=0, status="aborted", abort_reason="user_stop")
    out = render(walktest_page(left), OPEN_WALKTEST + """
    out.seen = [shown("walktests-package"), shown("walktests-package-note")];
""")
    assert out["seen"] == [None, None]


def _another_snapshot(first):
    """A second snapshot of the same area, an hour later."""
    folder = first.with_name("2026-01-10_11-00-00")
    folder.mkdir()
    for path in first.iterdir():
        (folder / path.name).write_bytes(path.read_bytes())
    meta = folder / "snapshot-meta.json"
    data = json.loads(meta.read_text(encoding="utf-8"))
    data.update(snapshot_id=folder.name, started_at=records.at(3600), ended_at=records.at(3606))
    meta.write_text(json.dumps(data), encoding="utf-8")
    return folder


def test_there_is_no_link_where_there_is_no_package():
    """A session that is recording, and a single scan; from there to a
    session that has ended the link comes, and goes again."""
    records.session()
    write_imported_scan(json.dumps(records.scan(9, 60).to_record()).encode(), datetime(2026, 1, 11, 9, 0, 0))
    with TestClient(create_app(MockScanner())) as client:
        started = client.post("/api/autoscan", json={"action": "start", "minutes": 60, "interval_minutes": 60,
                                                     "formats": ["json"]})
        running = started.json()["session"]["session_id"]
        out = render(session_page(running), OPEN_SESSION + f"""
    const state = () => [shown("history-package"), shown("history-package-note")].map(Boolean);
    const open = async (ref) => {{
      const title = shown("history-selected-name");
      w.location.hash = "#/history/" + encodeURIComponent(ref);
      await wait(() => shown("history-selected-name") !== title);
    }};
    out.running = state();
    await open("local:{records.SESSION}");
    out.ended = state();
    await open("imported:2026-01-11_09-00-00.json");
    out.single = state();
""", app=client.app)
        client.post("/api/autoscan", json={"action": "stop"})
    assert (out["running"], out["ended"], out["single"]) == ([False, False], [True, True], [False, False])


REFUSED = {"package_too_large": "web.package_too_large", "record_running": "web.package_record_running",
           "no_readable_scan": "web.package_no_readable_scan", "record_missing": "web.record_missing"}


@pytest.mark.parametrize("page", ["session", "snapshot", "walktest"])
def test_a_refusal_is_read_on_the_page(words, monkeypatch, page):
    """Each click is refused for the next reason; the page stays, and no link
    is followed."""
    if page == "session":
        records.session()
        src, opened, link, error = session_page(), OPEN_SESSION, "#history-package", "history-package-error"
    elif page == "walktest":
        src, opened, link, error = (walktest_page(records.walktest()), OPEN_WALKTEST, "#walktests-package",
                                    "walktests-package-error")
    else:
        src, opened, link, error = (snapshot_page(_snapshot()), OPEN_AREA, "#snapshots-sources-table a.download",
                                    "snapshots-package-error")
    codes = iter(REFUSED)

    def refuse(*_args, **_kwargs):
        raise package.PackageRefused(next(codes))

    monkeypatch.setattr(web_app, f"{page}_package", refuse)
    out = render(src, opened + f"""
    const before = w.location.href;
    out.errors = [];
    for (let n = 0; n < {len(REFUSED)}; n += 1) {{
      d.querySelector("{link}").click();
      await settled("{error}");
      out.errors.push(shown("{error}"));
    }}
    out.stayed = w.location.href === before;
""")
    assert out == {"errors": [words(key) for key in REFUSED.values()], "stayed": True, "followed": []}


def test_a_server_that_is_gone_is_said():
    records.session()
    out = render(session_page(), OPEN_SESSION + """
    w.fetch = async () => { throw new TypeError("gone"); };
    d.getElementById("history-package").click();
    await settled("history-package-error");
    out.error = shown("history-package-error");
""")
    assert out["error"] == i18n.t("web.error_unreachable", message="gone")


def test_a_narrow_window_keeps_the_heading_and_the_table_whole(words):
    """At every width the link is inside the page, on one line and not over
    the title, and the page runs no wider than without it (at 390 px the page
    header already does)."""
    records.session()
    at_each_width = """
    const box = (e) => { const r = e.getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; };
    out.at = {};
    const mine = [...d.querySelectorAll(MINE)];
    for (const width of WIDTHS) {
      w.frameElement.style.width = width + "px";
      await settle();
      const now = out.at[width] = { page: d.documentElement.clientWidth, runs: d.documentElement.scrollWidth,
                                    boxes: BOXES.map((it) => box(d.querySelector(it))) };
      for (const e of mine) e.hidden = true;
      now.without = d.documentElement.scrollWidth;
      for (const e of mine) e.hidden = false;
    }
""".replace("WIDTHS", json.dumps(WIDTHS))
    pages = (
        (session_page(), OPEN_SESSION, "#history-package, #history-package-note",
         ["#history-package", "#history-selected-name", "#history-package-note"]),
        (snapshot_page(_snapshot()), OPEN_AREA, "#snapshots-package-note, #snapshots-sources a.download",
         ["#snapshots-sources .table-scroll", "#snapshots-package-note"]),
        (walktest_page(records.walktest("Other Site")), OPEN_WALKTEST, "#walktests-package, #walktests-package-note",
         ["#walktests-package", "#walktests-end-title", "#walktests-package-note"]))
    for src, opened, mine, boxes in pages:
        out = render(src, opened + at_each_width.replace("MINE", json.dumps(mine)).replace("BOXES", json.dumps(boxes)))
        assert len(out["at"]) == len(WIDTHS)
        for width, now in out["at"].items():
            assert now["runs"] <= max(now["without"], now["page"]), (width, now)
            assert all(left >= 0 and right <= now["page"] for left, _top, right, _bottom in now["boxes"]), (width, now)
            if len(boxes) == 3:
                link, title, _note = now["boxes"]
                assert title[2] <= link[0] or title[3] <= link[1], (width, now)
                assert link[3] - link[1] < 40, (width, now)


def test_a_finished_snapshot_that_the_report_leaves_out_has_the_link_too(words):
    """No source at all here: the reason and the link stand in the list of
    those left out, and what a package is stays said once. A snapshot whose
    file is damaged is listed without a link."""
    left_out = records.snapshot(measured=2)   # networks without a time of hearing
    damaged = _another_snapshot(left_out)
    (damaged / "scan_01.json").write_text("{", encoding="utf-8")
    app = create_app(MockScanner())
    out = render(snapshot_page(left_out), SEEN + """
    await wait(() => d.querySelector("#snapshots-excluded-table tbody tr"));
    out.rows = [...d.querySelectorAll("#snapshots-excluded-table tbody tr")].map(
      (tr) => [...tr.cells].map((cell) => cell.textContent));
    out.sources = d.querySelectorAll("#snapshots-sources-table tbody tr").length;
    out.note = shown("snapshots-package-note");
    d.querySelector("#snapshots-excluded-table a.download").click();
    await wait(() => out.followed.length);
    out.error = shown("snapshots-excluded-package-error");
""", app=app)
    assert sorted(out["rows"]) == sorted([
        [left_out.name, words("web.snapshots_excluded_no_boottime"), words("web.package_download")],
        [damaged.name, words("web.snapshots_excluded_file_not_json"), ""]])
    assert out["note"] == words("web.package_hint_snapshot") + " " + words("web.package_warning")
    assert (out["sources"], out["error"]) == (0, None)
    assert saved(app, out["followed"]) == snapshot_package(*records.ids(left_out)).data


def test_a_refusal_of_one_left_out_is_read_beside_it(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise package.PackageRefused("package_too_large")

    folder = records.snapshot(measured=2)
    monkeypatch.setattr(web_app, "snapshot_package", refuse)
    out = render(snapshot_page(folder), SEEN + """
    await wait(() => d.querySelector("#snapshots-excluded-table a.download"));
    d.querySelector("#snapshots-excluded-table a.download").click();
    await settled("snapshots-excluded-package-error");
    out.error = shown("snapshots-excluded-package-error");
""")
    assert out == {"error": i18n.t("web.package_too_large"), "followed": []}
