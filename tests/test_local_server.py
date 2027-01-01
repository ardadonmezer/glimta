"""glimta.web.serve.open_server(): the server in the caller's own process.

A window that has the server in its own process starts it, waits for it and
ends it from code. Served for real here, on free ports, with the mock
scanner: what is under test is the start, the end, and what the end leaves
behind - the records, the port, the threads.
"""

from __future__ import annotations

import html as _html
import json
import logging
import re
import signal
import socket
import threading
import time
import urllib.error
import urllib.request
from logging.handlers import MemoryHandler

import pytest
from fastapi.responses import HTMLResponse
from fastapi.testclient import TestClient

from glimta.core.recording import scans_root
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import sites_root
from glimta.web import app as web_app
from glimta.web import serve

from browser_run import launch
from scanner_seam import build_with
from test_license_page import serving

ARGS = ["--mock", "--edition", "community", "--no-browser"]
KINDS = ("autoscan", "snapshot", "walktest")


def _ask(url: str, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=20) as reply:
        return json.loads(reply.read())


def _until(predicate, timeout=15.0):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "it never became true"
        time.sleep(0.01)


def _our_threads() -> set[threading.Thread]:
    """The threads a server can have: its own and the application's, all
    named glimta-*, and the web framework's workers."""
    return {t for t in threading.enumerate() if t.name.startswith(("glimta-", "AnyIO"))}


@pytest.fixture(autouse=True)
def _records_of_its_own(monkeypatch, tmp_path):
    for name in ("XDG_DATA_HOME", "GLIMTA_RECORDS_DIR"):
        monkeypatch.setenv(name, str(tmp_path / "data"))


@pytest.fixture
def opened(_records_of_its_own):
    """open_server(), with every server ended before the test's data folder
    goes away: one that lived on would write somewhere else."""
    servers, before = [], _our_threads()

    def make(*argv: str, port: int = 0) -> serve.LocalServer:
        servers.append(serve.open_server([*ARGS, "--port", str(port), *argv]))
        return servers[-1]

    yield make
    assert all([server.stop(30) for server in servers]), "a server outlived its test"
    _until(lambda: _our_threads() <= before)


@pytest.fixture
def heard(monkeypatch):
    calls = []
    monkeypatch.setattr(MockScanner, "activity_listener", staticmethod(lambda *call: calls.append(call)),
                        raising=False)
    return calls


@pytest.fixture
def slow_scans(monkeypatch):
    """A scan takes a moment, as on a card: a snapshot of eleven is not over
    before it can be stopped."""
    scan = MockScanner.scan

    def slow(self, *args, **kwargs):
        time.sleep(0.2)
        return scan(self, *args, **kwargs)

    monkeypatch.setattr(MockScanner, "scan", slow)


def _begin(kind: str, post) -> None:
    if kind == "autoscan":
        post("/api/autoscan", {"action": "start", "interval_minutes": 60, "formats": ["json"]})
        return
    area = post("/api/snapshots", {"action": "create_area", "name": "Room"})["area_id"]
    if kind == "snapshot":
        post("/api/snapshots/run", {"action": "start", "area_id": area, "formats": ["json"]})
    else:
        post("/api/walktests/run", {"area_ids": [area], "ceiling_s": 100.0, "environment_scan": False,
                                    "capture_mode": "single"})


def _read(path) -> str:
    """The file, also when it is being replaced: Windows refuses a reader
    for that moment."""
    deadline = time.monotonic() + 5
    while True:
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.01)


def _record(kind: str) -> dict | None:
    """How the one record of `kind` says it ended, None without a record: a
    snapshot that is stopped leaves none."""
    name = {"autoscan": "session", "snapshot": "snapshot", "walktest": "walktest"}[kind]
    top = scans_root() if kind == "autoscan" else sites_root()
    found = [json.loads(_read(path)) for path in top.rglob(f"{name}-meta.json")]
    assert len(found) < 2
    return {key: found[0].get(key) for key in ("status", "abort_reason")} if found else None


def _is_running(kind: str) -> bool:
    return (_record(kind) or {}).get("status") == "running"


#: What the shutdown leaves of each, as it did before there was a stop().
ENDED = {
    "autoscan": {"status": "stopped", "abort_reason": None},
    "snapshot": None,
    "walktest": {"status": "aborted", "abort_reason": "user_stop"},
}


# --- start and stop -----------------------------------------------------------------


def test_it_starts_answers_stops_and_starts_again_on_the_same_port(opened):
    before = _our_threads()
    first = opened()
    assert not first.running
    assert first.start() is first
    assert first.wait_ready(20) and first.running
    assert first.host == "127.0.0.1" and first.port > 0
    assert first.url == f"http://127.0.0.1:{first.port}/"
    assert serve.running_glimta(first.url, timeout=10)

    assert first.stop() is True
    assert not first.running and not first.wait_ready(0)
    assert _our_threads() <= before
    with socket.socket() as probe:
        assert probe.connect_ex(("127.0.0.1", first.port)) != 0

    second = opened(port=first.port).start()
    assert second.port == first.port
    assert second.wait_ready(20) and serve.running_glimta(second.url, timeout=10)


@pytest.mark.parametrize("kind", KINDS)
def test_a_running_activity_ends_as_the_servers_own_shutdown_ends_it(opened, heard, slow_scans, kind, monkeypatch,
                                                                     tmp_path):
    server = opened().start()
    assert server.wait_ready(20)
    _begin(kind, lambda path, body: _ask(server.url[:-1] + path, body))
    assert getattr(server.app.state, kind).active
    _until(lambda: _is_running(kind))  # the activity's own thread writes it
    assert server.stop() is True
    assert _record(kind) == ENDED[kind]
    assert heard == [(kind, True), (kind, False)]

    # The same activity, ended by the application's shutdown alone.
    for name in ("XDG_DATA_HOME", "GLIMTA_RECORDS_DIR"):
        monkeypatch.setenv(name, str(tmp_path / "other"))
    with TestClient(web_app.create_app(MockScanner())) as client:
        _begin(kind, lambda path, body: client.post(path, json=body).json())
        _until(lambda: _is_running(kind))
    assert _record(kind) == ENDED[kind]


def test_a_scan_that_does_not_return_is_said_and_its_record_still_ends(opened, heard, monkeypatch):
    """stop() cannot interrupt a scan command. It says so in its time, the
    shutdown goes on without the scan, and the record gets its end once the
    command is back."""
    release, scan = threading.Event(), MockScanner.scan

    def stuck(self, *args, **kwargs):
        release.wait(60)
        return scan(self, *args, **kwargs)

    monkeypatch.setattr(MockScanner, "scan", stuck)
    server = opened().start()
    try:
        assert server.wait_ready(20)
        _begin("autoscan", lambda path, body: _ask(server.url[:-1] + path, body))
        _until(lambda: _is_running("autoscan"))
        began = time.monotonic()
        assert server.stop(timeout=8) is False
        assert time.monotonic() - began < 12
        assert not server.running  # the server itself is over
        assert heard == [("autoscan", True), ("autoscan", False)]
        assert _record("autoscan")["status"] == "running"
    finally:
        release.set()
    assert server.stop() is True
    assert _record("autoscan")["status"] == "stopped"
    assert heard == [("autoscan", True), ("autoscan", False)]


def test_a_request_that_takes_long_does_not_keep_the_shutdown_from_the_records(opened, monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(MockScanner, "interfaces", lambda self: release.wait(60) and [])
    server = opened().start()
    asking = threading.Thread(target=lambda: pytest.raises(OSError, _ask, server.url + "api/interfaces"))
    try:
        assert server.wait_ready(20)
        _begin("walktest", lambda path, body: _ask(server.url[:-1] + path, body))
        _until(lambda: _is_running("walktest"))
        asking.start()
        time.sleep(0.3)
        assert server.stop(timeout=serve.OPEN_REQUESTS_GRACE + 5) is False
        assert _record("walktest")["status"] == "aborted"
    finally:
        release.set()
        asking.join(20)
    assert server.stop() is True


# --- stop(), whenever and from wherever -----------------------------------------------


def test_stop_twice_and_from_two_threads(opened):
    server = opened().start()
    assert server.wait_ready(20)
    answers = []
    threads = [threading.Thread(target=lambda: answers.append(server.stop())) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert answers == [True, True]
    assert server.stop() is True


def test_stop_before_ready_and_before_start(opened):
    early = opened().start()
    assert early.stop() is True and not early.running

    never = opened()
    assert never.stop() is True
    assert never.start().running is False  # nothing is served after a stop
    assert never.wait_ready(5) is False and never.run() == 0
    # Both ports are free again.
    for server in (early, never):
        serve.bind("127.0.0.1", server.port).close()


@pytest.mark.parametrize("where", ["the serving thread", "a request's thread"])
def test_stop_from_inside_does_not_wait_for_itself(opened, where):
    server = opened()
    if where == "the serving thread":
        @server.app.get("/stop-from-inside")
        async def inside():
            return {"done": server.stop()}
    else:
        @server.app.get("/stop-from-inside")
        def inside():
            return {"done": server.stop(timeout=0.5)}
    assert server.start().wait_ready(20)
    assert _ask(server.url + "stop-from-inside") == {"done": False}
    _until(lambda: not server.running)


def test_from_a_thread_that_is_not_the_main_one(opened):
    """No signal handler is installed: Ctrl-C stays with the main thread."""
    handlers = {name: signal.getsignal(getattr(signal, name)) for name in ("SIGINT", "SIGTERM")}
    seen = {}

    def elsewhere():
        server = opened().start()
        seen["ready"] = server.wait_ready(20)
        seen["answers"] = serve.running_glimta(server.url, timeout=10)
        seen["handlers"] = {name: signal.getsignal(getattr(signal, name)) for name in handlers}
        seen["stopped"] = server.stop()

    thread = threading.Thread(target=elsewhere)
    thread.start()
    thread.join(60)
    assert seen == {"ready": True, "answers": True, "handlers": handlers, "stopped": True}


def test_run_in_one_thread_is_ended_by_stop_in_another(opened):
    """run() is what the command calls; stop() ends it with exit code 0."""
    server, codes = opened(), []
    thread = threading.Thread(target=lambda: codes.append(server.run()))
    thread.start()
    assert server.wait_ready(20)
    assert server.stop() is True
    thread.join(10)
    assert codes == [0]


# --- what can go wrong ------------------------------------------------------------------


def test_a_server_that_cannot_start_is_not_waited_for(opened, monkeypatch, caplog):
    def fails():
        raise OSError("no room")

    monkeypatch.setattr(web_app, "ensure_default_site", fails)
    server = opened().start()
    began = time.monotonic()
    assert server.wait_ready(30) is False
    assert time.monotonic() - began < 20
    assert not server.running and server.stop() is True
    assert "the server ended" in caplog.text and "no room" not in "".join(
        r.getMessage() for r in caplog.records if r.name.startswith("glimta"))
    serve.bind("127.0.0.1", server.port).close()


def test_a_port_that_is_taken_is_an_exception_with_the_commands_exit_code(opened):
    running = opened().start()
    assert running.wait_ready(20)
    with pytest.raises(serve.NotStarted) as there:
        opened(port=running.port)
    assert (there.value.exit_code, there.value.reason, there.value.running_url) == (
        0, "already_running", running.url)

    with socket.socket() as holder:
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        with pytest.raises(serve.NotStarted) as taken:
            opened(port=holder.getsockname()[1])
    assert (taken.value.exit_code, taken.value.reason, taken.value.running_url) == (1, "port_in_use", None)


def test_the_last_log_line_is_written_out(opened):
    """A package's handler may hold lines back; the end writes them."""
    written = []

    class Kept(logging.Handler):
        def emit(self, record):
            written.append(record.getMessage())

    # After open_server(): uvicorn's logging setup, part of it, closes every
    # handler that exists by then.
    server = opened()
    holding, logger = MemoryHandler(1000, flushLevel=logging.CRITICAL, target=Kept()), logging.getLogger("glimta")
    logger.addHandler(holding)
    try:
        assert server.start().wait_ready(20)
        logging.getLogger("glimta.web.walktest_runner").warning("the last line")
        assert written == []
        assert server.stop() is True
        assert written == ["the last line"]
    finally:
        logger.removeHandler(holding)


# --- the first question to the cards does not hold the start ---------------------------


class SlowCards(MockScanner):
    """A system that answers about its cards when it is let to - as one that
    asks the person first - and says how often it was asked."""

    def __init__(self) -> None:
        super().__init__()
        self.answered = threading.Event()
        self.asked = threading.Event()

    def list_interfaces(self):
        self.asked.set()
        assert self.answered.wait(60)
        return super().list_interfaces()

    def resolve_interface(self, requested=None):
        self.list_interfaces()
        return super().resolve_interface(requested)

    def setting_with_route(self, interface):
        return f"the setting, {interface}"


@pytest.fixture
def slow_cards(monkeypatch):
    scanner = SlowCards()
    build_with(monkeypatch, lambda settings: scanner)
    yield scanner
    scanner.answered.set()


@pytest.fixture
def as_the_command(opened, monkeypatch):
    """main() in a thread, and the server it opened."""
    threads = []

    def run(*argv: str) -> serve.LocalServer:
        made, open_server = [], serve.open_server
        monkeypatch.setattr(serve, "open_server", lambda argv: made.append(open_server(argv)) or made[-1])
        threads.append(threading.Thread(target=serve.main, args=(
            ["--edition", "community", "--no-browser", "--port", "0", *argv],)))
        threads[-1].start()
        _until(lambda: made)
        servers.append(made[0])
        return made[0]

    servers = []
    yield run
    for server in servers:
        assert server.stop(30)
    for thread in threads:
        thread.join(20)


def test_the_server_answers_before_the_card_list_is_there(slow_cards, monkeypatch, opened):
    server = serve.open_server(["--edition", "community", "--no-browser", "--port", "0"])
    try:
        assert server.start().wait_ready(20)
        assert not slow_cards.asked.is_set()  # nobody asked for a card yet
        cards = []
        page = threading.Thread(target=lambda: cards.append(_ask(server.url + "api/interfaces")))
        page.start()
        assert slow_cards.asked.wait(20)
        assert serve.running_glimta(server.url, timeout=10) and not cards
        slow_cards.answered.set()
        page.join(20)
        assert cards[0]["interfaces"] and cards[0]["scan_interface"]
    finally:
        slow_cards.answered.set()
        assert server.stop(30)


def test_the_command_says_its_address_first_and_the_route_when_it_is_known(slow_cards, as_the_command, capsys):
    server = as_the_command()
    assert server.wait_ready(20) and slow_cards.asked.is_set()
    said = capsys.readouterr().err
    assert "Glimta: http://" in said and "Scans go through" not in said
    slow_cards.answered.set()
    _until(lambda: "Scans go through: the setting, " in (capsys.readouterr().err))


def test_a_card_list_that_is_there_at_once_keeps_the_order_of_the_lines(slow_cards, as_the_command, capsys):
    slow_cards.answered.set()
    assert as_the_command().wait_ready(20)
    lines = capsys.readouterr().err.splitlines()
    assert [line.split(":")[0] for line in lines] == ["Scans go through", "Glimta"]


def test_a_card_that_does_not_exist_is_said_where_it_was(slow_cards, as_the_command, capsys):
    """--interface with an unknown name never stopped the start: the command
    serves, names the setting without a card, and the scan says it."""
    slow_cards.answered.set()
    server = as_the_command("--interface", "nosuchcard0")
    assert server.wait_ready(20)
    assert "Scans go through: the setting, None" in capsys.readouterr().err
    with pytest.raises(urllib.error.HTTPError) as refused:
        _ask(server.url + "api/scan")
    answer = json.loads(refused.value.read())
    assert refused.value.code == 503 and answer["exit_code"] == 2 and "nosuchcard0" in answer["error"]


def test_the_page_waits_for_the_card_list_and_then_has_its_card():
    """While the system has not listed its cards the page says Loading and
    Scanning; then it scans on the card."""
    let_go = threading.Event()

    class Slow(MockScanner):
        def interfaces(self):
            assert let_go.wait(60)
            return super().interfaces()

    app = web_app.create_app(Slow())

    @app.post("/let-go")
    def go() -> dict:
        let_go.set()
        return {}

    @app.get("/harness", response_class=HTMLResponse)
    def harness() -> HTMLResponse:
        return HTMLResponse("""<!doctype html><body><pre id="o"></pre><iframe id="f" src="/"></iframe><script>
        const out = {}, frame = document.getElementById("f");
        const state = () => { const d = frame.contentDocument; return {
          meta: d.getElementById("meta").textContent, button: d.getElementById("rescan").textContent,
          rows: d.querySelectorAll("#table tbody tr").length, error: !d.getElementById("error").hidden }; };
        frame.addEventListener("load", async () => {
          out.before = state();
          await fetch("/let-go", { method: "POST" });
          while (!state().rows) await new Promise((r) => setTimeout(r, 50));
          out.after = state();
          document.getElementById("o").textContent = JSON.stringify(out); });</script>""")

    try:
        with serving(app, framed=True) as base:
            dom = launch(base + "/harness", budget=15000).stdout
    finally:
        let_go.set()
    out = json.loads(_html.unescape(re.search(r'<pre id="o">(.*?)</pre>', dom, re.S).group(1)))
    assert out["before"] == {"meta": "Loading", "button": "Scanning...", "rows": 0, "error": False}
    assert out["after"]["rows"] > 0 and out["after"]["button"] == "Rescan" and not out["after"]["error"]
