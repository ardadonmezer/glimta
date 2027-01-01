"""How the page says a failure:
functions lifted from index.html, run for real in a headless browser
against a scripted fetch. Every sentence is an existing key - t() here is
a stub that answers with the key, so the assertions name the key."""

from __future__ import annotations

import json

from test_web_api import INDEX_HTML, _arrow_listener_body, _eval_index_js

_T_STUB = "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
_TICK = "const tick = () => new Promise((r) => setTimeout(r, 5));\n"


def _done(out_expr: str = "out") -> str:
    """The async scenarios overwrite the harness's own output once finished
    (the _OFFER_PRELUDE trick in test_web_api.py)."""
    return f"  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({out_expr})]);\n"


# --- a grant the server refused is said, and goes no further -----------------

_AUTHORIZE_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<div id=\"offer\" hidden><button id=\"grant\"></button><button id=\"skip\"></button></div>"
    "<div id=\"offer-error\" hidden></div><div id=\"footer-error\" hidden></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _T_STUB + _TICK +
    "let refreshed = 0;\nfunction refreshAuthorizeStatus() { refreshed += 1; }\n"
    "function selectedInterface() { return null; }\n"  # no card selected: the GET names none
    "let answer = null;\n"
    "window.fetch = async (url, opts) => {\n"
    "  if (!opts || opts.method !== 'POST') return { ok: true, json: async () => ({ active: false }) };\n"
    "  if (answer === 'down') throw new TypeError('Failed to fetch');\n"
    "  if (answer === 'refused') return { ok: false, status: 503,\n"
    "    json: async () => ({ error: 'authentication was refused or cancelled' }) };\n"
    "  if (answer === 'bare') return { ok: false, status: 500, json: async () => { throw new SyntaxError('x'); } };\n"
    "  return { ok: true, status: 200, json: async () => ({ active: true }) };\n"
    "};\n"
    "let proceeded = 0;\n"
    "const maybeOffer = bindAuthorizeOffer({ offer: 'offer', grant: 'grant', skip: 'skip',\n"
    "  proceed: () => { proceeded += 1; }, error: 'offer-error' });\n"
    "(async () => {\n"
    "  const out = {};\n"
    "  const box = el('offer-error');\n"
    "  answer = 'refused';\n"
    "  await maybeOffer(); el('grant').click(); await tick(); await tick();\n"
    "  out.refused = [box.hidden, box.textContent, proceeded, refreshed];\n"
    "  answer = 'ok';\n"
    "  await maybeOffer(); el('grant').click(); await tick(); await tick();\n"
    "  out.granted = [box.hidden, proceeded];\n"
    "  answer = 'down';\n"
    "  out.downReturned = await authorizeCommand('revoke', 'footer-error');\n"
    "  out.down = [el('footer-error').hidden, el('footer-error').textContent];\n"
    "  answer = 'bare';\n"
    "  out.bareReturned = await authorizeCommand('grant', 'footer-error');\n"
    "  out.bare = el('footer-error').textContent;\n"
    "  answer = 'ok';\n"
    "  out.okReturned = await authorizeCommand('grant', 'footer-error');\n"
    "  out.okHidden = el('footer-error').hidden;\n"
    "  out.noBox = await authorizeCommand('grant');\n"
    + _done() +
    "})();\n"
)


def test_a_refused_grant_is_said_in_the_flows_box_and_does_not_proceed():
    """The server's own sentence in the flow's error box; Start is not taken
    on a grant that did not happen. A grant that went through proceeds and
    clears the box; a network failure and a body-less 500 have the existing
    "could not reach the server" sentence."""
    out = json.loads(_eval_index_js(("bindAuthorizeOffer", "grantWorthOffering", "authorizeCommand", "authorizeStatusUrl"), ["0"],
                                    prelude=_AUTHORIZE_PRELUDE)[0])
    assert out["refused"] == [False, "authentication was refused or cancelled", 0, 1]
    assert out["granted"] == [True, 1]
    assert out["downReturned"] is False
    assert out["down"] == [False, 'web.error_unreachable {"message":"Failed to fetch"}']
    assert out["bareReturned"] is False
    assert out["bare"] == 'web.error_unreachable {"message":"500"}'
    assert out["okReturned"] is True and out["okHidden"] is True
    assert out["noBox"] is True


def test_every_grant_caller_names_its_box():
    src = INDEX_HTML.read_text(encoding="utf-8")
    for binding, box in (("const maybeOfferAutoscanAuthorize", "autoscan-error"),
                         ("const maybeOfferSnapshotAuthorize", "snapshots-area-error"),
                         ("const maybeOfferWalktestAuthorize", "walktests-settings-error")):
        start = src.index(binding)
        assert f'error: "{box}",' in src[start:src.index("});", start)], binding
    assert 'authorizeCommand("grant", "snapshots-run-error")' in src
    assert 'authorizeCommand("grant", "error")' in src and 'authorizeCommand("revoke", "error")' in src
    for box in ("autoscan-error", "snapshots-area-error", "walktests-settings-error",
                "snapshots-run-error", "error"):
        assert f'id="{box}"' in src, box


# --- Hedy's measuring poll survives a failed request -------------------------

_HEDY_POLL_PRELUDE = (
    "const HEDY_POLL_MS = 60000;\n"
    "const HEDY = { poll: null, inFlight: false,\n"
    "  current: { id: 'c1', items: [{ type: 'tool_request', state: 'measuring' }] } };\n"
    "let rendered = 0;\nfunction hedyRenderConversation() { rendered += 1; }\n"
    "function hedyLoadList() {}\n"
    "window.fetch = async () => { throw new TypeError('Failed to fetch'); };\n"
    "(async () => {\n"
    "  const out = {};\n"
    "  try { await hedyPoll(); out.threw = false; } catch (err) { out.threw = true; }\n"
    "  out.rescheduled = HEDY.poll !== null;\n"
    "  out.rendered = rendered;\n"
    "  clearTimeout(HEDY.poll);\n"
    + _done() +
    "})();\n"
)


def test_a_failed_hedy_poll_schedules_the_next_one():
    """It used to throw out of hedyPoll before rescheduling: one failed
    request while measuring, and the page said "measuring" for good."""
    out = json.loads(_eval_index_js(("hedyPoll", "hedySchedulePoll", "hedyMeasuring", "hedyApi"),
                                    ["0"], prelude=_HEDY_POLL_PRELUDE)[0])
    assert out == {"threw": False, "rescheduled": True, "rendered": 0}


# --- the connection panel says what the server said, and nothing around it ----


def _poll_link(answer: str) -> list:
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', '<p id=\"link-error\" hidden></p>');\n"
        "const el = (id) => document.getElementById(id);\n"
        + _T_STUB +
        "let LINK = null, linkInterface = null, scanBlock = null, linkRefusedFor = null; const shown = [];\n"
        "function showLinkError(message) { shown.push(message); }\n"
        "function syncLiveInterfaces() {}\nfunction renderLink() { shown.push('rendered'); }\n"
        f"window.fetch = async () => {{ {answer} }};\n"
        "(async () => {\n  await pollLink();\n" + _done("shown") + "})();\n"
    )
    return json.loads(_eval_index_js(("pollLink",), ["0"], prelude=prelude)[0])


def test_the_connection_panel_shows_the_servers_sentence_alone():
    assert _poll_link("return { ok: false, status: 503, json: async () => ({ error: 'Synth sentence.' }) };") \
        == ["Synth sentence."]


def test_the_connection_panel_has_a_sentence_for_a_failure_without_one():
    assert _poll_link("return { ok: false, status: 500, json: async () => ({}) };") == ["error.link_unreadable"]


def test_the_connection_panel_says_when_the_server_did_not_answer():
    assert _poll_link("throw new TypeError('Failed to fetch');") == ['web.error_link {"message":"Failed to fetch"}']


# --- auto-scan and snapshot polls say when the server is gone ----------------

_POLLS_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<p id=\"autoscan-unreachable\" hidden></p><p id=\"snapshots-run-unreachable\" hidden></p>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _T_STUB +
    "const WALKTEST_UNREACHABLE_AFTER = 5;\n"
    "let autoscanPollFailures = 0;\nlet snapshotPollFailures = 0;\n"
    "let renders = 0;\n"
    "function renderAutoscan() { renders += 1; }\nfunction renderSnapshotRun() { renders += 1; }\n"
    "let mode = 'down';\n"
    "window.fetch = async () => {\n"
    "  if (mode === 'down') throw new TypeError('Failed to fetch');\n"
    "  if (mode === '500') return { ok: false, status: 500, json: async () => ({}) };\n"
    "  return { ok: true, status: 200, json: async () => ({}) };\n"
    "};\n"
    "async function run(poll, id) {\n"
    "  const note = el(id);\n"
    "  const seen = [];\n"
    "  mode = 'down';\n"
    "  for (let i = 0; i < 4; i++) await poll();\n"
    "  seen.push(note.hidden);\n"
    "  mode = '500';\n"
    "  await poll();\n"
    "  seen.push(note.hidden, note.textContent);\n"
    "  mode = 'up';\n"
    "  await poll();\n"
    "  seen.push(note.hidden);\n"
    "  mode = 'down';\n"
    "  await poll();\n"
    "  seen.push(note.hidden);\n"
    "  return seen;\n"
    "}\n"
    "(async () => {\n"
    "  const out = {};\n"
    "  out.autoscan = await run(pollAutoscan, 'autoscan-unreachable');\n"
    "  out.snapshot = await run(pollSnapshotRun, 'snapshots-run-unreachable');\n"
    "  out.renders = renders;\n"
    + _done() +
    "})();\n"
)


def test_the_autoscan_and_snapshot_polls_say_after_five_failures_that_the_server_is_gone():
    """The walk-test poll's rule on the other two: four failures say
    nothing, the fifth in a row (a 5xx counts) shows the note, a success
    clears it and the count. They used to keep the last state on screen."""
    out = json.loads(_eval_index_js(("pollAutoscan", "pollSnapshotRun", "showUnreachable"),
                                    ["0"], prelude=_POLLS_PRELUDE)[0])
    expected = [True, False, "web.walktest_unreachable", True, True]
    assert out["autoscan"] == expected
    assert out["snapshot"] == expected
    assert out["renders"] == 2


# --- a Stop the server did not take is said ----------------------------------


def test_the_snapshot_stop_button_says_a_stop_that_did_not_land():
    src = INDEX_HTML.read_text(encoding="utf-8")
    anchor = 'el("snapshots-run-stop").addEventListener("click", async () => {'
    listener = anchor + _arrow_listener_body(src, anchor) + "});\n"
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<button id=\"snapshots-run-stop\"></button><div id=\"snapshots-run-error\" hidden></div>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _T_STUB + _TICK +
        "let mode = 'refused';\nconst posts = [];\n"
        "window.fetch = async (url, opts) => {\n"
        "  posts.push([url, opts.method, opts.body]);\n"
        "  if (mode === 'down') throw new TypeError('Failed to fetch');\n"
        "  if (mode === 'refused') return { ok: false, status: 409, json: async () => ({ error: 'No snapshot is running.' }) };\n"
        "  return { ok: true, status: 200, json: async () => ({}) };\n"
        "};\n"
        + listener +
        "(async () => {\n"
        "  const out = {};\n"
        "  const box = el('snapshots-run-error');\n"
        "  el('snapshots-run-stop').click(); await tick();\n"
        "  out.refused = [box.hidden, box.textContent];\n"
        "  mode = 'down'; el('snapshots-run-stop').click(); await tick();\n"
        "  out.down = [box.hidden, box.textContent];\n"
        "  mode = 'ok'; el('snapshots-run-stop').click(); await tick();\n"
        "  out.ok = box.hidden;\n"
        "  out.posts = posts;\n"
        + _done() +
        "})();\n"
    )
    out = json.loads(_eval_index_js(("walktestShowError",), ["0"], prelude=prelude)[0])
    assert out["refused"] == [False, "No snapshot is running."]
    assert out["down"] == [False, 'web.error_unreachable {"message":"Failed to fetch"}']
    assert out["ok"] is True
    assert out["posts"] == [["/api/snapshots/run", "POST", '{"action":"stop"}']] * 3


# --- a list the server could not give is not an empty list -------------------

_LISTS_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<div id=\"walktests-entry-error\" hidden></div><div id=\"walktests-list\"></div>"
    "<p id=\"walktests-list-empty\" hidden></p>"
    "<p id=\"hedy-error\" hidden></p><p id=\"hedy-list-empty\" hidden></p>"
    "<div id=\"snapshots-site-error\" hidden></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _T_STUB +
    # what the listed functions call besides each other
    "function stopWalktestPolling() {}\nfunction walktestNavigate() {}\nfunction walktestHash() { return ''; }\n"
    "function showWalktestScreen() {}\nfunction _loadingSign() { return document.createElement('span'); }\n"
    "function renderWalktestEntryBusy() {}\n"
    "let walktestEntryList = [];\nlet walktestDeleteConfirming = null;\n"
    # the empty-sign rule of the real renderers, and nothing else
    "function renderWalktestList(list) { el('walktests-list-empty').hidden = list.length > 0; }\n"
    "const HEDY = { list: [] };\n"
    "function renderHedyList() { el('hedy-list-empty').hidden = HEDY.list.length > 0; }\n"
    "let currentSiteId = null, defaultSiteId = null, snapshotSites = [];\n"
    "let picked = null;\n"
    "function settleSite(sites) { return null; }\nfunction snapshotsRoute() { return null; }\n"
    "function renderSnapshotSitePicker(sites) { picked = sites; }\nfunction loadSnapshotsAreas() {}\n"
    "let mode = '500';\n"
    "window.fetch = async (url) => {\n"
    "  if (mode === 'down') throw new TypeError('Failed to fetch');\n"
    "  if (mode === '500') return { ok: false, status: 500, json: async () => { throw new SyntaxError('x'); } };\n"
    "  if (url === '/api/walktests') return { ok: true, status: 200, json: async () => ({ walktests: [] }) };\n"
    "  if (url === '/api/hedy/conversations') return { ok: true, status: 200, json: async () => ({ conversations: [] }) };\n"
    "  return { ok: true, status: 200, json: async () => ({}) };\n"
    "};\n"
    "const shown = (id) => [el(id).hidden, el(id).textContent];\n"
    "(async () => {\n"
    "  const out = {};\n"
    "  await loadWalktestEntry({ fromHistory: true });\n"
    "  out.walktest500 = [shown('walktests-entry-error'), el('walktests-list-empty').hidden];\n"
    "  await hedyLoadList();\n"
    "  out.hedy500 = [shown('hedy-error'), el('hedy-list-empty').hidden];\n"
    "  await loadSites();\n"
    "  out.sites500 = [shown('snapshots-site-error'), picked];\n"
    "  mode = 'down';\n"
    "  await hedyLoadList();\n"
    "  out.hedyDown = shown('hedy-error');\n"
    "  mode = 'up';\n"
    "  el('hedy-error').hidden = true;\n"
    "  await loadWalktestEntry({ fromHistory: true });\n"
    "  out.walktestEmpty = [el('walktests-entry-error').hidden, el('walktests-list-empty').hidden];\n"
    "  await hedyLoadList();\n"
    "  out.hedyEmpty = [el('hedy-error').hidden, el('hedy-list-empty').hidden];\n"
    + _done() +
    "})();\n"
)


def test_a_list_the_server_could_not_give_is_an_error_not_an_empty_list():
    """A 5xx used to read as "no walk-tests yet" / "no conversations yet";
    the sites list failing silently looked like a single site. Now each
    says the failure in its existing box, with its existing sentence, and
    the empty-list sign stays down. A real empty list still shows it."""
    out = json.loads(_eval_index_js(
        ("loadWalktestEntry", "walktestShowError", "hedyLoadList", "hedyApi", "hedyShowError",
         "hedyErrorParams", "loadSites"),
        ["0"], prelude=_LISTS_PRELUDE)[0])
    assert out["walktest500"] == [[False, 'web.error_unreachable {"message":"500"}'], True]
    assert out["hedy500"] == [[False, "web.hedy_error_our_side {}"], True]
    assert out["sites500"] == [[False, 'web.error_unreachable {"message":"500"}'], []]
    assert out["hedyDown"] == [False, 'web.error_unreachable {"message":"Failed to fetch"}']
    assert out["walktestEmpty"] == [True, False]
    assert out["hedyEmpty"] == [True, False]
