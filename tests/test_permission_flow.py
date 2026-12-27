"""A scanner says its permission flow; the web asks it, not polkit.

Scanner.permission_flow (glimta/core/scanner/base.py) is None by default: a
scanner with no way to hold a standing permission. The Linux scanner and
the mock answer a PolkitFlow (glimta/core/polkit_flow.py), which asks
glimta.core.authorize when it is asked - so a test that replaces
authorize.is_authorised or authorize.request_via_pkexec still reaches it -
and turns a failed grant or revoke into a PermissionFlowFailed with the id
of authorize.failure_reason. The flow is imported when it is asked for:
importing a scanner module, the CLI or the web app loads no authorisation
module (the Linux scanner's own module imports glimta.core.authorize for
its scan routes, as before).

glimta/web/app.py imports no authorisation module. GET /api/authorize asks
the scanner's flow (null without one); POST /api/authorize carries an
action out through it, and answers 400 for a scanner with no flow or an
action it does not list.

NEGATIVE CONTROL: make MockScanner.permission_flow answer None and
tests/test_authorize_api.py's grant and revoke tests fail (400).
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta import i18n
from glimta.core import authorize, permission_flow
from glimta.core import platform as client_platform
from glimta.core.permission_flow import PermissionFlow, PermissionFlowFailed
from glimta.core.polkit_flow import PolkitFlow
from glimta.core.scanner import base
from glimta.core.scanner.base import Scanner
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import RealScanner
from glimta.i18n import t
from glimta.web import app as web_app
from glimta.web.app import create_app
from test_authorize_failure_reason import CASES
from test_scanner_package_init import HELPER_MODULES, glimta_modules_after

ROOT = Path(__file__).resolve().parents[1]
LANGS = sorted(i18n.available())
NEW_MODULES = {"glimta.core.polkit_flow", "glimta.core.permission_flow"}


@pytest.fixture(autouse=True)
def _english():
    yield
    i18n.use("en")


class _Neutral(Scanner):
    """Only the abstract methods: the base's permission flow, which is none."""

    def list_interfaces(self):
        return []

    def resolve_interface(self, requested=None):
        return requested

    def source_label(self, interface):
        return "synth:neutral"

    def scan(self, requested=None):
        raise NotImplementedError

    def read_link(self, interface):
        raise NotImplementedError

    def stations(self, interface):
        return []


class _FlowLessMock(MockScanner):
    """The mock with the base's answer: no permission flow."""

    permission_flow = Scanner.permission_flow


def _real():
    return RealScanner(runner=lambda argv: (1, "", ""), exists=lambda _p: True, iw_path="iw",
                       sysfs_net="/nonexistent/glimta-sysfs", process_triple=lambda: "4242,123456,1000")


# --- the property --------------------------------------------------------------

def test_a_scanner_has_no_permission_flow_by_default():
    scanner = _Neutral()
    assert scanner.permission_flow is None
    with pytest.raises(AttributeError):
        scanner.permission_flow = PolkitFlow()


@pytest.mark.parametrize("platform", ["linux", "windows", "synth-platform"])
@pytest.mark.parametrize("make", [_real, MockScanner], ids=["real", "mock"])
def test_the_linux_scanner_and_the_mock_answer_the_polkit_flow_on_any_platform(make, platform, monkeypatch):
    monkeypatch.setattr(client_platform, "PLATFORM", platform)
    flow = make().permission_flow
    assert type(flow) is PolkitFlow
    assert isinstance(flow, PermissionFlow)


@pytest.mark.parametrize("module, cls", [("glimta.core.scanner.mock", "MockScanner"),
                                         ("glimta.core.scanner.real", "RealScanner")])
def test_the_flow_is_loaded_only_when_it_is_asked_for(module, cls):
    loaded = glimta_modules_after(
        f"from {module} import {cls}\n"
        "assert 'glimta.core.polkit_flow' not in sys.modules\n"
        "assert 'glimta.core.permission_flow' not in sys.modules\n"
        "flow = " + ("MockScanner()" if cls == "MockScanner" else
                     "RealScanner(exists=lambda _p: True, iw_path='iw')") + ".permission_flow\n"
        "assert type(flow).__name__ == 'PolkitFlow'\n")
    assert NEW_MODULES <= loaded


# --- PolkitFlow --------------------------------------------------------------------

def test_the_flow_asks_the_authorisation_module_when_it_is_asked(monkeypatch):
    """Replaced AFTER the flow exists, and still reached."""
    flow = MockScanner().permission_flow
    asked, steps = [], []
    monkeypatch.setattr(authorize, "is_authorised", lambda: asked.append(1) or "synth-answer")
    monkeypatch.setattr(authorize, "request_via_pkexec", lambda action: steps.append(action))
    monkeypatch.setattr(authorize, "ACTIONS", ("synth-a", "synth-b"))
    assert flow.granted() == "synth-answer" and asked == [1]
    flow.request("grant")
    flow.request("revoke")
    assert steps == ["grant", "revoke"]
    assert flow.actions == ("synth-a", "synth-b")


def test_the_flows_actions_are_the_authorisation_modules():
    assert PolkitFlow().actions == authorize.ACTIONS == ("grant", "revoke")


@pytest.mark.parametrize("label", sorted(CASES))
def test_a_failure_becomes_a_permission_flow_failure_with_its_id(label, monkeypatch):
    error, (reason_id, reason_params), _sentence = CASES[label]

    def fail(action):
        raise error

    monkeypatch.setattr(authorize, "request_via_pkexec", fail)
    with pytest.raises(PermissionFlowFailed) as raised:
        PolkitFlow().request(error.action)
    assert (raised.value.action, raised.value.reason_id, raised.value.reason_params) == \
        (error.action, reason_id, reason_params)
    assert raised.value.__cause__ is error


def test_a_permission_flow_failure_holds_plain_values():
    given = {"detail": "synth"}
    failed = PermissionFlowFailed("grant", "other", given)
    given["detail"] = "changed"
    assert (failed.action, failed.reason_id, failed.reason_params) == ("grant", "other", {"detail": "synth"})
    assert PermissionFlowFailed("revoke", "refused").reason_params == {}


# --- the web, with a scanner that has no flow ------------------------------------------

@pytest.fixture
def no_polkit(monkeypatch):
    """Every way into polkit raises: a flow-less scanner must reach none."""
    reached = []

    def refuse(name):
        def call(*a, **k):
            reached.append(name)
            raise AssertionError(f"{name} was reached")
        return call

    for name in ("is_authorised", "request_via_pkexec", "_run", "_own_process_triple"):
        monkeypatch.setattr(authorize, name, refuse(name))
    return reached


@pytest.mark.parametrize("make", [_FlowLessMock, _Neutral], ids=["flow-less mock", "neutral"])
def test_get_says_active_null_for_a_scanner_without_a_flow(make, no_polkit):
    with TestClient(create_app(make())) as client:
        body = client.get("/api/authorize").json()
    assert body["active"] is None and body["can_revoke"] is False
    assert set(body) == {"active", "authorisation", "can_grant", "can_revoke", "reason"}
    assert no_polkit == []


@pytest.mark.parametrize("lang", LANGS)
@pytest.mark.parametrize("action", ["grant", "revoke", "nonsense"])
def test_post_answers_400_unknown_action_for_a_scanner_without_a_flow(action, lang, no_polkit):
    i18n.use(lang)
    with TestClient(create_app(_FlowLessMock())) as client:
        response = client.post("/api/authorize", json={"action": action})
    assert response.status_code == 400
    assert response.json() == {"error": t("web.error_authorize_unknown_action", action=action)}
    assert no_polkit == []


def test_the_capability_object_is_the_mocks_without_a_flow(no_polkit, monkeypatch):
    with TestClient(create_app(_FlowLessMock())) as client:
        flowless = client.get("/api/capabilities").json()
    monkeypatch.setattr(authorize, "is_authorised", lambda: False)
    with TestClient(create_app(MockScanner())) as client:
        mock = client.get("/api/capabilities").json()
    assert flowless == mock
    assert no_polkit == []


def test_an_action_the_flow_does_not_list_is_400_and_reaches_nothing(no_polkit):
    with TestClient(create_app(MockScanner())) as client:
        response = client.post("/api/authorize", json={"action": "status"})
    assert response.status_code == 400
    assert response.json() == {"error": t("web.error_authorize_unknown_action", action="status")}
    assert no_polkit == []


@pytest.mark.parametrize("label", sorted(CASES))
def test_a_failed_action_answers_503_with_its_sentence(label, monkeypatch):
    error, _id, (key, values) = CASES[label]

    def fail(action):
        raise authorize.AuthorizeCommandFailed(action, error.exit_code, error.detail, timed_out=error.timed_out)

    monkeypatch.setattr(authorize, "request_via_pkexec", fail)
    with TestClient(create_app(MockScanner())) as client:
        response = client.post("/api/authorize", json={"action": error.action})
    assert response.status_code == 503
    assert response.json() == {"error": t(key, **values)}


def test_the_mock_on_this_machine_answers_as_it_did(monkeypatch):
    """The helper is not installed on a test machine as far as this test
    goes (the existence check answers False): 503 with the helper sentence,
    nothing started; GET asks the flow."""
    started = []
    monkeypatch.setattr(authorize, "_run", lambda argv, timeout=None: started.append(argv) or (0, "", ""))
    monkeypatch.setattr(authorize.request_via_pkexec, "__defaults__",
                        (authorize.HELPER_PATH, lambda _p: False, None))
    monkeypatch.setattr(authorize, "is_authorised", lambda: None)
    with TestClient(create_app(MockScanner())) as client:
        get = client.get("/api/authorize")
        posts = [client.post("/api/authorize", json={"action": a}) for a in ("grant", "revoke")]
    assert get.json() == {"active": None, "authorisation": "none", "can_grant": False, "can_revoke": False,
                          "reason": None}
    for post in posts:
        assert post.status_code == 503
        assert post.json() == {"error": t("cli.authorize.error.helper_missing", path=authorize.HELPER_PATH)}
    assert started == []


# --- imports -------------------------------------------------------------------------------

def _imports_of_source(source: str) -> list[tuple[str, bool]]:
    """(module, under `if TYPE_CHECKING:`) for every import of `source`; an
    ImportFrom gives its module and each module.name."""
    tree = ast.parse(source)
    guarded = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
            guarded.update(id(n) for stmt in node.body for n in ast.walk(stmt))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(alias.name, id(node) in guarded) for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append((node.module, id(node) in guarded))
            found += [(f"{node.module}.{alias.name}", id(node) in guarded) for alias in node.names]
    return found


def _imports(path: Path) -> list[tuple[str, bool]]:
    return _imports_of_source(path.read_text(encoding="utf-8"))


def test_the_web_app_imports_no_authorisation_module_by_reading():
    names = [name for name, _g in _imports(Path(web_app.__file__))]
    assert not [n for n in names if "authorize" in n or "polkit" in n]


@pytest.mark.parametrize("module", ["glimta.web.app", "glimta.cli", "glimta.core.scanner",
                                    "glimta.core.scanner.base", "glimta.core.scanner.mock"])
def test_importing_loads_neither_the_authorisation_module_nor_the_flows(module):
    loaded = glimta_modules_after(f"import {module}")
    assert module in loaded
    assert loaded & ({"glimta.core.authorize"} | NEW_MODULES) == set()


def test_the_linux_scanners_module_loads_no_flow_module():
    """It imports glimta.core.authorize for its scan routes, as it did."""
    loaded = glimta_modules_after("import glimta.core.scanner.real")
    assert loaded & NEW_MODULES == set()


def test_the_helper_loads_neither_new_module():
    loaded = glimta_modules_after("import glimta.core.scanner.helper")
    assert loaded == HELPER_MODULES
    assert loaded & NEW_MODULES == set()


def test_the_contract_names_the_flow_for_type_checking_only():
    flows = [(name, guarded) for name, guarded in _imports(Path(base.__file__)) if "permission_flow" in name]
    assert flows and all(guarded for _name, guarded in flows)


def test_the_import_reader_sees_a_run_time_import():
    """Negative control for the reader above."""
    found = _imports_of_source("from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n"
                               "    from glimta.core import permission_flow\n"
                               "from glimta.core.permission_flow import PermissionFlow\n")
    assert ("glimta.core.permission_flow.PermissionFlow", False) in found
    assert ("glimta.core.permission_flow", True) in found


def test_the_flow_module_imports_the_standard_library_only():
    tree = ast.parse(Path(permission_flow.__file__).read_text(encoding="utf-8"))
    tops = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            tops.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            tops.add((node.module or "").split(".")[0])
    assert tops and tops <= set(sys.stdlib_module_names) | {"__future__"}, tops
    loaded = glimta_modules_after("import glimta.core.permission_flow")
    assert loaded == {"glimta", "glimta.core", "glimta.core.permission_flow"}


