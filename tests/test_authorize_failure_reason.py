"""A failed grant or revoke as an id and plain values (authorize.failure_reason).

glimta.core.authorize keeps its exit codes and holds no sentence; the one
function that reads an AuthorizeCommandFailed for the message layer turns
it into an id and the plain values that id's sentence needs, and
glimta.messages words it from those alone. Here:

- each failure kind to its id and values, written out;
- the function is pure: no file, no process, no environment read, no log
  line - checked by an audit hook and a recording environment around it,
  and by reading its body;
- nothing in authorize.py calls it, and in glimta/ only the modules listed
  in CALLERS do;
- the privileged path (authorize.main and what it calls) never reaches it:
  with the function replaced by one that raises, main runs through every
  action and failure as before;
- every sentence, in every shipped language, is the one the failure always
  had: the same key with the same values;
- glimta.messages imports no authorisation module, by reading and in a
  fresh interpreter, and glimta-scan-authorize loads no module beyond the
  set it always loaded.
"""

from __future__ import annotations

import ast
import json
import logging
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

from glimta import cli_authorize, i18n, messages
from glimta.core import authorize
from glimta.i18n import t
from test_scanner_package_init import glimta_modules_after

GLIMTA = Path(authorize.__file__).resolve().parents[1]
AUTHORIZE = Path(authorize.__file__)
LANGS = sorted(i18n.available())

#: The modules of glimta/ that call failure_reason.
CALLERS = {"glimta/cli_authorize.py", "glimta/core/polkit_flow.py"}

#: Every glimta module `import glimta.cli_authorize` loaded before the message
#: layer stopped importing the authorisation module. Its set may shrink,
#: never grow. glimta.core.windll is there on Windows only, where the display
#: language is read through it.
CLI_AUTHORIZE_MODULES = frozenset({
    "glimta",
    "glimta.cli_authorize",
    "glimta.core",
    "glimta.core.authorize",
    "glimta.core.windll",
    "glimta.i18n",
    "glimta.messages",
    "glimta.plurals",
})

F = authorize.AuthorizeCommandFailed
#: label -> (the failure, its id and values, the key and values of its sentence).
CASES = {
    "timed out": (F("grant", None, None, timed_out=True), ("refused", {}),
                  ("cli.authorize.error.refused", {})),
    "timed out, revoke": (F("revoke", None, None, timed_out=True), ("refused", {}),
                          ("cli.authorize.error.refused", {})),
    "no exit code": (F("grant", None, None), ("helper_missing", {"path": authorize.HELPER_PATH}),
                     ("cli.authorize.error.helper_missing", {"path": authorize.HELPER_PATH})),
    "126": (F("grant", 126, "synth refusal"), ("refused", {}), ("cli.authorize.error.refused", {})),
    "127": (F("revoke", 127, None), ("refused", {}), ("cli.authorize.error.refused", {})),
    "no pkexec uid": (F("grant", authorize.EXIT_NO_PKEXEC_UID, None), ("no_pkexec_uid", {}),
                      ("cli.authorize.error.no_pkexec_uid", {})),
    "unknown uid": (F("revoke", authorize.EXIT_UNKNOWN_UID, "synth"), ("unknown_uid", {}),
                    ("cli.authorize.error.unknown_uid", {})),
    "other, detail": (F("grant", 9, "synth-detail"), ("other", {"detail": "synth-detail"}),
                      ("cli.authorize.error.other", {"detail": "synth-detail"})),
    "other, no detail": (F("grant", 9, None), ("other", {"detail": "9"}),
                         ("cli.authorize.error.other", {"detail": "9"})),
    "other, bad args": (F("revoke", authorize.EXIT_BAD_ARGS, None), ("other", {"detail": "2"}),
                        ("cli.authorize.error.other", {"detail": "2"})),
}


@pytest.fixture(autouse=True)
def _english():
    yield
    i18n.use("en")


@pytest.mark.parametrize("label", sorted(CASES))
def test_each_failure_kind_has_its_id_and_values(label):
    error, expected, _sentence = CASES[label]
    assert authorize.failure_reason(error) == expected


# --- pure ---------------------------------------------------------------------

_WATCHED = ("open", "subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn",
            "os.startfile", "os.listdir", "os.scandir", "os.putenv", "os.unsetenv", "socket.")
_EVENTS: list[str] = []
_ACTIVE = [False]


def _hook(event, args):
    if _ACTIVE[0] and event.startswith(_WATCHED):
        _EVENTS.append(event)


sys.addaudithook(_hook)


class _RecordingEnviron(dict):
    """os.environ, with every read recorded."""

    def __init__(self, data, reads):
        super().__init__(data)
        self._reads = reads

    def __getitem__(self, key):
        self._reads.append(key)
        return super().__getitem__(key)

    def get(self, key, default=None):
        self._reads.append(key)
        return super().get(key, default)

    def __contains__(self, key):
        self._reads.append(key)
        return super().__contains__(key)


def test_the_function_reads_no_file_starts_nothing_reads_no_environment_and_logs_nothing(
        monkeypatch, caplog):
    reads: list[str] = []
    monkeypatch.setattr(os, "environ", _RecordingEnviron(os.environ, reads))
    caplog.set_level(logging.DEBUG)
    _EVENTS.clear()
    _ACTIVE[0] = True
    try:
        answers = [authorize.failure_reason(error) for error, _id, _s in CASES.values()]
    finally:
        _ACTIVE[0] = False
    assert len(answers) == len(CASES)
    assert _EVENTS == []
    assert reads == []
    assert caplog.records == []


def _function(tree: ast.Module, name: str) -> ast.FunctionDef:
    return next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)


def test_the_body_names_only_the_failure_and_the_modules_constants():
    """By reading: what the body takes is the failure's fields, three of the
    module's constants and str - no os, open, subprocess, _run or logger."""
    body = _function(ast.parse(AUTHORIZE.read_text(encoding="utf-8")), "failure_reason")
    names = {node.id for node in ast.walk(body) if isinstance(node, ast.Name)}
    fields = {node.attr for node in ast.walk(body) if isinstance(node, ast.Attribute)}
    assert names == {"error", "HELPER_PATH", "EXIT_NO_PKEXEC_UID", "EXIT_UNKNOWN_UID", "str",
                     "AuthorizeCommandFailed", "tuple", "dict"}
    assert fields == {"timed_out", "exit_code", "detail"}


# --- who calls it ---------------------------------------------------------------

def _references(source: str, name: str = "failure_reason") -> list[int]:
    """The lines where `source` reads `name` (as a name or an attribute) - not
    where it defines it."""
    return sorted(node.lineno for node in ast.walk(ast.parse(source))
                  if (isinstance(node, ast.Name) and node.id == name)
                  or (isinstance(node, ast.Attribute) and node.attr == name))


def test_nothing_in_the_authorisation_module_calls_it():
    assert _references(AUTHORIZE.read_text(encoding="utf-8")) == []


def test_only_the_listed_modules_call_it():
    found = {path.relative_to(GLIMTA.parent).as_posix()
             for path in sorted(GLIMTA.rglob("*.py"))
             if _references(path.read_text(encoding="utf-8"))}
    assert found == CALLERS


def test_the_caller_check_sees_a_call():
    """Negative controls: a call through the module, a bare name, and the
    definition alone (not a call)."""
    assert _references("x = authorize.failure_reason(e)\n") == [1]
    assert _references("from glimta.core.authorize import failure_reason\nf = failure_reason\n") == [2]
    assert _references("def failure_reason(e):\n    return e\n") == []


def _raises(_error):
    raise AssertionError("the privileged path reached failure_reason")


@pytest.fixture
def _accounts(monkeypatch):
    """pwd as test_authorize.py fakes it: uid 9999 is an account, 404 is not."""
    def getpwuid(uid):
        if uid != 9999:
            raise KeyError(uid)
        return types.SimpleNamespace(pw_name="synth-account")
    monkeypatch.setattr(authorize, "pwd", types.SimpleNamespace(getpwuid=getpwuid))


@pytest.mark.parametrize("argv, environ, expected", [
    (["grant"], {"PKEXEC_UID": "9999"}, authorize.EXIT_OK),
    (["revoke"], {"PKEXEC_UID": "9999"}, authorize.EXIT_OK),
    (["revoke"], {"PKEXEC_UID": "9999"}, authorize.EXIT_OK),   # nothing left to remove
    (["grant"], {}, authorize.EXIT_NO_PKEXEC_UID),
    (["revoke"], {}, authorize.EXIT_NO_PKEXEC_UID),
    (["grant"], {"PKEXEC_UID": "not-a-number"}, authorize.EXIT_NO_PKEXEC_UID),
    (["revoke"], {"PKEXEC_UID": "not-a-number"}, authorize.EXIT_NO_PKEXEC_UID),
    (["grant"], {"PKEXEC_UID": "404"}, authorize.EXIT_UNKNOWN_UID),
    (["revoke"], {"PKEXEC_UID": "404"}, authorize.EXIT_UNKNOWN_UID),
    ([], {"PKEXEC_UID": "9999"}, authorize.EXIT_BAD_ARGS),
    (["status"], {"PKEXEC_UID": "9999"}, authorize.EXIT_BAD_ARGS),
    (["grant", "synth-account"], {"PKEXEC_UID": "9999"}, authorize.EXIT_BAD_ARGS),
])
def test_the_privileged_path_never_reaches_it(argv, environ, expected, monkeypatch, tmp_path, _accounts):
    monkeypatch.setattr(authorize, "failure_reason", _raises)
    monkeypatch.setattr(authorize, "RULES_PATH", str(tmp_path / "45-glimta-scan.rules"))
    assert authorize.main(argv, environ=environ) == expected


def test_the_privileged_path_runs_grant_then_revoke_with_the_function_raising(monkeypatch, tmp_path,
                                                                              _accounts):
    path = tmp_path / "45-glimta-scan.rules"
    monkeypatch.setattr(authorize, "failure_reason", _raises)
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    assert authorize.main(["grant"], environ={"PKEXEC_UID": "9999"}) == authorize.EXIT_OK
    assert path.is_file()
    assert authorize.main(["revoke"], environ={"PKEXEC_UID": "9999"}) == authorize.EXIT_OK
    assert not path.exists()


# --- the sentences ----------------------------------------------------------------

@pytest.mark.parametrize("lang", LANGS)
@pytest.mark.parametrize("label", sorted(CASES))
def test_every_sentence_is_the_one_the_failure_always_had(label, lang):
    error, _id, (key, values) = CASES[label]
    i18n.use(lang)
    assert messages.describe_authorize_failure(*authorize.failure_reason(error)) == t(key, **values)


def test_the_english_sentences_word_for_word():
    worded = {label: messages.describe_authorize_failure(*authorize.failure_reason(error))
              for label, (error, _id, _s) in CASES.items()}
    refused = "authentication was refused or cancelled"
    assert worded["timed out"] == worded["126"] == worded["127"] == refused
    assert worded["no exit code"] == (
        f"the privileged helper is not installed at {authorize.HELPER_PATH} - is glimta installed as a package?")
    assert worded["no pkexec uid"] == "polkit did not report who invoked it - nothing was changed"
    assert worded["unknown uid"] == (
        "polkit reported an account that does not exist on this machine - nothing was changed")
    assert worded["other, detail"] == "the helper reported a problem: synth-detail"
    assert worded["other, no detail"] == "the helper reported a problem: 9"


def test_an_id_the_table_does_not_have_is_worded_as_other_with_the_id():
    assert messages.describe_authorize_failure("synth_unknown_id") == \
        t("cli.authorize.error.other", detail="synth_unknown_id")
    assert messages.describe_authorize_failure(["synth"], {}) == \
        t("cli.authorize.error.other", detail=["synth"])


def test_a_row_without_its_value_falls_back_and_says_so(caplog):
    caplog.set_level(logging.WARNING, logger="glimta.messages")
    assert messages.describe_authorize_failure("helper_missing", {}) == \
        t("cli.authorize.error.other", detail="helper_missing")
    assert [r.getMessage() for r in caplog.records] == [
        "authorisation failure helper_missing has no parameter path for its sentence; the fallback is shown"]


@pytest.mark.parametrize("label", sorted(CASES))
def test_glimta_scan_authorize_says_the_sentence_after_its_prefix(label, monkeypatch, capsys):
    error, _id, (key, values) = CASES[label]

    def fail(action):
        raise F(action, error.exit_code, error.detail, timed_out=error.timed_out)

    monkeypatch.setattr(authorize, "request_via_pkexec", fail)
    assert cli_authorize.main([error.action, "--lang", "en"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == t("cli.error_prefix", message=t(key, **values)) + "\n"


# --- imports ------------------------------------------------------------------------

def _imports(source: str) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def test_the_message_layer_imports_no_authorisation_module_by_reading():
    """Also not for type checking: the whole source is read."""
    names = _imports(Path(messages.__file__).read_text(encoding="utf-8"))
    assert not {n for n in names if "authorize" in n or "polkit" in n or "permission_flow" in n}


def test_the_import_check_sees_an_import():
    assert "glimta.core.authorize" in _imports("from glimta.core import authorize\n")
    assert "glimta.core.authorize" in _imports("if TYPE_CHECKING:\n    import glimta.core.authorize\n")


def test_the_message_layer_loads_no_authorisation_module():
    loaded = glimta_modules_after("import glimta.messages")
    assert "glimta.messages" in loaded
    assert {"glimta.core.authorize", "glimta.core.polkit_flow", "glimta.core.permission_flow"} & loaded == set()


def test_glimta_scan_authorize_loads_no_module_beyond_its_set():
    loaded = glimta_modules_after("import glimta.cli_authorize")
    assert loaded <= CLI_AUTHORIZE_MODULES, sorted(loaded - CLI_AUTHORIZE_MODULES)
    assert {"glimta.core.polkit_flow", "glimta.core.permission_flow"} & loaded == set()
    assert "glimta.cli_authorize" in loaded


def test_the_command_runs_in_a_fresh_interpreter_with_its_set():
    """The command's own help, in a fresh interpreter: it still loads, and
    loads no module beyond its set while it runs."""
    code = ("import os, sys, json\nfrom glimta import cli_authorize\n"
            "os.environ.pop('GLIMTA_REQUIRE_OWN_DIRS', None)\n"  # the suite's guard is a module more
            "try:\n    cli_authorize.main(['--help'])\nexcept SystemExit:\n    pass\n"
            "print(json.dumps(sorted(m for m in sys.modules if m == 'glimta' or m.startswith('glimta.'))))\n")
    done = subprocess.run([sys.executable, "-c", code], cwd=GLIMTA.parent, capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr
    loaded = set(json.loads(done.stdout.strip().splitlines()[-1]))
    assert loaded <= CLI_AUTHORIZE_MODULES, sorted(loaded - CLI_AUTHORIZE_MODULES)
