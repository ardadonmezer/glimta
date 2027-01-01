"""A process without standard output and standard error (glimta.core.streams).

A windowed build has None for both. Each case is a real child process that
sets them so before it imports anything of Glimta or of the web server, and
says what it saw in a file.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import glimta
from glimta.core import streams

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = Path(glimta.__file__).parent

START = """
import json, sys
seen = open(sys.argv[1], "w", encoding="utf-8")
if "stdout" in {missing!r}: sys.stdout = sys.__stdout__ = None
if "stderr" in {missing!r}: sys.stderr = sys.__stderr__ = None
"""

SERVE = START + """
import logging
from glimta.web import serve
lines = []
class Kept(logging.Handler):
    def emit(self, record): lines.append(record.name)
server = serve.open_server(["--mock", "--edition", "community", "--no-browser", "--port", "0"])
logging.getLogger("uvicorn").addHandler(Kept())
@server.app.get("/fails")
async def fails(): raise RuntimeError("of the test")
server.start()
ready = server.wait_ready(30)
answers = serve.running_glimta(server.url, timeout=10)
import urllib.error, urllib.request
try: urllib.request.build_opener(urllib.request.ProxyHandler({{}})).open(server.url + "fails", timeout=10)
except urllib.error.HTTPError as error: status = error.code
json.dump({{"ready": ready, "answers": answers, "fails": status, "stopped": server.stop(), "lines": lines}}, seen)
seen.close()
"""


def _run(code: str, tmp_path: Path, *argv: str, **more) -> tuple[dict, subprocess.CompletedProcess]:
    seen = tmp_path / "seen.json"
    env = {**os.environ, "XDG_DATA_HOME": str(tmp_path / "data"), "GLIMTA_RECORDS_DIR": str(tmp_path / "data")}
    done = subprocess.run([sys.executable, "-c", code, str(seen), *argv], cwd=ROOT, env=env, timeout=90,
                          capture_output=True, text=True, encoding="utf-8", **more)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(seen.read_text(encoding="utf-8")), done


@pytest.mark.parametrize("missing", [("stdout", "stderr"), ("stderr",), ("stdout",)], ids="-".join)
def test_the_server_starts_answers_and_stops(tmp_path, missing):
    seen, done = _run(SERVE.format(missing=missing), tmp_path)
    # A failure inside the web framework reaches the handler a package added.
    assert seen == {"ready": True, "answers": True, "fails": 500, "stopped": True, "lines": ["uvicorn.error"]}
    # Nothing that belongs on the missing stream is on the other one.
    assert done.stdout == ""
    assert ("of the test" in done.stderr) == ("stderr" not in missing)


@pytest.mark.linux_only(reason="a program started with its descriptors closed: Windows gives None for "
                               "a process without a console, which the test above sets")
def test_the_command_starts_with_the_streams_closed(tmp_path):
    """As `glimta >&- 2>&-` starts it: the interpreter itself finds no streams."""
    child = """
import json, socket, subprocess, sys, time
from glimta.web import serve
with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0)); port = probe.getsockname()[1]
command = [sys.executable, "-m", "glimta.web.serve", "--mock", "--edition", "community", "--no-browser",
           "--port", str(port)]
server = subprocess.Popen(["sh", "-c", 'exec "$@" >&- 2>&-', "sh", *command])
url, up = f"http://127.0.0.1:{port}/", False
try:
    for _ in range(100):
        up = serve.running_glimta(url)
        if up or server.poll() is not None: break
        time.sleep(0.1)
finally:
    server.terminate(); server.wait(20)
json.dump({"up": up}, open(sys.argv[1], "w"))
"""
    assert _run(child, tmp_path)[0] == {"up": True}


SCAN = START + """
from glimta import cli
seen.write(json.dumps(cli.main(["--mock", *sys.argv[2:]]))); seen.close()
"""


@pytest.mark.parametrize("argv", [(), ("--json",), ("--link",), ("--link", "--json", "--interface", "x"),
                                  ("--list-interfaces", "--json")], ids=" ".join)
def test_the_scan_command_runs_without_streams(tmp_path, argv):
    code, _done = _run(SCAN.format(missing=("stdout", "stderr")), tmp_path, *argv)
    assert code == 0


def test_a_warning_does_not_land_in_the_json_when_only_stderr_is_missing(tmp_path):
    _code, done = _run(SCAN.format(missing=("stderr",)), tmp_path, "--link", "--json", "--interface", "x")
    json.loads(done.stdout)


def test_the_streams_are_the_processs_own_when_it_has_them(monkeypatch):
    assert streams.out() is sys.stdout and streams.err() is sys.stderr
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    for stream in (streams.out(), streams.err()):
        print("anything", file=stream)
        assert stream.isatty() is False


def test_nothing_else_uses_the_streams_directly():
    """sys.stdout and sys.stderr are named in glimta.core.streams, in the
    server's logging setup, which asks whether they are there, and in the two
    commands that load a fixed set of modules and ask for themselves."""
    found = {}
    for path in PACKAGE.rglob("*.py"):
        count = sum(isinstance(node, ast.Attribute) and node.attr in ("stdout", "stderr")
                    and isinstance(node.value, ast.Name) and node.value.id == "sys"
                    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))))
        if count:
            found[path.relative_to(PACKAGE).as_posix()] = count
    assert found.pop("core/streams.py")
    assert found == {"web/serve.py": 5, "core/scanner/helper.py": 5, "cli_authorize.py": 2}


def test_the_two_commands_with_a_fixed_set_of_modules_do_without_streams(monkeypatch):
    from glimta import cli_authorize
    from glimta.core import authorize
    from glimta.core.scanner import helper

    def refused(action):
        raise authorize.AuthorizeCommandFailed(action, 1, "")

    monkeypatch.setattr(authorize, "request_via_pkexec", refused)
    listing = "phy#0\n\tInterface wlan0\n\t\tifindex 3\n\t\ttype managed\n"
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    refused_code = cli_authorize.main(["grant", "--lang", "en"])
    codes = [helper.main(["wlan0"], runner=lambda argv, timeout: answer, iw_path="iw")
             for answer in ((0, listing, ""), (1, "", "no"))]
    codes.append(helper.main(["other"], runner=lambda argv, timeout: (0, listing, ""), iw_path="iw"))
    monkeypatch.undo()
    assert refused_code == 1
    assert codes == [helper.EXIT_OK, helper.EXIT_IW_FAILED, helper.EXIT_BAD_INTERFACE]
