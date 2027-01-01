"""A call to the server has an end and an answer has a size, whatever the
other side sends (glimta.core.license_client._Call); and what the log says of
an answer is one plain line."""

from __future__ import annotations

import json
import logging
import socket
import threading
import time
from contextlib import contextmanager

import pytest

from glimta.core import license_client
from glimta.core.license_client import ContractError, LicenseClient, ServerUnreachable
from glimta.core.logline import one_line
from glimta.web.license_service import LicenseService

HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
TOKEN = "token"


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch):
    for name in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)


class _Peer:
    """What the other end did: ``ended`` is set when its writing failed or
    was over, ``sent`` counts the bytes it got rid of."""

    def __init__(self) -> None:
        self.ended, self.sent, self.url = threading.Event(), 0, ""


@contextmanager
def _answering(pieces):
    """A server that writes ``pieces()`` - bytes, or a number of seconds to
    wait - to the one connection it accepts."""
    peer = _Peer()
    listener = socket.create_server(("127.0.0.1", 0))
    peer.url = f"http://127.0.0.1:{listener.getsockname()[1]}"

    def serve():
        try:
            conn, _ = listener.accept()
            with conn:
                conn.recv(65536)
                for piece in pieces():
                    if isinstance(piece, bytes):
                        conn.sendall(piece)
                        peer.sent += len(piece)
                    else:
                        time.sleep(piece)
        except OSError:
            pass
        finally:
            peer.ended.set()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield peer
    finally:
        listener.close()
        thread.join(10)


def _drip(before: bytes, one: bytes):
    def pieces():
        yield before
        for _ in range(200):
            yield one
            yield 0.05
    return pieces


@pytest.mark.parametrize("pieces", [
    _drip(HEAD + b"Content-Length: 5000\r\n\r\n", b" "),
    _drip(HEAD + b"X-Slow: ", b"x"),
    _drip(b"", b"H"),
    _drip(b"HTTP/1.1 502 Bad\r\nContent-Length: 5000\r\n\r\n", b" "),
], ids=["body", "header", "status-line", "error-body"])
def test_an_answer_that_never_ends_ends_with_the_time_limit(pieces):
    with _answering(pieces) as peer:
        began = time.monotonic()
        with pytest.raises(ServerUnreachable) as caught:
            LicenseClient(base_url=peer.url, timeout=0.6).get_license(TOKEN)
        took = time.monotonic() - began
        assert caught.value.reason == "timeout"
        assert 0.5 < took < 3
        assert peer.ended.wait(5), "the connection is still open after the caller has gone"


def test_an_answer_that_takes_its_time_within_the_limit_is_read():
    body = json.dumps({"activations": [], "server_version": "x"}).encode()

    def pieces():
        yield HEAD + b"Content-Length: %d\r\n\r\n" % len(body)
        for i in range(0, len(body), 8):
            yield body[i:i + 8]
            yield 0.02

    with _answering(pieces) as peer:
        assert LicenseClient(base_url=peer.url, timeout=10).list_activations(TOKEN).server_version == "x"


@pytest.mark.parametrize("status", [b"200 OK", b"400 Bad"])
def test_an_answer_over_the_limit_is_not_read_to_its_end(monkeypatch, status):
    monkeypatch.setattr(license_client, "ANSWER_MAX_BYTES", 100_000)
    piece, count = b" " * 65536, 1000

    def pieces():
        yield b"HTTP/1.1 " + status + b"\r\nContent-Length: %d\r\n\r\n" % (len(piece) * count)
        for _ in range(count):
            yield piece

    with _answering(pieces) as peer:
        with pytest.raises(ServerUnreachable) as caught:
            LicenseClient(base_url=peer.url, timeout=10).get_license(TOKEN)
        assert caught.value.reason == "unexpected_response"
        assert peer.ended.wait(5)
        assert peer.sent < len(piece) * count / 2


def test_the_limit_is_far_above_a_long_answer():
    assert license_client.ANSWER_MAX_BYTES == 4 * 1024 * 1024


@pytest.mark.parametrize("raw", [b"[" * 100_000, b'{"a":' * 900 + b"1" + b"}" * 900,
                                 b'{"server_version": "\\ud8' + b'00"}'], ids=["open", "nested", "half-a-pair"])
def test_an_answer_that_cannot_be_used_is_an_unexpected_one(raw):
    with _answering(lambda: [HEAD + b"Content-Length: %d\r\n\r\n" % len(raw) + raw]) as peer:
        with pytest.raises(ServerUnreachable) as caught:
            LicenseClient(base_url=peer.url, timeout=10).get_license(TOKEN)
    assert caught.value.reason == "unexpected_response"


def test_an_answer_cut_short_is_a_lost_connection():
    with _answering(lambda: [HEAD + b"Content-Length: 500\r\n\r\n{}"]) as peer:
        with pytest.raises(ServerUnreachable) as caught:
            LicenseClient(base_url=peer.url, timeout=10).get_license(TOKEN)
    assert caught.value.reason == "connection"


# --- the log ----------------------------------------------------------------


def test_one_line_takes_control_characters_out():
    assert one_line("a\x1b[31mred\x1b[0m\x00\x07\x9b b\tc\nd") == "a[31mred[0m b\tc d"
    assert one_line("\x1b" * 300 + "x" * 200) == "x" * 200, "taken out before the cut"


def test_a_code_that_is_not_the_contracts_is_not_logged(tmp_path, caplog):
    code = "bad\n2026-01-01 ERROR other \x1b[2J" + "x" * 500
    service = LicenseService(path=tmp_path / "license.json")
    with caplog.at_level(logging.WARNING):
        service._record(ContractError(code, 400))
    [message] = [r.getMessage() for r in caplog.records]
    assert message == "licence server: ContractError (unknown code, HTTP 400)"
