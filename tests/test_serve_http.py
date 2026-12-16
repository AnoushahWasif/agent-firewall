"""The firewall served over Streamable HTTP: an agent connects by URL with the token."""

import json
import socket
import threading
import time
from contextlib import contextmanager

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from agent_firewall.approvals import Approvals
from agent_firewall.audit import AuditLog, verify
from agent_firewall.policy import Policy, PolicyEngine, Rate, ToolPolicy
from agent_firewall.proxy.server import Upstream, build_firewall
from agent_firewall.serve_http import (
    MAX_BODY,
    MIN_TOKEN,
    TOKEN_ENV,
    http_server,
    listen,
    token_from_env,
)
from agent_firewall.tools import files

pytestmark = pytest.mark.anyio

TOKEN = "a" * 43
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "probe", "version": "0"},
    },
}


@contextmanager
def running(firewall, token=TOKEN, **options):
    sock = listen(0)
    server = http_server(firewall, sock, token, **options)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "the firewall didn't start"
        time.sleep(0.05)
    try:
        yield sock.getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(timeout=10)


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    folder = tmp_path_factory.mktemp("shared")
    (folder / "app.log").write_text("login ok\n")
    return folder


@pytest.fixture(scope="module")
def port(shared):
    with running(build_firewall([Upstream("files", files.build_server(shared))])) as port:
        yield port


def headers(token=TOKEN, **extra):
    base = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if token is not None:
        base["Authorization"] = f"Bearer {token}"
    return base | extra


async def test_an_agent_connects_by_url_and_goes_through_the_checks(port):
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"}) as http,
        Client(streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http)) as c,
    ):
        names = [t.name for t in (await c.list_tools()).tools]
        result = await c.call_tool("files__read_file", {"path": "app.log"})
        # A secret in the arguments: the firewall's leak check stops it, not the tool.
        refused = await c.call_tool("files__read_file", {"path": "AKIA" + "Q" * 16})
    assert "files__read_file" in names
    assert not result.is_error and "login ok" in result.content[0].text
    assert refused.is_error and "LK01" in refused.content[0].text


@pytest.mark.parametrize(
    ("case", "status"),
    [
        ("no token", 401),
        ("wrong token", 401),
        ("token without Bearer", 401),
        ("other host", 421),
        ("browser origin", 403),
        ("too big", 413),
    ],
)
def test_requests_it_should_not_answer(port, case, status):
    url = f"http://127.0.0.1:{port}/mcp"
    body, sent = INIT, headers()
    if case == "no token":
        sent = headers(token=None)
    elif case == "wrong token":
        sent = headers(token="b" * 43)
    elif case == "token without Bearer":
        sent = headers() | {"Authorization": TOKEN}
    elif case == "other host":
        sent = headers(Host=f"attacker.example:{port}")
    elif case == "browser origin":
        sent = headers(Origin="https://attacker.example")
    else:
        body = INIT | {"params": INIT["params"] | {"padding": "x" * (MAX_BODY + 1)}}
    response = httpx2.post(url, json=body, headers=sent, timeout=10)
    assert response.status_code == status
    if status == 401:
        assert response.headers["www-authenticate"] == "Bearer"


def test_the_right_request_is_answered(port):
    response = httpx2.post(f"http://127.0.0.1:{port}/mcp", json=INIT, headers=headers(), timeout=10)
    assert response.status_code == 200


def test_it_listens_on_loopback_only():
    sock = listen(0)
    try:
        assert sock.getsockname()[0] == "127.0.0.1"
    finally:
        sock.close()


def test_a_port_in_use_is_an_error():
    sock = listen(0)
    try:
        with pytest.raises(OSError):
            listen(sock.getsockname()[1])
    finally:
        sock.close()


def test_without_a_set_token_a_fresh_one_is_made(monkeypatch):
    monkeypatch.delenv(TOKEN_ENV, raising=False)
    first, made = token_from_env()
    assert made and len(first) >= MIN_TOKEN and first != token_from_env()[0]


def test_a_set_token_is_used_and_a_short_one_refused(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    assert token_from_env() == (TOKEN, False)
    monkeypatch.setenv(TOKEN_ENV, "password")
    with pytest.raises(ValueError, match="at least 32"):
        token_from_env()


async def agents_through(firewall, mode, count):
    """`count` agents in turn, each its own connection; the session ids the server handed out."""
    session_ids = set()

    async def keep_session_id(response):
        if "mcp-session-id" in response.headers:
            session_ids.add(response.headers["mcp-session-id"])

    with running(firewall) as port:
        for _ in range(count):
            async with (
                httpx2.AsyncClient(
                    headers={"Authorization": f"Bearer {TOKEN}"},
                    event_hooks={"response": [keep_session_id]},
                ) as http,
                Client(
                    streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http),
                    mode=mode,
                ) as c,
            ):
                await c.call_tool("files__read_file", {"path": "app.log"})
    return session_ids


def audited(shared, tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    return build_firewall([Upstream("files", files.build_server(shared))], audit=log)


def logged_sessions(tmp_path):
    text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert verify(tmp_path / "audit.jsonl").ok
    return text, [json.loads(line).get("session") for line in text.splitlines()]


async def test_older_protocol_sessions_are_told_apart_without_their_ids(shared, tmp_path):
    session_ids = await agents_through(audited(shared, tmp_path), "legacy", 2)
    text, sessions = logged_sessions(tmp_path)
    assert len(sessions) == 2 and len(set(sessions)) == 2 and None not in sessions
    assert len(session_ids) == 2 and not any(sid in text for sid in session_ids)


async def test_the_current_protocol_has_no_session_to_name(shared, tmp_path):
    """2026-07-28 MCP is sessionless: each request stands alone, so there's nothing to label."""
    assert await agents_through(audited(shared, tmp_path), "auto", 2) == set()
    assert logged_sessions(tmp_path)[1] == [None, None]


def test_connections_past_the_cap_are_turned_away(shared):
    """New-protocol clients have no sessions to count, so the cap is on open connections."""
    with running(build_firewall([Upstream("files", files.build_server(shared))]), limit=3) as port:
        url = f"http://127.0.0.1:{port}/mcp"
        idle = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]

        def settles_on(status: int) -> bool:
            # The server notices new and closed sockets on its own schedule, so poll. When it
            # turns a connection away, uvicorn writes 503 and closes; on Windows the close can
            # reset the socket before the answer is read. That is still turned away, never a 200.
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    got = httpx2.post(url, json=INIT, headers=headers(), timeout=10).status_code
                except (httpx2.ReadError, httpx2.RemoteProtocolError):
                    got = 503
                if got == status:
                    return True
                time.sleep(0.05)
            return False

        try:
            assert settles_on(503)
            idle.pop().close()
            assert settles_on(200)
        finally:
            for conn in idle:
                conn.close()


CLIENTS = {"ide": "i" * 43, "cli": "c" * 43}


async def call_as(port, token, mode="auto", times=1):
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http,
        Client(
            streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http), mode=mode
        ) as c,
    ):
        return [await c.call_tool("files__read_file", {"path": "app.log"}) for _ in range(times)]


async def test_each_clients_calls_are_logged_under_its_name(shared, tmp_path):
    with running(audited(shared, tmp_path), token=CLIENTS) as port:
        await call_as(port, CLIENTS["cli"])
        await call_as(port, CLIENTS["ide"])
        shared_token = httpx2.post(
            f"http://127.0.0.1:{port}/mcp", json=INIT, headers=headers(), timeout=10
        )
    text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert [json.loads(line).get("client") for line in text.splitlines()] == ["cli", "ide"]
    assert verify(tmp_path / "audit.jsonl").ok
    # With named clients, only their tokens work; the tokens themselves never reach the log.
    assert shared_token.status_code == 401
    assert not any(t in text for t in CLIENTS.values())


async def test_older_protocol_lines_carry_both_client_and_session(shared, tmp_path):
    with running(audited(shared, tmp_path), token=CLIENTS) as port:
        await call_as(port, CLIENTS["ide"], mode="legacy")
    (line,) = logged_sessions(tmp_path)[0].splitlines()
    assert json.loads(line)["client"] == "ide" and json.loads(line)["session"]


async def test_with_one_shared_token_lines_name_no_client(shared, tmp_path):
    with running(audited(shared, tmp_path)) as port:
        await call_as(port, TOKEN)
    assert "client" not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")


def test_an_empty_set_of_clients_is_refused():
    sock = listen(0)
    try:
        with pytest.raises(ValueError, match="no client tokens"):
            http_server(build_firewall([]), sock, {})
    finally:
        sock.close()


async def test_one_clients_loop_doesnt_use_up_the_others_rate_limit(shared):
    once = PolicyEngine(Policy(tools={"files__*": ToolPolicy(rate=Rate(calls=1, per_seconds=600))}))
    firewall = build_firewall([Upstream("files", files.build_server(shared))], policy=once)
    with running(firewall, token=CLIENTS) as port:
        first, again = await call_as(port, CLIENTS["ide"], times=2)
        (other,) = await call_as(port, CLIENTS["cli"])
    assert not first.is_error and again.is_error and "POL04" in again.content[0].text
    assert not other.is_error


async def test_a_call_waiting_for_a_person_names_its_client(shared, tmp_path):
    approvals = Approvals(tmp_path / "approvals", timeout=5, poll=0.01)
    ask = PolicyEngine(Policy(tools={"files__*": ToolPolicy(ask=True)}))
    firewall = build_firewall(
        [Upstream("files", files.build_server(shared))], policy=ask, approvals=approvals
    )
    seen = []

    async def answer_when_asked():
        with anyio.fail_after(5):
            while not approvals.waiting():
                await anyio.sleep(0.01)
        seen.extend(approvals.waiting())
        approvals.answer(seen[0].id, approve=True)

    with running(firewall, token=CLIENTS) as port:
        async with anyio.create_task_group() as tg:
            tg.start_soon(answer_when_asked)
            (result,) = await call_as(port, CLIENTS["cli"])
    assert seen[0].client == "cli" and not result.is_error


async def test_what_a_client_reads_is_remembered_under_its_name(shared, monkeypatch):
    from agent_firewall.checks.memory import OutputMemory
    from agent_firewall.proxy import server

    readers = []

    class Recorded(OutputMemory):
        def remember(self, text, client=None):
            readers.append(client)
            super().remember(text, client)

    monkeypatch.setattr(server, "OutputMemory", Recorded)
    with running(
        build_firewall([Upstream("files", files.build_server(shared))]), token=CLIENTS
    ) as port:
        await call_as(port, CLIENTS["cli"])
        await call_as(port, CLIENTS["ide"])
    assert readers == ["cli", "ide"]
