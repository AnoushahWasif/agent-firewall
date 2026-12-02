"""A tool server reached by URL: a real Streamable HTTP server on loopback, behind the firewall."""

import threading
import time

import pytest
import uvicorn
from mcp import Client
from mcp.server import MCPServer

from agent_firewall.config import ConfigError, load
from agent_firewall.proxy.server import Upstream, UpstreamUnavailable, build_firewall

pytestmark = pytest.mark.anyio

TOKEN = "t0k3n-for-tests-only"


def tickets_app():
    server = MCPServer("tickets")

    @server.tool()
    def open_ticket(title: str) -> str:
        """Open a support ticket."""
        return f"opened: {title}"

    app = server.streamable_http_app()

    async def needs_token(scope, receive, send):
        """Like a real hosted server: no bearer token, no tools."""
        headers = dict(scope.get("headers") or [])
        if scope["type"] == "http" and headers.get(b"authorization") != f"Bearer {TOKEN}".encode():
            await send({"type": "http.response.start", "status": 401, "headers": []})
            await send({"type": "http.response.body", "body": b"no token"})
            return
        await app(scope, receive, send)

    return needs_token


@pytest.fixture(scope="module")
def url():
    server = uvicorn.Server(
        uvicorn.Config(tickets_app(), host="127.0.0.1", port=0, log_level="error", lifespan="on")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "the test server didn't start"
        time.sleep(0.05)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}/mcp"
    server.should_exit = True
    thread.join(timeout=10)


async def test_a_remote_tool_is_listed_and_called_through_the_firewall(url):
    upstream = Upstream("tickets", url, {"Authorization": f"Bearer {TOKEN}"})
    async with Client(build_firewall([upstream])) as c:
        names = [t.name for t in (await c.list_tools()).tools]
        result = await c.call_tool("tickets__open_ticket", {"title": "printer on fire"})
    assert names == ["tickets__open_ticket"]
    assert not result.is_error and "opened: printer on fire" in result.content[0].text


async def test_a_wrong_token_stops_the_firewall_like_a_dead_server(url):
    upstream = Upstream("tickets", url, {"Authorization": "Bearer wrong"})
    with pytest.raises(UpstreamUnavailable, match="'tickets' didn't start"):
        async with Client(build_firewall([upstream])) as c:
            await c.list_tools()


def test_the_token_never_shows_in_the_upstreams_repr(url):
    assert TOKEN not in repr(Upstream("tickets", url, {"Authorization": f"Bearer {TOKEN}"}))


def config(tmp_path, server):
    (tmp_path / "policy.toml").write_text('[tools."tickets__*"]\n')
    path = tmp_path / "firewall.toml"
    path.write_text('policy = "policy.toml"\n[servers.tickets]\n' + server)
    return path


async def test_the_config_reads_the_token_from_the_environment(tmp_path, url, monkeypatch):
    monkeypatch.setenv("TICKETS_TOKEN", TOKEN)
    setup = load(config(tmp_path, f'url = "{url}"\ntoken_env = "TICKETS_TOKEN"\n'))
    async with Client(build_firewall(setup.upstreams, setup.gate, setup.policy)) as c:
        result = await c.call_tool("tickets__open_ticket", {"title": "from the config"})
    assert not result.is_error


def test_a_missing_token_variable_is_a_config_error(tmp_path, monkeypatch):
    monkeypatch.delenv("TICKETS_TOKEN", raising=False)
    path = config(tmp_path, 'url = "https://t.example.com/mcp"\ntoken_env = "TICKETS_TOKEN"\n')
    with pytest.raises(ConfigError, match="TICKETS_TOKEN isn't set"):
        load(path)


@pytest.mark.parametrize(
    ("server", "why"),
    [
        ('url = "http://tickets.example.com/mcp"', "must be https"),
        ('url = "http://127.0.0.1.attacker.example/mcp"', "must be https"),
        ('url = "ftp://127.0.0.1/mcp"', "must be https"),
        ('url = "https:///mcp"', "must be https"),
        ('url = "https://user:pass@tickets.example.com/mcp"', "no user or password"),
        ('url = "http://localhost@attacker.example/mcp"', "no user or password"),
        ('url = "https://t.example.com/mcp"\ncommand = "x"', "either a command or a url"),
        ('url = "https://t.example.com/mcp"\nargs = ["-v"]', "not a url"),
        ('url = "https://t.example.com/mcp"\nenv = { A = "1" }', "not a url"),
        ('command = "x"\ntoken_env = "T"', "for a url server"),
        ('url = "https://t.example.com/mcp"\ntoken_env = "NOT-A-NAME"', "pattern"),
    ],
)
def test_unsafe_or_muddled_server_entries_are_refused(tmp_path, server, why):
    with pytest.raises(ConfigError, match=why):
        load(config(tmp_path, server + "\n"))


@pytest.mark.parametrize(
    "allowed", ["http://127.0.0.1:9000/mcp", "http://localhost:9000/mcp", "http://[::1]:9000/mcp"]
)
def test_plain_http_is_fine_to_this_machine(tmp_path, allowed):
    (upstream,) = load(config(tmp_path, f'url = "{allowed}"\n')).upstreams
    assert upstream.target == allowed and upstream.headers is None
