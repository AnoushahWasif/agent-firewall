"""The firewall over Streamable HTTP, for agents that connect to MCP servers by URL.

    python -m agent_firewall --config firewall.toml --http 8766     (http://127.0.0.1:8766/mcp)

It listens on loopback only, and every request needs the bearer token: the one in
AGENT_FIREWALL_TOKEN, or one made fresh at start and printed once. The Host header must be our
own address, so a web page can't reach it by pointing a hostname at 127.0.0.1, and any request
a browser marks with an Origin is refused: agents don't send one.

All clients share one set of tool server connections (the SDK enters the firewall's lifespan
once), so they also share pins, rate limits and the memory of earlier tool output. It's one
agent's firewall, not a multi-user service, so it takes few connections at a time. The cap is on
connections, not MCP sessions: the 2026-07-28 protocol has no sessions to count.
"""

import hmac
import os
import secrets
import socket

import uvicorn
from mcp.server.lowlevel import Server
from mcp.server.transport_security import TransportSecuritySettings

TOKEN_ENV = "AGENT_FIREWALL_TOKEN"  # noqa: S105 - the variable's name, not a token
MIN_TOKEN = 32
MAX_SESSIONS = 4  # older-protocol clients only
# Open connections, including idle keep-alive ones and long event streams; past it, 503.
MAX_CONNECTIONS = 16
MAX_BODY = 1024 * 1024  # a tool call's arguments, with room for a long email body


def token_from_env() -> tuple[str, bool]:
    """(token, made_here). A token someone set must be long enough to not be guessed."""
    token = os.environ.get(TOKEN_ENV, "")
    if not token:
        return secrets.token_urlsafe(32), True
    if len(token) < MIN_TOKEN:
        raise ValueError(f"{TOKEN_ENV} must be at least {MIN_TOKEN} characters")
    return token, False


def app(server: Server, port: int, token: str):
    hosts = [f"127.0.0.1:{port}", f"localhost:{port}"]
    inner = server.streamable_http_app(
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=[]
        ),
        max_sessions=MAX_SESSIONS,
        max_request_body_size=MAX_BODY,
    )
    expected = f"Bearer {token}".encode()

    async def needs_token(scope, receive, send):
        if scope["type"] == "http":
            sent = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(sent, expected):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"www-authenticate", b"Bearer"),
                            (b"content-type", b"text/plain; charset=utf-8"),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": b"bearer token needed"})
                return
        await inner(scope, receive, send)

    return needs_token


def listen(port: int) -> socket.socket:
    """Bound before the app is built, so the Host check knows the real port (0 picks one)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
        sock.listen()
    except OSError:
        sock.close()
        raise
    return sock


def http_server(
    server: Server, sock: socket.socket, token: str, limit: int = MAX_CONNECTIONS
) -> uvicorn.Server:
    """Call .run(sockets=[sock]) on the result."""
    port = sock.getsockname()[1]
    config = uvicorn.Config(
        app(server, port, token),
        log_level="warning",
        access_log=False,
        server_header=False,
        limit_concurrency=limit,
        lifespan="on",
    )
    return uvicorn.Server(config)
