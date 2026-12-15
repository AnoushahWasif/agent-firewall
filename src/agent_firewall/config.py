"""The firewall's config file: which tool servers sit behind it.

    policy = "policy.toml"        # required: what the agent may use (see policy.py)
    pins = "pins.json"            # where tool pins are kept; leave out to keep them in memory

    [injection_model]             # optional: prompt-injection-guard's exported model
    path = "models/portable"
    manifest_sha256 = "..."       # pinned: a model whose files don't match isn't loaded

    [servers.files]
    command = "python"            # "python" means the interpreter running the firewall
    args = ["-m", "agent_firewall.tools", "files", "--root", "shared"]

    [servers.email]
    command = "python"
    args = ["-m", "agent_firewall.tools", "email", "--outbox", "outbox"]
    env = { LANG = "C.UTF-8" }    # only what's listed here is added (see below)

    [servers.tickets]             # a remote server, over Streamable HTTP
    url = "https://tickets.example.com/mcp"
    token_env = "TICKETS_TOKEN"   # sent as a bearer token; the secret stays out of this file

    [clients.ide]                 # optional, for --http: each agent gets its own token
    token_env = "FIREWALL_TOKEN_IDE"

Tool servers start in the config file's folder. They get a minimal environment (PATH, TEMP and
the like, from the MCP SDK) plus only the variables listed under `env`, so secrets in the
firewall's own environment never reach them.

A server `url` must be https, or plain http to this machine only: anything else would send the
calls and their results unencrypted across a network.
"""

import os
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from mcp import StdioServerParameters
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from agent_firewall import policy as policy_file
from agent_firewall.approvals import Approvals
from agent_firewall.audit import AuditLog
from agent_firewall.checks.injection_model import InjectionModel, ModelIntegrityError
from agent_firewall.checks.injection_model import load as load_model
from agent_firewall.checks.pins import PinStore
from agent_firewall.proxy.gate import ToolGate
from agent_firewall.proxy.naming import check_server_name
from agent_firewall.proxy.server import Upstream

MAX_SERVERS = 20
MAX_CLIENTS = 16
CLIENT_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
MIN_TOKEN = 32
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class ConfigError(ValueError):
    pass


def check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise ValueError("put no user or password in a server url: use token_env")
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname in LOOPBACK:
        return
    raise ValueError("a server url must be https (plain http only to 127.0.0.1, localhost or ::1)")


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: str | None = Field(default=None, min_length=1, max_length=500)
    args: list[str] = Field(default_factory=list, max_length=50)
    env: dict[str, str] = Field(default_factory=dict, max_length=50)
    url: str | None = Field(default=None, min_length=1, max_length=2000)
    token_env: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")

    @model_validator(mode="after")
    def command_or_url(self):
        if (self.command is None) == (self.url is None):
            raise ValueError("a server needs either a command or a url")
        if self.url is not None:
            if self.args or self.env:
                raise ValueError("args and env are for a command, not a url")
            check_url(self.url)
        elif self.token_env is not None:
            raise ValueError("token_env is for a url server")
        return self


class ModelConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=500)
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ApprovalsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    folder: str = Field(min_length=1, max_length=500)
    timeout_seconds: float = Field(default=120.0, gt=0, le=3600)


class ClientConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token_env: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")


class FirewallConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy: str = Field(min_length=1, max_length=500)
    pins: str | None = Field(default=None, min_length=1, max_length=500)
    audit_log: str | None = Field(default=None, min_length=1, max_length=500)
    # The log's current head, kept apart from it (see audit.py). Put it where the log's
    # writers can't reach, or copy it off the machine.
    audit_head: str | None = Field(default=None, min_length=1, max_length=500)
    approvals: ApprovalsConfig | None = None
    injection_model: ModelConfig | None = None
    servers: dict[str, ServerConfig] = Field(min_length=1, max_length=MAX_SERVERS)
    # Agents that connect over HTTP, each with its own token (see serve_http.py).
    clients: dict[str, ClientConfig] = Field(default_factory=dict, max_length=MAX_CLIENTS)

    @field_validator("servers")
    @classmethod
    def names_follow_the_rules(cls, servers: dict[str, ServerConfig]):
        for name in servers:
            check_server_name(name)
        return servers

    @field_validator("clients")
    @classmethod
    def client_names_are_plain(cls, clients: dict[str, ClientConfig]):
        for name in clients:
            if not CLIENT_NAME.fullmatch(name):
                raise ValueError(
                    f"client name {name[:40]!r}: lower-case letters, digits, - and _, 32 at most"
                )
        if len({c.token_env for c in clients.values()}) != len(clients):
            raise ValueError("two clients share a token_env")
        return clients

    @model_validator(mode="after")
    def head_needs_a_log(self):
        if self.audit_head is not None and self.audit_log is None:
            raise ValueError("audit_head needs audit_log")
        if self.audit_head is not None and self.audit_head == self.audit_log:
            raise ValueError("audit_head must be a different file from audit_log")
        return self


@dataclass(frozen=True)
class Setup:
    upstreams: list[Upstream]
    gate: ToolGate
    policy: policy_file.PolicyEngine
    model: InjectionModel | None = None
    audit: AuditLog | None = None
    approvals: Approvals | None = None


def client_tokens(clients: dict[str, ClientConfig]) -> dict[str, str]:
    """Client name -> token, read only when serving over HTTP: stdio runs don't need them."""
    tokens = {}
    for name, client in clients.items():
        token = os.environ.get(client.token_env, "")
        if not token:
            raise ConfigError(f"client {name!r}: environment variable {client.token_env} isn't set")
        if len(token) < MIN_TOKEN:
            short = f"{client.token_env} must be at least {MIN_TOKEN} characters"
            raise ConfigError(f"client {name!r}: {short}")
        tokens[name] = token
    if len(set(tokens.values())) != len(tokens):
        # Then a line's client name would only be a guess between them.
        raise ConfigError("two clients have the same token")
    return tokens


def settings(path: Path) -> tuple[FirewallConfig, Path]:
    """The checked config and the folder its paths are relative to, without starting or
    opening anything (the dashboard reads a log that `load` would refuse if broken)."""
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"can't read {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path} isn't valid TOML: {exc}") from exc
    try:
        return FirewallConfig.model_validate(raw), path.resolve().parent
    except ValidationError as exc:
        raise ConfigError(f"{path}: {exc.errors()[0]['msg']}") from exc


def upstream(name: str, server: ServerConfig, folder: Path) -> Upstream:
    if server.url is None:
        return Upstream(
            name,
            StdioServerParameters(
                command=sys.executable if server.command == "python" else server.command,
                args=server.args,
                env=server.env or None,
                cwd=folder,
            ),
        )
    headers = None
    if server.token_env is not None:
        token = os.environ.get(server.token_env, "")
        if not token:
            raise ConfigError(f"server {name!r}: environment variable {server.token_env} isn't set")
        headers = {"Authorization": f"Bearer {token}"}
    return Upstream(name, server.url, headers)


def load(path: Path) -> Setup:
    config, folder = settings(path)
    upstreams = [upstream(name, server, folder) for name, server in config.servers.items()]
    pins = PinStore(folder / config.pins if config.pins else None)
    try:
        engine = policy_file.PolicyEngine(policy_file.load(folder / config.policy))
    except policy_file.PolicyError as exc:
        raise ConfigError(str(exc)) from exc
    model = None
    if config.injection_model is not None:
        try:
            model = load_model(
                folder / config.injection_model.path, config.injection_model.manifest_sha256
            )
        except ModelIntegrityError as exc:
            raise ConfigError(f"injection model: {exc}") from exc
    audit = None
    if config.audit_log is not None:
        try:
            head = folder / config.audit_head if config.audit_head else None
            audit = AuditLog(folder / config.audit_log, head_file=head)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"audit log: {exc}") from exc
    approvals = None
    if config.approvals is not None:
        approvals = Approvals(
            folder / config.approvals.folder, timeout=config.approvals.timeout_seconds
        )
    return Setup(upstreams, ToolGate(pins), engine, model, audit, approvals)
