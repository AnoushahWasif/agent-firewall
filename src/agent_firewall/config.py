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

Tool servers start in the config file's folder. They get a minimal environment (PATH, TEMP and
the like, from the MCP SDK) plus only the variables listed under `env`, so secrets in the
firewall's own environment never reach them.
"""

import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

from mcp import StdioServerParameters
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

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


class ConfigError(ValueError):
    pass


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: str = Field(min_length=1, max_length=500)
    args: list[str] = Field(default_factory=list, max_length=50)
    env: dict[str, str] = Field(default_factory=dict, max_length=50)


class ModelConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=500)
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ApprovalsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    folder: str = Field(min_length=1, max_length=500)
    timeout_seconds: float = Field(default=120.0, gt=0, le=3600)


class FirewallConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy: str = Field(min_length=1, max_length=500)
    pins: str | None = Field(default=None, min_length=1, max_length=500)
    audit_log: str | None = Field(default=None, min_length=1, max_length=500)
    approvals: ApprovalsConfig | None = None
    injection_model: ModelConfig | None = None
    servers: dict[str, ServerConfig] = Field(min_length=1, max_length=MAX_SERVERS)

    @field_validator("servers")
    @classmethod
    def names_follow_the_rules(cls, servers: dict[str, ServerConfig]):
        for name in servers:
            check_server_name(name)
        return servers


@dataclass(frozen=True)
class Setup:
    upstreams: list[Upstream]
    gate: ToolGate
    policy: policy_file.PolicyEngine
    model: InjectionModel | None = None
    audit: AuditLog | None = None
    approvals: Approvals | None = None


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


def load(path: Path) -> Setup:
    config, folder = settings(path)
    upstreams = [
        Upstream(
            name,
            StdioServerParameters(
                command=sys.executable if server.command == "python" else server.command,
                args=server.args,
                env=server.env or None,
                cwd=folder,
            ),
        )
        for name, server in config.servers.items()
    ]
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
            audit = AuditLog(folder / config.audit_log)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"audit log: {exc}") from exc
    approvals = None
    if config.approvals is not None:
        approvals = Approvals(
            folder / config.approvals.folder, timeout=config.approvals.timeout_seconds
        )
    return Setup(upstreams, ToolGate(pins), engine, model, audit, approvals)
