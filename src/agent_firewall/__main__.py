"""Run the firewall over stdio. Point an MCP agent at this command instead of at its tool servers.

python -m agent_firewall --config firewall.toml
python -m agent_firewall --verify-audit audit.jsonl
"""

import argparse
import sys
from pathlib import Path

import anyio
from mcp.server.stdio import stdio_server

from agent_firewall import audit, config
from agent_firewall.checks.pins import PinFileError
from agent_firewall.proxy.server import build_firewall


async def serve(config_path: Path) -> None:
    setup = config.load(config_path)
    server = build_firewall(
        setup.upstreams, setup.gate, setup.policy, setup.model, audit=setup.audit
    )
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def verify_audit(path: Path) -> int:
    try:
        result = audit.verify(path)
    except OSError as exc:
        print(f"agent-firewall: {exc}", file=sys.stderr)
        return 2
    if result.ok:
        print(f"{path}: {result.lines} lines, chain intact, head {result.head}")
        return 0
    print(f"{path}: chain broken at line {result.broken_at} ({result.lines} good lines before it)")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent_firewall", description=__doc__)
    task = parser.add_mutually_exclusive_group(required=True)
    task.add_argument("--config", type=Path, help="firewall TOML file")
    task.add_argument("--verify-audit", type=Path, metavar="FILE", help="check an audit log")
    args = parser.parse_args(argv)
    if args.verify_audit:
        return verify_audit(args.verify_audit)
    try:
        config.load(args.config)  # fail fast with a readable message, before stdio starts
    except (config.ConfigError, PinFileError) as exc:
        print(f"agent-firewall: {exc}", file=sys.stderr)
        return 2
    anyio.run(serve, args.config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
