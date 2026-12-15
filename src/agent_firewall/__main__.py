"""Run the firewall over stdio. Point an MCP agent at this command instead of at its tool servers.

python -m agent_firewall --config firewall.toml
python -m agent_firewall --config firewall.toml --http 8766        (agents connect by URL)
python -m agent_firewall --config firewall.toml --dashboard [--port 8765]
python -m agent_firewall --verify-audit audit.jsonl [--expect-head HASH]
python -m agent_firewall --approvals approvals --pending | --approve ID | --deny ID
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

import anyio
from mcp.server.stdio import stdio_server

from agent_firewall import audit, config, dashboard, serve_http
from agent_firewall.approvals import Approvals
from agent_firewall.checks.pins import PinFileError
from agent_firewall.proxy.server import build_firewall


def firewall(config_path: Path):
    setup = config.load(config_path)
    return build_firewall(
        setup.upstreams,
        setup.gate,
        setup.policy,
        setup.model,
        audit=setup.audit,
        approvals=setup.approvals,
    )


async def serve(config_path: Path) -> None:
    server = firewall(config_path)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def verify_audit(path: Path, expect_head: str | None = None) -> int:
    try:
        result = audit.verify(path)
        anchor = audit.anchored_at(path, expect_head) if expect_head and result.ok else None
    except OSError as exc:
        print(f"agent-firewall: {exc}", file=sys.stderr)
        return 2
    if not result.ok:
        good = f"{result.lines} good lines before it"
        print(f"{path}: chain broken at line {result.broken_at} ({good})")
        return 1
    print(f"{path}: {result.lines} lines, chain intact, head {result.head}")
    if expect_head is None:
        return 0
    if anchor is None:
        # The chain checks out, but the line the saved head named is gone: cut back or rewritten.
        print(f"{path}: expected head not found: lines were cut, or the log was rewritten")
        return 1
    print(f"{path}: expected head is line {anchor}, {result.lines - anchor} lines written since")
    return 0


def answer_calls(approvals: Approvals, pending: bool, approve: str, deny: str) -> int:
    if pending:
        for r in approvals.waiting():
            asker = f"  from {r.client}" if r.client else ""
            print(f"{r.id}  {r.tool}{asker}  ({r.rule}: {r.reason})")
            print(f"    arguments: {json.dumps(r.arguments, ensure_ascii=False)}")
        return 0
    try:
        approvals.answer(approve or deny, approve=bool(approve))
    except (ValueError, LookupError, FileExistsError) as exc:
        print(f"agent-firewall: {exc or 'already answered'}", file=sys.stderr)
        return 1
    return 0


def run_dashboard(config_path: Path, port: int) -> int:
    try:
        settings, folder = config.settings(config_path)
    except config.ConfigError as exc:
        print(f"agent-firewall: {exc}", file=sys.stderr)
        return 2
    sources = dashboard.Sources(
        folder / settings.audit_log if settings.audit_log else None,
        Approvals(folder / settings.approvals.folder) if settings.approvals else None,
        folder / settings.audit_head if settings.audit_head else None,
    )
    try:
        server = dashboard.serve(sources, port)
    except OSError as exc:
        print(f"agent-firewall: can't listen on 127.0.0.1:{port}: {exc}", file=sys.stderr)
        return 2
    print(
        f"dashboard on http://127.0.0.1:{server.server_address[1]}  (Ctrl+C stops it)", flush=True
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def run_http(config_path: Path, port: int) -> int:
    try:
        clients = config.client_tokens(config.settings(config_path)[0].clients)
        token, made_here = (clients, False) if clients else serve_http.token_from_env()
    except ValueError as exc:  # ConfigError is one too
        print(f"agent-firewall: {exc}", file=sys.stderr)
        return 2
    server = firewall(config_path)
    try:
        sock = serve_http.listen(port)
    except OSError as exc:
        print(f"agent-firewall: can't listen on 127.0.0.1:{port}: {exc}", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
    where = "made for this run only" if made_here else f"from {serve_http.TOKEN_ENV}"
    print(f"agent-firewall on {url}  (Ctrl+C stops it)", file=sys.stderr)
    if clients:
        print(f"bearer tokens: one per client ({', '.join(clients)})", file=sys.stderr, flush=True)
        if serve_http.TOKEN_ENV in os.environ:
            print(f"{serve_http.TOKEN_ENV} is ignored: the config names clients", file=sys.stderr)
    elif made_here:
        print(f"bearer token ({where}): {token}", file=sys.stderr, flush=True)
    else:
        print(f"bearer token: {where}", file=sys.stderr, flush=True)
    try:
        serve_http.http_server(server, sock, token).run(sockets=[sock])
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent_firewall", description=__doc__)
    task = parser.add_mutually_exclusive_group(required=True)
    task.add_argument("--config", type=Path, help="firewall TOML file")
    task.add_argument("--verify-audit", type=Path, metavar="FILE", help="check an audit log")
    parser.add_argument(
        "--expect-head", metavar="HASH", help="with --verify-audit: a head saved earlier"
    )
    task.add_argument("--pending", action="store_true", help="list calls waiting for a person")
    task.add_argument("--approve", metavar="ID", help="let a waiting call go ahead")
    task.add_argument("--deny", metavar="ID", help="refuse a waiting call")
    parser.add_argument("--approvals", type=Path, metavar="FOLDER", help="the approvals folder")
    parser.add_argument("--dashboard", action="store_true", help="with --config: serve the page")
    parser.add_argument("--port", type=int, default=8765, help="the dashboard's port")
    parser.add_argument(
        "--http", type=int, metavar="PORT", help="with --config: serve agents over HTTP, not stdio"
    )
    args = parser.parse_args(argv)
    if args.http is not None and (args.config is None or args.dashboard):
        parser.error("--http needs --config, and runs apart from --dashboard")
    if args.dashboard:
        if args.config is None:
            parser.error("--dashboard needs --config")
        return run_dashboard(args.config, args.port)
    if args.expect_head is not None:
        if args.verify_audit is None:
            parser.error("--expect-head goes with --verify-audit")
        if not re.fullmatch(r"[0-9a-f]{64}", args.expect_head):
            parser.error("--expect-head is a SHA-256: 64 lower-case hex characters")
    if args.verify_audit:
        return verify_audit(args.verify_audit, args.expect_head)
    if args.pending or args.approve or args.deny:
        if args.approvals is None:
            parser.error("--pending, --approve and --deny need --approvals FOLDER")
        return answer_calls(Approvals(args.approvals), args.pending, args.approve, args.deny)
    try:
        config.load(args.config)  # fail fast with a readable message, before stdio starts
    except (config.ConfigError, PinFileError) as exc:
        print(f"agent-firewall: {exc}", file=sys.stderr)
        return 2
    if args.http is not None:
        return run_http(args.config, args.http)
    anyio.run(serve, args.config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
