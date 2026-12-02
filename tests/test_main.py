"""The whole chain as real processes: client -> firewall (stdio) -> tool server (stdio)."""

import json
import sys

import pytest
from mcp import Client, StdioServerParameters

from agent_firewall.__main__ import main

pytestmark = pytest.mark.anyio


async def test_firewall_runs_tool_servers_as_subprocesses(tmp_path):
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared" / "notes.txt").write_bytes(b"through two processes")
    (tmp_path / "policy.toml").write_text('[tools."files__*"]\n')
    (tmp_path / "firewall.toml").write_text(
        'policy = "policy.toml"\n'
        "[servers.files]\n"
        'command = "python"\n'
        'args = ["-m", "agent_firewall.tools", "files", "--root", "shared"]\n'
    )
    firewall = StdioServerParameters(
        command=sys.executable,
        args=["-m", "agent_firewall", "--config", str(tmp_path / "firewall.toml")],
    )
    async with Client(firewall) as c:
        names = [t.name for t in (await c.list_tools()).tools]
        result = await c.call_tool("files__read_file", {"path": "notes.txt"})
    assert "files__read_file" in names
    assert result.content[0].text == "through two processes"


def test_a_bad_config_exits_with_a_message(tmp_path, capsys):
    (tmp_path / "bad.toml").write_text("servers = {}")
    assert main(["--config", str(tmp_path / "bad.toml")]) == 2
    assert "agent-firewall:" in capsys.readouterr().err


def test_a_corrupt_pin_file_exits_with_a_message(tmp_path, capsys):
    (tmp_path / "pins.json").write_text("not json")
    (tmp_path / "policy.toml").write_text('[tools."files__*"]\n')
    (tmp_path / "f.toml").write_text(
        'policy = "policy.toml"\npins = "pins.json"\n[servers.files]\ncommand = "x"'
    )
    assert main(["--config", str(tmp_path / "f.toml")]) == 2
    assert "pin file" in capsys.readouterr().err


def test_verify_audit_reports_an_intact_and_a_broken_chain(tmp_path, capsys):
    from agent_firewall.audit import AuditLog
    from agent_firewall.checks.verdict import ALLOWED

    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for _ in range(3):
        log.record("call", "files__read_file", ALLOWED)
    assert main(["--verify-audit", str(path)]) == 0
    assert "3 lines, chain intact" in capsys.readouterr().out
    rows = path.read_text().splitlines()
    path.write_text("\n".join([rows[0], rows[2]]) + "\n")
    assert main(["--verify-audit", str(path)]) == 1
    assert "broken at line 2" in capsys.readouterr().out
    assert main(["--verify-audit", str(tmp_path / "missing.jsonl")]) == 2


def test_pending_approve_and_deny_from_the_command_line(tmp_path, capsys):
    from agent_firewall.approvals import Approvals

    approvals = Approvals(tmp_path)
    for request_id in ("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"):
        request = {
            "id": request_id,
            "time": 1.0,
            "tool": "email__send_report",
            "rule": "POL05",
            "reason": "a person approves",
            "arguments": {"to": ["me@example.com"]},
        }
        (approvals.pending / f"{request_id}.json").write_text(json.dumps(request))
    assert main(["--approvals", str(tmp_path), "--pending"]) == 0
    listed = capsys.readouterr().out
    assert "aaaaaaaaaaaaaaaa  email__send_report" in listed and "me@example.com" in listed
    assert main(["--approvals", str(tmp_path), "--approve", "aaaaaaaaaaaaaaaa"]) == 0
    assert main(["--approvals", str(tmp_path), "--deny", "bbbbbbbbbbbbbbbb"]) == 0
    assert (approvals.answers / "aaaaaaaaaaaaaaaa").read_text() == "approve"
    assert (approvals.answers / "bbbbbbbbbbbbbbbb").read_text() == "deny"
    assert main(["--approvals", str(tmp_path), "--approve", "cccccccccccccccc"]) == 1


def test_answering_needs_the_approvals_folder(capsys):
    with pytest.raises(SystemExit):
        main(["--pending"])
    assert "--approvals FOLDER" in capsys.readouterr().err


def test_the_dashboard_starts_from_the_config_and_stops_cleanly(tmp_path, monkeypatch, capsys):
    from agent_firewall import dashboard

    (tmp_path / "policy.toml").write_text('[tools."files__*"]\n')
    (tmp_path / "firewall.toml").write_text(
        'policy = "policy.toml"\naudit_log = "audit.jsonl"\n[approvals]\nfolder = "approvals"\n'
        '[servers.files]\ncommand = "python"\n'
    )
    started = {}

    def stop_at_once(self):
        started["sources"] = self.RequestHandlerClass
        raise KeyboardInterrupt

    monkeypatch.setattr(dashboard.ThreadingHTTPServer, "serve_forever", stop_at_once)
    assert main(["--config", str(tmp_path / "firewall.toml"), "--dashboard", "--port", "0"]) == 0
    assert "dashboard on http://127.0.0.1:" in capsys.readouterr().out and started


def test_the_dashboard_needs_a_config(capsys):
    with pytest.raises(SystemExit):
        main(["--dashboard", "--verify-audit", "x"])
