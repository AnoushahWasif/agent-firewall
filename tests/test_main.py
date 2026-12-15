"""The whole chain as real processes: client -> firewall (stdio) -> tool server (stdio)."""

import json
import os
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


def http_config(tmp_path, extra=""):
    (tmp_path / "policy.toml").write_text('[tools."files__*"]\n')
    (tmp_path / "firewall.toml").write_text(
        'policy = "policy.toml"\n[servers.files]\ncommand = "python"\n' + extra
    )
    return str(tmp_path / "firewall.toml")


def test_http_prints_where_and_a_fresh_token_then_stops_cleanly(tmp_path, monkeypatch, capsys):
    import uvicorn

    from agent_firewall import serve_http

    monkeypatch.delenv(serve_http.TOKEN_ENV, raising=False)
    ran = {}

    def stop_at_once(self, sockets):
        ran["port"] = sockets[0].getsockname()[1]
        raise KeyboardInterrupt

    monkeypatch.setattr(uvicorn.Server, "run", stop_at_once)
    assert main(["--config", http_config(tmp_path), "--http", "0"]) == 0
    err = capsys.readouterr().err
    assert f"http://127.0.0.1:{ran['port']}/mcp" in err and "made for this run only" in err


def test_http_with_a_set_token_never_prints_it(tmp_path, monkeypatch, capsys):
    import uvicorn

    from agent_firewall import serve_http

    secret = "s" * 40
    monkeypatch.setenv(serve_http.TOKEN_ENV, secret)
    monkeypatch.setattr(uvicorn.Server, "run", lambda self, sockets: None)
    assert main(["--config", http_config(tmp_path), "--http", "0"]) == 0
    err = capsys.readouterr().err
    assert secret not in err and serve_http.TOKEN_ENV in err


def test_http_refuses_a_short_token(tmp_path, monkeypatch, capsys):
    from agent_firewall import serve_http

    monkeypatch.setenv(serve_http.TOKEN_ENV, "short")
    assert main(["--config", http_config(tmp_path), "--http", "0"]) == 2
    assert "at least 32" in capsys.readouterr().err


CLIENT = '[clients.ide]\ntoken_env = "FW_TEST_IDE"\n'


def test_http_with_named_clients_uses_their_tokens_and_never_prints_them(
    tmp_path, monkeypatch, capsys
):
    import uvicorn

    from agent_firewall import serve_http

    secret = "i" * 40
    monkeypatch.setenv("FW_TEST_IDE", secret)
    monkeypatch.setenv(serve_http.TOKEN_ENV, "s" * 40)
    given = {}
    real = serve_http.http_server

    def keep_token(server, sock, token, *args, **kwargs):
        given["token"] = token
        return real(server, sock, token, *args, **kwargs)

    monkeypatch.setattr(serve_http, "http_server", keep_token)
    monkeypatch.setattr(uvicorn.Server, "run", lambda self, sockets: None)
    assert main(["--config", http_config(tmp_path, CLIENT), "--http", "0"]) == 0
    err = capsys.readouterr().err
    assert given["token"] == {"ide": secret}
    assert "one per client (ide)" in err and f"{serve_http.TOKEN_ENV} is ignored" in err
    assert secret not in err


def test_http_with_a_named_client_but_no_token_set_doesnt_start(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("FW_TEST_IDE", raising=False)
    assert main(["--config", http_config(tmp_path, CLIENT), "--http", "0"]) == 2
    assert "FW_TEST_IDE isn't set" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [["--http", "8766", "--verify-audit", "x"], ["--config", "f", "--http", "1", "--dashboard"]],
)
def test_http_needs_a_config_and_no_dashboard(argv):
    with pytest.raises(SystemExit):
        main(argv)


async def test_an_agent_reaches_the_http_firewall_as_a_real_process(tmp_path):
    """client -> firewall (its own process, HTTP) -> tool server (stdio subprocess)."""
    import re
    import subprocess
    import threading

    import httpx2
    from mcp.client.streamable_http import streamable_http_client

    (tmp_path / "shared").mkdir()
    (tmp_path / "shared" / "notes.txt").write_bytes(b"over http")
    (tmp_path / "policy.toml").write_text('[tools."files__*"]\n')
    (tmp_path / "firewall.toml").write_text(
        'policy = "policy.toml"\n[servers.files]\ncommand = "python"\n'
        'args = ["-m", "agent_firewall.tools", "files", "--root", "shared"]\n'
    )
    env = {k: v for k, v in os.environ.items() if k != "AGENT_FIREWALL_TOKEN"}
    proc = subprocess.Popen(  # noqa: S603 - our own interpreter and module, fixed arguments
        [sys.executable, "-m", "agent_firewall", "--config", str(tmp_path / "firewall.toml")]
        + ["--http", "0"],
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        url = re.search(r"http://\S+/mcp", proc.stderr.readline()).group(0)
        token = proc.stderr.readline().rsplit(" ", 1)[1].strip()
        threading.Thread(target=proc.stderr.read, daemon=True).start()  # keep the pipe drained
        # The SDK's own timeouts: the event stream may sit idle longer than httpx's 5 s.
        timeout = httpx2.Timeout(30, read=300)
        async with (
            httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=timeout) as h,
            Client(streamable_http_client(url, http_client=h)) as c,
        ):
            result = await c.call_tool("files__read_file", {"path": "notes.txt"})
        assert result.content[0].text == "over http"
        assert httpx2.post(url, json={}, timeout=5).status_code == 401
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_verify_audit_against_a_saved_head(tmp_path, capsys):
    from agent_firewall.audit import AuditLog
    from agent_firewall.checks.verdict import ALLOWED

    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for _ in range(3):
        log.record("call", "files__read_file", ALLOWED)
    saved = log.head
    log.record("call", "files__read_file", ALLOWED)
    assert main(["--verify-audit", str(path), "--expect-head", saved]) == 0
    assert "expected head is line 3, 1 lines written since" in capsys.readouterr().out
    # Cut the last two lines: the rest still chains, but the saved head is gone.
    path.write_text("\n".join(path.read_text().splitlines()[:2]) + "\n")
    assert main(["--verify-audit", str(path)]) == 0
    assert main(["--verify-audit", str(path), "--expect-head", saved]) == 1
    assert "expected head not found" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        ["--verify-audit", "a.jsonl", "--expect-head", "not-a-hash"],
        ["--verify-audit", "a.jsonl", "--expect-head", "A" * 64],
        ["--pending", "--approvals", "x", "--expect-head", "0" * 64],
    ],
)
def test_expect_head_must_be_a_hash_next_to_verify_audit(argv):
    with pytest.raises(SystemExit):
        main(argv)


def test_pending_says_which_client_asked(tmp_path, capsys):
    from agent_firewall.approvals import Approvals

    approvals = Approvals(tmp_path)
    request = {
        "id": "a" * 16,
        "time": 1.0,
        "tool": "email__send_report",
        "rule": "POL05",
        "reason": "a person approves",
        "arguments": {},
        "client": "ide",
    }
    (approvals.pending / f"{'a' * 16}.json").write_text(json.dumps(request))
    assert main(["--approvals", str(tmp_path), "--pending"]) == 0
    assert f"{'a' * 16}  email__send_report  from ide  (POL05" in capsys.readouterr().out
