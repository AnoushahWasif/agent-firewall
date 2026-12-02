import http.client
import json
import threading

import pytest

from agent_firewall.approvals import Approvals
from agent_firewall.audit import AuditLog
from agent_firewall.checks.verdict import Decision, Verdict
from agent_firewall.dashboard import Sources, render, serve

XSS = "<script>alert(1)</script>"


@pytest.fixture
def sources(tmp_path):
    approvals = Approvals(tmp_path / "approvals")
    request = {
        "id": "aaaaaaaaaaaaaaaa",
        "time": 1.0,
        "tool": "email__send_report",
        "rule": "POL05",
        "reason": "a person approves",
        "arguments": {"to": ["me@example.com"], "body": XSS},
    }
    (approvals.pending / "aaaaaaaaaaaaaaaa.json").write_text(json.dumps(request))
    log = AuditLog(tmp_path / "audit.jsonl")
    log.record("call", "files__read_file", Decision(Verdict.ALLOW, "OK", "no check objected"))
    log.record("list", '<img src=x onerror="alert(2)">', Decision(Verdict.BLOCK, "TS02", "orders"))
    return Sources(tmp_path / "audit.jsonl", approvals)


def test_attacker_text_is_escaped_everywhere(sources):
    page = render(sources)
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "<img" not in page and "&lt;img" in page


def test_the_page_shows_what_waits_and_what_was_decided(sources):
    page = render(sources)
    assert "aaaaaaaaaaaaaaaa" in page and "me@example.com" in page
    assert "chain intact, 2 lines" in page and "ALLOW 1" in page and "BLOCK 1" in page


def test_a_broken_chain_is_shown_plainly(sources):
    lines = sources.audit_log.read_text().splitlines()
    sources.audit_log.write_text(lines[1] + "\n")
    assert "chain broken at line 1" in render(sources)


def test_without_approvals_or_a_log_it_says_so(tmp_path):
    page = render(Sources(None, None))
    assert "Approvals aren't set up" in page and "No audit log yet" in page


@pytest.fixture
def running(sources):
    server = serve(sources, port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def get(port, path, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path, headers={"Host": host or f"127.0.0.1:{port}"})
    response = conn.getresponse()
    return response.status, dict(response.getheaders()), response.read().decode()


def test_the_page_is_served_with_strict_headers(running):
    status, headers, body = get(running, "/")
    assert status == 200 and "agent-firewall" in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert "script-src" not in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert get(running, "/style.css")[0] == 200


def test_another_host_name_is_refused(running):
    """DNS rebinding: attacker.example resolving to 127.0.0.1 still sends its own Host."""
    status, _, body = get(running, "/", host=f"attacker.example:{running}")
    assert status == 421 and "aaaaaaaaaaaaaaaa" not in body


def test_unknown_paths_are_not_found(running):
    assert get(running, "/../audit.jsonl")[0] == 404


def test_it_listens_on_loopback_only(sources):
    server = serve(sources, port=0)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()
