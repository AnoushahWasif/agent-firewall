import http.client
import json
import re
import threading
from urllib.parse import urlencode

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


def page_token(port):
    _, _, body = get(port, "/")
    return re.search(r"name='token' value='([^']+)'", body).group(1)


def post(port, fields, origin="own", host=None, raw=None):
    body = raw if raw is not None else urlencode(fields).encode()
    headers = {
        "Host": host or f"127.0.0.1:{port}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Content-Length": str(len(body)),
    }
    if origin == "own":
        headers["Origin"] = f"http://127.0.0.1:{port}"
    elif origin:
        headers["Origin"] = origin
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/answer", body=body, headers=headers)
    response = conn.getresponse()
    return response.status


ID = "aaaaaaaaaaaaaaaa"


def answer_file(sources):
    path = sources.approvals.answers / ID
    return path.read_text() if path.exists() else None


def test_the_page_carries_buttons_with_its_token(running):
    _, _, body = get(running, "/")
    assert "Approve" in body and "Deny" in body and len(page_token(running)) >= 32


def test_a_form_from_our_own_page_answers_the_call(running, sources):
    status = post(running, {"token": page_token(running), "id": ID, "decision": "approve"})
    assert status == 303 and answer_file(sources) == "approve"


def test_a_browser_that_sends_no_origin_still_needs_the_token(running, sources):
    status = post(
        running, {"token": page_token(running), "id": ID, "decision": "deny"}, origin=None
    )
    assert status == 303 and answer_file(sources) == "deny"


@pytest.mark.parametrize(
    "case",
    ["no token", "wrong token", "other origin", "other host", "bad choice", "too big", "bad id"],
)
def test_cross_site_and_malformed_answers_write_nothing(running, sources, case):
    fields = {"token": page_token(running), "id": ID, "decision": "approve"}
    kwargs = {}
    if case == "no token":
        del fields["token"]
    elif case == "wrong token":
        fields["token"] = "x" * 43
    elif case == "other origin":
        kwargs["origin"] = "https://attacker.example"
    elif case == "other host":
        kwargs["host"] = f"attacker.example:{running}"
    elif case == "bad choice":
        fields["decision"] = "maybe"
    elif case == "too big":
        kwargs["raw"] = b"x" * 5000
    else:
        fields["id"] = "../../audit"
    try:
        status = post(running, fields, **kwargs)
    except (ConnectionResetError, ConnectionAbortedError):
        # The server refuses an oversized form without reading it. Closing with the body still
        # unread makes Windows reset the connection, sometimes before the 400 is read (#69).
        if case != "too big":
            raise
        status = None
    assert status in (400, 403, 421) or (case == "too big" and status is None)
    assert answer_file(sources) is None


def test_answering_twice_is_a_conflict(running, sources):
    token = page_token(running)
    assert post(running, {"token": token, "id": ID, "decision": "deny"}) == 303
    assert post(running, {"token": token, "id": ID, "decision": "approve"}) == 409
    assert answer_file(sources) == "deny"


def test_a_session_column_appears_only_when_lines_have_one(sources):
    assert "<th>Session</th>" not in render(sources)
    log = AuditLog(sources.audit_log)
    log.record("call", "files__read_file", Decision(Verdict.ALLOW, "OK", "ok"), session='"><b>x')
    page = render(sources)
    assert "<th>Session</th>" in page and "<b>x" not in page and "&lt;b&gt;x" in page


def test_a_client_column_appears_only_when_lines_have_one(sources):
    assert "<th>Client</th>" not in render(sources)
    log = AuditLog(sources.audit_log)
    log.record("call", "files__read_file", Decision(Verdict.ALLOW, "OK", "ok"), client="ide")
    page = render(sources)
    assert "<th>Client</th>" in page and "<td>ide</td>" in page


def test_the_page_checks_the_log_against_the_saved_head(sources, tmp_path):
    head_file = tmp_path / "audit.head"
    head_file.write_text(AuditLog(sources.audit_log).head + "\n")
    with_head = Sources(sources.audit_log, sources.approvals, head_file)
    assert "holds the saved head" in render(with_head)
    # Cut the last line: the chain is still intact, the saved head is gone.
    first = sources.audit_log.read_text().splitlines()[0]
    sources.audit_log.write_text(first + "\n")
    page = render(with_head)
    assert "chain intact, 1 lines" in page and "saved head missing" in page


def test_a_missing_head_file_is_said_plainly(sources, tmp_path):
    page = render(Sources(sources.audit_log, sources.approvals, tmp_path / "nowhere.head"))
    assert "no saved head to check against" in page
    assert "saved head" not in render(sources)


def test_a_refused_form_gets_its_answer_not_a_reset(running, sources):
    """Before #69 the body went unread on refusal, and Windows sometimes reset the connection
    before the 403 arrived. One reset in 30 tries was typical."""
    fields = {"token": page_token(running), "id": ID, "decision": "approve"}
    for _ in range(30):
        assert post(running, fields, origin="https://attacker.example") == 403
    assert answer_file(sources) is None


def test_a_client_that_sends_less_than_it_promised_is_dropped(sources):
    import socket

    server = serve(sources, port=0)
    server.RequestHandlerClass.timeout = 0.5
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(
                f"POST /answer HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "Content-Length: 100\r\n\r\ntoken=x".encode()
            )
            assert s.recv(1024) == b""  # closed, with no answer, once the read timed out
        assert answer_file(sources) is None
    finally:
        server.shutdown()
        server.server_close()


def test_a_waiting_calls_client_is_shown_and_escaped(sources):
    assert "<th>Client</th>" not in render(sources)
    request = json.loads((sources.approvals.pending / "aaaaaaaaaaaaaaaa.json").read_text())
    (sources.approvals.pending / "bbbbbbbbbbbbbbbb.json").write_text(
        json.dumps(request | {"id": "b" * 16, "client": XSS})
    )
    page = render(sources)
    assert "<th>Client</th>" in page and "<script>" not in page and "&lt;script&gt;" in page
