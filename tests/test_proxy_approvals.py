"""Calls marked ask, through the real firewall: what a person's answer does."""

import json

import anyio
import pytest
from mcp import Client

from agent_firewall.approvals import Approvals
from agent_firewall.audit import AuditLog
from agent_firewall.policy import PolicyEngine, load
from agent_firewall.proxy.server import Upstream, build_firewall
from agent_firewall.tools import email_outbox

pytestmark = pytest.mark.anyio

REPORT = {"to": ["me@example.com"], "subject": "nightly", "body": "all quiet"}


@pytest.fixture
def setup(tmp_path):
    (tmp_path / "policy.toml").write_text('[tools."email__send_report"]\nask = true\n')

    def make(timeout=5.0):
        approvals = Approvals(tmp_path / "approvals", timeout=timeout, poll=0.01)
        server = build_firewall(
            [Upstream("email", email_outbox.build_server(tmp_path / "outbox"))],
            policy=PolicyEngine(load(tmp_path / "policy.toml")),
            audit=AuditLog(tmp_path / "audit.jsonl"),
            approvals=approvals,
        )
        return server, approvals

    return tmp_path, make


async def send_with(server, approvals, answer):
    """Send the report; a person in another task answers once it's waiting (None: nobody)."""
    async with Client(server) as c, anyio.create_task_group() as tg:
        if answer is not None:

            async def person():
                with anyio.fail_after(5):
                    while not approvals.waiting():
                        await anyio.sleep(0.01)
                approvals.answer(approvals.waiting()[0].id, approve=answer)

            tg.start_soon(person)
        return await c.call_tool("email__send_report", REPORT)


def outbox(tmp_path):
    folder = tmp_path / "outbox"
    return list(folder.iterdir()) if folder.exists() else []


def audit_rules(tmp_path):
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line)["rule"] for line in lines if '"approval"' in line]


async def test_an_approved_call_reaches_the_tool_and_is_logged(setup):
    tmp_path, make = setup
    result = await send_with(*make(), answer=True)
    assert not result.is_error and len(outbox(tmp_path)) == 1
    assert audit_rules(tmp_path) == ["APPROVED"]


async def test_a_denied_call_never_reaches_the_tool(setup):
    tmp_path, make = setup
    result = await send_with(*make(), answer=False)
    assert result.is_error and "Not approved" in result.content[0].text
    assert outbox(tmp_path) == [] and audit_rules(tmp_path) == ["DENIED"]


async def test_silence_is_no(setup):
    tmp_path, make = setup
    result = await send_with(*make(timeout=0.2), answer=None)
    assert result.is_error and outbox(tmp_path) == []
    assert audit_rules(tmp_path) == ["TIMEOUT"]
