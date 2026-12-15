import json

import anyio
import pytest

from agent_firewall.approvals import Approvals

pytestmark = pytest.mark.anyio

ARGS = {"to": ["me@example.com"], "subject": "report", "body": "all quiet"}


async def ask_and_answer(approvals, respond):
    """Start a call waiting, let `respond` act on the pending request, return the outcome."""
    outcome = {}

    async def call():
        outcome["value"] = await approvals.ask(
            "email__send_report", "POL05", "a person approves", ARGS
        )

    async with anyio.create_task_group() as tg:
        tg.start_soon(call)
        with anyio.fail_after(5):
            while not approvals.waiting():
                await anyio.sleep(0.01)
        respond(approvals.waiting()[0])
    return outcome["value"]


def folder_is_empty(approvals):
    return not list(approvals.pending.iterdir()) and not list(approvals.answers.iterdir())


async def test_an_approved_call_goes_ahead_and_leaves_nothing_behind(tmp_path):
    approvals = Approvals(tmp_path, timeout=5, poll=0.01)
    result = await ask_and_answer(approvals, lambda r: approvals.answer(r.id, approve=True))
    assert result == "approve" and folder_is_empty(approvals)


async def test_the_person_sees_the_tool_the_reason_and_the_arguments(tmp_path):
    approvals = Approvals(tmp_path, timeout=5, poll=0.01)
    seen = []

    def look(request):
        seen.append(request)
        approvals.answer(request.id, approve=False)

    assert await ask_and_answer(approvals, look) == "deny"
    (request,) = seen
    assert (request.tool, request.rule, request.arguments) == ("email__send_report", "POL05", ARGS)
    assert len(request.id) == 16


async def test_no_answer_in_time_is_no(tmp_path):
    approvals = Approvals(tmp_path, timeout=0.2, poll=0.01)
    result = await approvals.ask("email__send_report", "POL05", "a person approves", ARGS)
    assert result == "timeout" and folder_is_empty(approvals)


async def test_anything_but_a_clear_yes_is_no(tmp_path):
    approvals = Approvals(tmp_path, timeout=5, poll=0.01)

    def scribble(request):
        (approvals.answers / request.id).write_text("yes please")

    assert await ask_and_answer(approvals, scribble) == "deny"


async def test_the_first_answer_stands(tmp_path):
    approvals = Approvals(tmp_path, timeout=5, poll=0.01)

    def twice(request):
        approvals.answer(request.id, approve=False)
        with pytest.raises(FileExistsError):
            approvals.answer(request.id, approve=True)

    assert await ask_and_answer(approvals, twice) == "deny"


def test_answers_need_a_real_waiting_id(tmp_path):
    approvals = Approvals(tmp_path)
    with pytest.raises(ValueError):
        approvals.answer("../../etc/passwd", approve=True)
    with pytest.raises(LookupError):
        approvals.answer("0123456789abcdef", approve=True)


def test_unreadable_pending_files_are_skipped(tmp_path):
    approvals = Approvals(tmp_path)
    (approvals.pending / "junk.json").write_text("{not json")
    (approvals.pending / "other.json").write_text(json.dumps({"unexpected": 1}))
    assert approvals.waiting() == []


async def test_the_person_sees_which_client_asked(tmp_path):
    approvals = Approvals(tmp_path, timeout=5, poll=0.01)
    seen = []

    async def call():
        await approvals.ask("email__send_report", "POL05", "a person approves", ARGS, "ide")

    async with anyio.create_task_group() as tg:
        tg.start_soon(call)
        with anyio.fail_after(5):
            while not approvals.waiting():
                await anyio.sleep(0.01)
        seen.extend(approvals.waiting())
        approvals.answer(seen[0].id, approve=False)
    assert seen[0].client == "ide"


def test_pending_files_from_before_client_names_still_load(tmp_path):
    approvals = Approvals(tmp_path)
    old = {"id": "a" * 16, "time": 1.0, "tool": "t__x", "rule": "POL05", "reason": "r"}
    (approvals.pending / f"{'a' * 16}.json").write_text(json.dumps(old | {"arguments": {}}))
    (request,) = approvals.waiting()
    assert request.client is None and request.tool == "t__x"
