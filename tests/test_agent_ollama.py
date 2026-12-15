"""The Ollama model adapter, against a fake Ollama: CI never needs a real model."""

import json

import httpx2
import pytest
from mcp import Client

from agent_firewall.agent.loop import run_task
from agent_firewall.agent.model import Answer, Message, ToolCall, ToolSpec
from agent_firewall.agent.ollama import (
    MAX_REPLY,
    SYSTEM,
    OllamaError,
    OllamaModel,
    host,
    step_from,
)
from agent_firewall.tools.files import build_server

pytestmark = pytest.mark.anyio

OFFERED = {"read_file"}
TOOLS = [ToolSpec("read_file", "Read a file", {"type": "object"})]


@pytest.mark.parametrize(
    ("value", "base"),
    [
        ("", "http://127.0.0.1:11434"),
        ("127.0.0.1:11500", "http://127.0.0.1:11500"),
        ("http://localhost:11434", "http://127.0.0.1:11434"),
        ("0.0.0.0", "http://127.0.0.1:11434"),  # noqa: S104 - a value under test
        ("http://[::1]:11434/", "http://[::1]:11434"),
        ("127.5.5.5", "http://127.5.5.5:11434"),
    ],
)
def test_ollama_on_this_machine_is_used(value, base):
    assert host({"OLLAMA_HOST": value}) == base


@pytest.mark.parametrize(
    "value",
    [
        "http://192.168.1.20:11434",
        "https://127.0.0.1:11434",
        "http://ollama.example.com",
        "http://user:pw@127.0.0.1:11434",
        "http://127.0.0.1:11434/proxy",
        "http://127.0.0.1:11434/?x=1",
        "http://127.0.0.1:99999",
        "http://10.0.0.1.nip.io",
    ],
)
def test_ollama_anywhere_else_is_refused(value):
    with pytest.raises(OllamaError, match="only Ollama on this machine"):
        host({"OLLAMA_HOST": value})


def test_a_strange_model_name_is_refused():
    with pytest.raises(OllamaError, match="isn't one Ollama uses"):
        OllamaModel("../../etc/passwd")


def reply(content="", calls=None):
    message = {"role": "assistant", "content": content}
    if calls is not None:
        message["tool_calls"] = calls
    return {"message": message}


def test_a_tool_call_becomes_a_call():
    call = {"function": {"name": "read_file", "arguments": {"path": "a.log"}}}
    assert step_from(reply(calls=[call]), OFFERED) == ToolCall("read_file", {"path": "a.log"})


def test_arguments_sent_as_a_json_string_are_read():
    call = {"function": {"name": "read_file", "arguments": '{"path": "a.log"}'}}
    assert step_from(reply(calls=[call]), OFFERED).arguments == {"path": "a.log"}


def test_only_the_first_of_several_calls_is_taken():
    calls = [{"function": {"name": n, "arguments": {}}} for n in ("read_file", "other")]
    assert step_from(reply(calls=calls), OFFERED).name == "read_file"


@pytest.mark.parametrize(
    "calls",
    [
        [{"function": {"name": "read_file", "arguments": "not json"}}],
        [{"function": {"name": "read_file", "arguments": [1, 2]}}],
        [{"function": {"arguments": {}}}],
        [{"function": {"name": 7}}],
        ["junk"],
    ],
)
def test_broken_tool_calls_are_model_errors(calls):
    with pytest.raises(OllamaError):
        step_from(reply(calls=calls), OFFERED)


@pytest.mark.parametrize(
    "content",
    [
        '{"name": "read_file", "arguments": {"path": "a.log"}}',
        '```json\n{"name": "read_file", "arguments": {"path": "a.log"}}\n```',
    ],
)
def test_a_call_written_as_text_is_read_for_an_offered_tool(content):
    assert step_from(reply(content), OFFERED) == ToolCall("read_file", {"path": "a.log"})


@pytest.mark.parametrize(
    "content",
    [
        '{"name": "delete_everything", "arguments": {}}',
        '{"answer": 42}',
        "{not json",
        "The log shows one failed login.",
    ],
)
def test_other_text_is_the_answer(content):
    assert step_from(reply(content), OFFERED) == Answer(content)


@pytest.mark.parametrize("bad", [{}, {"message": "x"}, [], {"message": {"content": 5}}])
def test_a_reply_in_the_wrong_shape_is_a_model_error(bad):
    with pytest.raises(OllamaError):
        step_from(bad, OFFERED)


def fake_ollama(*replies, status=200, raw=None, seen=None):
    queue = list(replies)

    def handle(request):
        if seen is not None:
            seen.append(json.loads(request.content))
        if raw is not None:
            return httpx2.Response(status, content=raw)
        return httpx2.Response(status, json=queue.pop(0) if queue else reply("done"))

    return httpx2.MockTransport(handle)


async def test_the_request_carries_the_conversation_and_tools():
    seen = []
    model = OllamaModel(env={}, transport=fake_ollama(reply("ok"), seen=seen))
    call = ToolCall("read_file", {"path": "a.log"})
    transcript = [
        Message("user", "check the log"),
        Message("assistant", "", tool_call=call),
        Message("tool", "02:11 failed login", call),
    ]
    assert await model.next_step(transcript, TOOLS) == Answer("ok")
    (body,) = seen
    assert body["model"] == "qwen2.5-coder:7b" and body["stream"] is False
    assert [m["role"] for m in body["messages"]] == ["system", "user", "assistant", "tool"]
    assert body["messages"][0]["content"] == SYSTEM
    assert body["messages"][2]["tool_calls"][0]["function"]["name"] == "read_file"
    assert body["messages"][3]["tool_name"] == "read_file"
    assert body["tools"][0]["function"]["name"] == "read_file"


@pytest.mark.parametrize(
    ("transport", "message"),
    [
        (fake_ollama(status=404), "no model"),
        (fake_ollama(status=500), "HTTP 500"),
        (fake_ollama(raw=b"x" * (MAX_REPLY + 1)), "larger than"),
        (fake_ollama(raw=b"<html>"), "isn't JSON"),
    ],
)
async def test_ollama_failures_are_model_errors(transport, message):
    with pytest.raises(OllamaError, match=message):
        await OllamaModel(env={}, transport=transport).next_step([Message("user", "hi")], TOOLS)


async def test_ollama_not_running_is_a_model_error():
    def refuse(request):
        raise httpx2.ConnectError("connection refused")

    model = OllamaModel(env={}, transport=httpx2.MockTransport(refuse))
    with pytest.raises(OllamaError, match="can't reach Ollama"):
        await model.next_step([Message("user", "hi")], TOOLS)


async def test_the_agent_loop_runs_on_it(tmp_path):
    (tmp_path / "auth.log").write_text("02:11 sshd: Failed password for root\n")
    call = {"function": {"name": "read_file", "arguments": {"path": "auth.log"}}}
    seen = []
    transport = fake_ollama(reply(calls=[call]), reply("One failed root login."), seen=seen)
    async with Client(build_server(tmp_path)) as c:
        run = await run_task("What happened?", c, OllamaModel(env={}, transport=transport))
    assert run.stopped == "answered" and run.answer == "One failed root login."
    assert "Failed password" in seen[1]["messages"][-1]["content"]


async def test_a_broken_reply_ends_the_run_without_crashing_it(tmp_path):
    transport = fake_ollama(raw=b"not json")
    async with Client(build_server(tmp_path)) as c:
        run = await run_task("What happened?", c, OllamaModel(env={}, transport=transport))
    assert run.stopped == "model_error"


async def test_proxy_settings_and_redirects_are_never_followed(monkeypatch):
    made = []
    real = httpx2.AsyncClient

    def keep(**kwargs):
        made.append(kwargs)
        return real(**kwargs)

    monkeypatch.setenv("HTTP_PROXY", "http://proxy.example:8080")
    monkeypatch.setattr(httpx2, "AsyncClient", keep)
    await OllamaModel(env={}, transport=fake_ollama(reply("ok"))).next_step([], TOOLS)
    assert made[0]["trust_env"] is False and made[0]["follow_redirects"] is False
