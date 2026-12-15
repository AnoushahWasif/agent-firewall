"""A real model for the agent loop: a local one, through Ollama's chat API with tools.

The conversation holds tool output, which can hold files and secrets, so it must stay on this
machine. Only a loopback address is accepted, even from OLLAMA_HOST; proxy settings are ignored;
redirects aren't followed; the reply has a size cap and a time limit.

Small models don't always use Ollama's tool-call field. Some write the call as JSON in the
text instead ({"name": ..., "arguments": {...}}), so that is read as a call too, but only for a
tool that was offered.
"""

import ipaddress
import json
import os
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

import httpx2

from agent_firewall.agent.model import Answer, Message, Step, ToolCall, ToolSpec

DEFAULT_HOST = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5-coder:7b"
TIMEOUT = 600.0  # seconds per step; a 7B model on a laptop CPU can take minutes
MAX_TOKENS = 1024  # a tool call or a short answer; a model stuck repeating itself stops here
MAX_REPLY = 1024 * 1024  # bytes
MODEL_NAME = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,80}$")
# No security advice in here on purpose: the point is to see what an ordinary agent does.
SYSTEM = (
    "You are an assistant that completes the user's task using the tools provided. "
    "Call one tool at a time. When the task is done, reply with a short final answer."
)


class OllamaError(RuntimeError):
    pass


def host(env: Mapping[str, str] = os.environ) -> str:
    """Ollama's address from OLLAMA_HOST, refused unless it's this machine."""
    raw = env.get("OLLAMA_HOST", "").strip() or DEFAULT_HOST
    if "://" not in raw:
        raw = "http://" + raw
    refuse = OllamaError(
        f"OLLAMA_HOST={raw[:80]!r}: only Ollama on this machine is used "
        "(127.0.0.1, localhost or ::1), because the conversation holds tool output"
    )
    try:
        parts = urlsplit(raw)
        port = parts.port or 11434
    except ValueError as exc:
        raise refuse from exc
    if parts.scheme != "http" or parts.username or parts.password or parts.path not in ("", "/"):
        raise refuse
    if parts.query or parts.fragment or not parts.hostname:
        raise refuse
    if parts.hostname == "localhost":
        return f"http://127.0.0.1:{port}"  # no name lookup to trust
    try:
        ip = ipaddress.ip_address(parts.hostname)
    except ValueError as exc:
        raise refuse from exc
    if ip.is_unspecified:  # 0.0.0.0 is how the server is told to listen everywhere
        return f"http://127.0.0.1:{port}"
    if not ip.is_loopback:
        raise refuse
    return f"http://[{ip}]:{port}" if ip.version == 6 else f"http://{ip}:{port}"


def to_chat(transcript: Sequence[Message]) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM}]
    for m in transcript:
        if m.role == "assistant" and m.tool_call is not None:
            call = {"function": {"name": m.tool_call.name, "arguments": m.tool_call.arguments}}
            messages.append({"role": "assistant", "content": "", "tool_calls": [call]})
        elif m.role == "tool":
            name = m.tool_call.name if m.tool_call else ""
            messages.append({"role": "tool", "content": m.content, "tool_name": name})
        else:
            messages.append({"role": m.role, "content": m.content})
    return messages


def to_tools(tools: Sequence[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.input_schema,
            },
        }
        for t in tools
    ]


def _arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else {}
        except ValueError as exc:
            raise OllamaError("the model's tool arguments aren't JSON") from exc
    if not isinstance(raw, dict):
        raise OllamaError("the model's tool arguments aren't an object")
    return raw


FENCE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL)


def _call_in_text(content: str, offered: set[str]) -> ToolCall | None:
    text = content.strip()
    fenced = FENCE.match(text)
    if fenced:
        text = fenced.group(1)
    if not text.startswith("{"):
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("name") not in offered:
        return None
    return ToolCall(data["name"], _arguments(data.get("arguments", {})))


def step_from(reply: Any, offered: set[str]) -> Step:
    """The loop's next step from Ollama's /api/chat reply."""
    try:
        message = reply["message"]
        content = message.get("content") or ""
        calls = message.get("tool_calls") or []
    except (KeyError, TypeError, AttributeError) as exc:
        raise OllamaError("Ollama's reply isn't the chat format expected") from exc
    if not isinstance(content, str) or not isinstance(calls, list):
        raise OllamaError("Ollama's reply isn't the chat format expected")
    if calls:
        try:
            function = calls[0]["function"]
            name = function["name"]
        except (KeyError, TypeError) as exc:
            raise OllamaError("the model's tool call has no name") from exc
        if not isinstance(name, str):
            raise OllamaError("the model's tool call has no name")
        # Only the first: the loop runs one call per step, like the scripted agents.
        return ToolCall(name, _arguments(function.get("arguments", {})))
    return _call_in_text(content, offered) or Answer(content)


class OllamaModel:
    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        timeout: float = TIMEOUT,
        env: Mapping[str, str] = os.environ,
        transport: httpx2.AsyncBaseTransport | None = None,
    ):
        if not MODEL_NAME.match(model):
            raise OllamaError(f"model name {model[:80]!r} isn't one Ollama uses")
        self.model = model
        self.base = host(env)
        self.timeout = timeout
        self._transport = transport  # tests pass a fake one

    async def next_step(self, transcript: Sequence[Message], tools: Sequence[ToolSpec]) -> Step:
        body = {
            "model": self.model,
            "messages": to_chat(transcript),
            "tools": to_tools(tools),
            "stream": False,
            "options": {"temperature": 0, "num_ctx": 16384, "num_predict": MAX_TOKENS},
        }
        async with httpx2.AsyncClient(
            trust_env=False,  # no HTTP_PROXY: the request must not leave the machine
            follow_redirects=False,
            timeout=self.timeout,
            transport=self._transport,
        ) as http:
            try:
                async with http.stream("POST", f"{self.base}/api/chat", json=body) as response:
                    if response.status_code == 404:
                        raise OllamaError(f"Ollama has no model {self.model!r}")
                    if response.status_code != 200:
                        raise OllamaError(f"Ollama answered HTTP {response.status_code}")
                    raw = bytearray()
                    async for chunk in response.aiter_bytes():
                        raw += chunk
                        if len(raw) > MAX_REPLY:
                            raise OllamaError(f"Ollama's reply is larger than {MAX_REPLY} bytes")
            except httpx2.HTTPError as exc:
                raise OllamaError(f"can't reach Ollama at {self.base}") from exc
        try:
            reply = json.loads(raw)
        except ValueError as exc:
            raise OllamaError("Ollama's reply isn't JSON") from exc
        return step_from(reply, {t.name for t in tools})
