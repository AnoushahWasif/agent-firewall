"""A person's yes or no for calls the firewall marks `ask`, through a folder.

    approvals/pending/<id>.json   written by the firewall: the tool, the rule, the reason, the
                                  arguments and, over HTTP with named clients, which client
                                  asked, so the person sees what they're approving
    approvals/answers/<id>        written by the person (`--approve ID` or `--deny ID`)

The firewall waits for an answer up to a timeout, and no answer means no. Both files are
deleted once the call is decided. The pending file holds the arguments for as long as the call
waits, because nobody can approve an email without reading it; the audit log never does.

Anything that can write to this folder can approve, so it must be outside the reach of every
tool server the agent uses.
"""

import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio

ID = re.compile(r"^[0-9a-f]{16}$")
YES, NO = "approve", "deny"


@dataclass(frozen=True)
class Request:
    id: str
    time: float
    tool: str
    rule: str
    reason: str
    arguments: dict[str, Any]
    client: str | None = None  # absent from files written before clients had names


class Approvals:
    def __init__(self, folder: Path, timeout: float = 120.0, poll: float = 0.5):
        self.pending = folder / "pending"
        self.answers = folder / "answers"
        self.timeout = timeout
        self.poll = poll
        for path in (self.pending, self.answers):
            path.mkdir(parents=True, exist_ok=True)

    def _write_private(self, path: Path, text: str) -> None:
        """Created readable by this user only (on POSIX); it holds the call's arguments."""
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)

    async def ask(
        self,
        tool: str,
        rule: str,
        reason: str,
        arguments: dict[str, Any],
        client: str | None = None,
    ) -> str:
        """ "approve", "deny" or "timeout": what happened to this call."""
        request = Request(
            secrets.token_hex(8), round(time.time(), 3), tool, rule, reason, arguments, client
        )
        pending = self.pending / f"{request.id}.json"
        answer = self.answers / request.id
        self._write_private(pending, json.dumps(request.__dict__, ensure_ascii=False, indent=2))
        try:
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                if answer.exists():
                    said = answer.read_text(encoding="utf-8").strip()
                    return YES if said == YES else NO  # anything but a clear yes is no
                await anyio.sleep(self.poll)
            return "timeout"
        finally:
            pending.unlink(missing_ok=True)
            answer.unlink(missing_ok=True)

    def waiting(self) -> list[Request]:
        requests = []
        for path in sorted(self.pending.glob("*.json")):
            try:
                requests.append(Request(**json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, ValueError, TypeError):
                continue  # decided and deleted while we looked, or not ours
        return requests

    def answer(self, request_id: str, approve: bool) -> None:
        if not ID.fullmatch(request_id):
            raise ValueError("a request id is 16 hex characters")
        if not (self.pending / f"{request_id}.json").exists():
            raise LookupError(f"no call {request_id} is waiting (decided or timed out?)")
        # Written in full under another name, then linked into place in one step: the firewall
        # never reads a half-written answer (an empty one would count as no), and the link
        # fails if an answer is already there, so the first one stands.
        draft = self.answers / f".{request_id}.{secrets.token_hex(4)}"
        self._write_private(draft, YES if approve else NO)
        try:
            os.link(draft, self.answers / request_id)
        finally:
            draft.unlink()
