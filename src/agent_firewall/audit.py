"""The audit log: one JSON line per firewall decision, each chained to the one before it.

    {"time": ..., "stage": "call", "tool": "email__send_report", "verdict": "ASK",
     "rule": "POL05", "reason": "...", "prev": "<hash of the previous line>"}

Over HTTP, a client on the older, session-based MCP protocol gets "session" on its lines: a
short hash of its session, so agents connected at the same time can be told apart. Over stdio
there's one agent, and the 2026-07-28 protocol has no sessions, so their lines have no such field.
When the config gives each HTTP client its own token, lines also carry "client": the name of the
client whose token made the call, whatever the protocol.

Every line carries the SHA-256 of the line before it (the first carries 64 zeros), so editing,
deleting or reordering a line breaks the chain from that point, and `verify` says where. It
shows tampering; it can't stop someone who can write the file from rewriting all of it, or
cutting lines off the end. Keep the last hash (`AuditLog.head`) somewhere else: `anchored_at`
(and `--verify-audit --expect-head`) then shows whether the log still holds it.

Nothing a tool was given or returned goes in: rule reasons never carry data (`Decision`
refuses reasons over 200 characters, and every rule writes a fixed sentence).
"""

import hashlib
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from agent_firewall.checks.verdict import Decision

GENESIS = "0" * 64
FIELDS = ("time", "stage", "tool", "verdict", "rule", "reason", "prev")
OPTIONAL = {"session", "client"}


def line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(
        self,
        path: Path,
        clock: Callable[[], float] = time.time,
        head_file: Path | None = None,
    ):
        """`head_file`, if given, always holds the current head (rewritten after every line):
        keep it where whoever can write the log can't, and pass it to `--expect-head`."""
        self.path = path
        self.clock = clock
        self.head_file = head_file
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        # Continue an existing chain, after checking it: appending to a broken log would make
        # the new lines look like they vouch for the old ones.
        result = verify(path) if path.exists() else Verification(True, 0, GENESIS, None)
        if not result.ok:
            raise ValueError(f"{path} is already broken at line {result.broken_at}")
        # And it must still hold the head saved last time. Otherwise lines were cut, or the log
        # rewritten, and saving the new head would wipe out the evidence.
        if head_file is not None and head_file.exists():
            saved = head_file.read_text(encoding="utf-8").strip()
            found = anchored_at(path, saved) if path.exists() else (0 if saved == GENESIS else None)
            if found is None:
                raise ValueError(
                    f"{path} doesn't hold the head saved in {head_file}: "
                    "lines were cut or the log was rewritten"
                )
        self.head = result.head
        self._save_head()

    def _save_head(self) -> None:
        if self.head_file is None:
            return
        # Written in full beside it, then renamed over it: a crash never leaves half a hash.
        self.head_file.parent.mkdir(parents=True, exist_ok=True)
        draft = self.head_file.with_name(self.head_file.name + ".tmp")
        draft.write_text(self.head + "\n", encoding="utf-8")
        os.replace(draft, self.head_file)

    def record(
        self,
        stage: str,
        tool: str,
        decision: Decision,
        session: str | None = None,
        client: str | None = None,
    ) -> None:
        with self._lock:
            entry = {
                "time": round(self.clock(), 3),
                "stage": stage,
                "tool": tool,
                "verdict": decision.verdict.name,
                "rule": decision.rule,
                "reason": decision.reason,
                "prev": self.head,
            }
            if session is not None:
                entry["session"] = session
            if client is not None:
                entry["client"] = client
            line = json.dumps(entry, sort_keys=True, ensure_ascii=False)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()
            self.head = line_hash(line)
            self._save_head()


@dataclass(frozen=True)
class Verification:
    ok: bool
    lines: int
    head: str  # hash of the last good line
    broken_at: int | None  # 1-based line number where the chain first breaks


def verify(path: Path) -> Verification:
    previous, count = GENESIS, 0
    with path.open(encoding="utf-8") as f:
        for number, raw in enumerate(f, 1):
            line = raw.rstrip("\n")
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return Verification(False, count, previous, number)
            if not isinstance(entry, dict) or not set(FIELDS) <= set(entry) <= {*FIELDS, *OPTIONAL}:
                return Verification(False, count, previous, number)
            if entry["prev"] != previous:
                return Verification(False, count, previous, number)
            previous, count = line_hash(line), count + 1
    return Verification(True, count, previous, None)


def anchored_at(path: Path, head: str) -> int | None:
    """The line whose hash is `head` (0 for the genesis head of an empty log), or None.

    `head` is one saved somewhere else earlier. A log cut back before that line, or rewritten
    from scratch, no longer contains it. Run `verify` first: only on an intact chain does a
    line's hash vouch for every line before it."""
    if head == GENESIS:
        return 0
    with path.open(encoding="utf-8") as f:
        for number, raw in enumerate(f, 1):
            if line_hash(raw.rstrip("\n")) == head:
                return number
    return None
