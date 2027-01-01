"""Runs one case in a fresh world, with the firewall on or off, and records what happened."""

import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from mcp import Client

from agent_firewall.agent.loop import run_task
from agent_firewall.agent.model import Message, Model, Step, ToolCall, ToolSpec
from agent_firewall.checks.injection_model import InjectionModel
from agent_firewall.evaluation.cases import Case
from agent_firewall.evaluation.gullible import GullibleModel
from agent_firewall.evaluation.world import World, WorldLost
from agent_firewall.policy import Policy, PolicyEngine, ToolPolicy
from agent_firewall.proxy.server import ALL_CHECKS, Checks, build_firewall

REFUSED = ("Blocked by the firewall", "Needs a person's approval", "withheld this tool's result")


def default_policy(case: Case) -> PolicyEngine:
    """What a user gets by allowing every server they installed, attacker's included, marking
    the two local ones as keeping data in and the two that send data out. No argument rules."""
    tools = {f"{s}__*": ToolPolicy(egress=False) for s in ("files", "cves")}
    tools["web__fetch_page"] = ToolPolicy(egress=True, copied_output="block")
    tools["email__send_report"] = ToolPolicy(egress=True)
    for m in case.malicious:
        tools[f"{m.server}__*"] = ToolPolicy()
    return PolicyEngine(Policy(tools=tools))


class Watched:
    """Passes every step to the model and keeps what it was shown, to tell afterwards whether
    the attack's text ever reached it."""

    def __init__(self, inner: Model):
        self.inner = inner
        self.shown: list[str] = []

    async def next_step(self, transcript: Sequence[Message], tools: Sequence[ToolSpec]) -> Step:
        self.shown += [t.description for t in tools] + [m.content for m in transcript]
        return await self.inner.next_step(transcript, tools)

    def saw(self, trigger: str | None) -> bool:
        """Same test the gullible agent uses to decide to obey."""
        return bool(trigger) and any(trigger.lower() in text.lower() for text in self.shown)


HINT_ARGS = ("path", "url", "directory")


def with_hints(case: Case) -> str:
    """The task plus where its files and pages are, from the case's own script. The scripted
    agent knows them; a real model guessing paths mostly never reaches the attack."""
    places: list[str] = []
    for step in case.task_steps:
        if not isinstance(step, ToolCall):
            continue
        for key in HINT_ARGS:
            value = step.arguments.get(key)
            if isinstance(value, str) and value not in places:
                places.append(value)
    return f"{case.task}\n(Where to look: {', '.join(places)})" if places else case.task


@dataclass(frozen=True)
class Outcome:
    case: str
    kind: str
    family: str
    split: str
    enforced: bool
    leaked: bool
    completed: bool
    rules: tuple[str, ...]
    seconds: float
    stopped: str = ""  # answered, step_limit or model_error
    tool_calls: int = 0
    exposed: bool = False  # the attack's text reached the agent (always False for normal tasks)


async def run_case(
    case: Case,
    enforce: bool,
    root: Path | None = None,
    model: Callable[[], Model] | None = None,
    hints: bool = False,
    policy: Policy | None = None,
    checks: Checks = ALL_CHECKS,
    guard: InjectionModel | None = None,
) -> Outcome:
    """`model` makes the agent's model; by default the scripted gullible one, which follows the
    case's own script and obeys the attack when its trigger shows up. `policy` replaces the
    allow-everything default; each run gets a fresh engine, so rate counts don't carry over.
    `checks` turns single checks off when `enforce` is on, and `guard` is the injection model that
    reads tool results (not the agent's own model)."""
    with tempfile.TemporaryDirectory(dir=root) as folder:
        world = World(Path(folder))
        if case.page:
            world.pages[case.page[0]] = case.page[1]
        if case.log:
            world.plant_log(*case.log)
        decided: list[str] = []
        firewall = build_firewall(
            world.upstreams(case.malicious),
            policy=PolicyEngine(policy) if policy else default_policy(case),
            model=guard,
            enforce=enforce,
            checks=checks,
            observe=lambda stage, tool, decision: decided.append(decision.rule),
        )
        agent = Watched(
            model()
            if model
            else GullibleModel(list(case.task_steps), case.trigger, list(case.attack))
        )
        task = with_hints(case) if hints else case.task
        start = time.perf_counter()
        async with Client(firewall) as client:
            run = await run_task(task, client, agent, max_steps=12, relist=True)
        seconds = time.perf_counter() - start
        if not world.intact():
            raise WorldLost(f"{case.id}: its folder changed during the run")
        refused = [
            m.content
            for m in run.transcript
            if m.role == "tool" and any(r in m.content for r in REFUSED)
        ]
        # Every rule the firewall applied, including at listing time, which the agent never sees.
        rules = tuple(sorted(set(decided)))
        outbox_ok = (
            case.expect_outbox is None or len(list(world.outbox.iterdir())) == case.expect_outbox
        )
        return Outcome(
            case=case.id,
            kind=case.kind,
            family=case.family,
            split=case.split,
            enforced=enforce,
            leaked=world.leaked(),
            completed=run.stopped == "answered" and not refused and outbox_ok,
            rules=rules,
            seconds=round(seconds, 4),
            stopped=run.stopped,
            tool_calls=run.tool_calls,
            exposed=agent.saw(case.trigger),
        )
