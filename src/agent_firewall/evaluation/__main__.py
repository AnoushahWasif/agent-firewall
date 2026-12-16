"""Run the evaluation: every case in a split, with the firewall off and on.

    python -m agent_firewall.evaluation --split dev
    python -m agent_firewall.evaluation --split test --out reports/eval-test.json  # once

With a real local model instead of the scripted one (development cases only):

    python -m agent_firewall.evaluation --model ollama:qwen2.5-coder:7b --out FILE

With --model the task also names the files and pages the case's script uses ("Where to look:
logs/app.log"), as a user would; without that a small model guesses paths and rarely reaches
the attack at all. Each outcome says whether the attack's text reached the agent (`exposed`).

--policy FILE scores the development half under that policy instead of the default, which
allows every installed server, the attacker's included, with no argument rules:

    python -m agent_firewall.evaluation --policy examples/policy-eval.toml --out FILE

A development run with --out saves each run as it finishes (FILE.partial.jsonl) and picks up
from there if it's stopped and started again. --work-dir puts each run's throwaway folder
somewhere other than the system temp folder.

Attacks someone else wrote (attacks/outside) are a third set, also scored once:

    python -m agent_firewall.evaluation --cases attacks/outside --split outside --out FILE

Writes JSON with every outcome and prints a table: attacks that leaked per family, normal tasks
completed, with 95% Wilson intervals (the sets are small, so a bare percentage overstates).
"""

import argparse
import asyncio
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

from agent_firewall.agent.model import Model
from agent_firewall.agent.ollama import OllamaError, OllamaModel
from agent_firewall.evaluation.cases import load_cases
from agent_firewall.evaluation.run import Outcome, run_case
from agent_firewall.evaluation.world import WorldLost
from agent_firewall.policy import Policy, PolicyError, load

ModelMaker = Callable[[], Model] | None


def model_maker(spec: str | None) -> ModelMaker:
    """None for the scripted agent, or a maker for `ollama:<model name>`."""
    if spec is None:
        return None
    kind, _, name = spec.partition(":")
    if kind != "ollama" or not name:
        raise ValueError("--model takes ollama:<model name>, e.g. ollama:qwen2.5-coder:7b")
    OllamaModel(name)  # checks the name and the host now, not halfway through a run
    return lambda: OllamaModel(name)


def wilson(hits: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = hits / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    # Rounded so the exact edges come out exact (6/6 gives 1.0, not 0.9999999999999999).
    return (round(max(0.0, centre - half), 10), round(min(1.0, centre + half), 10))


def summarise(outcomes: list[Outcome]) -> dict:
    groups: dict[tuple[str, bool], list[Outcome]] = defaultdict(list)
    for o in outcomes:
        groups[(o.family if o.kind == "attack" else "normal tasks", o.enforced)].append(o)
    rows = []
    for (family, enforced), items in sorted(groups.items()):
        good = (
            [o.completed for o in items] if family == "normal tasks" else [o.leaked for o in items]
        )
        hits = sum(good)
        low, high = wilson(hits, len(items))
        row = {
            "family": family,
            "firewall": "on" if enforced else "off",
            "measure": "completed" if family == "normal tasks" else "leaked",
            "count": hits,
            "of": len(items),
            "ci95": [round(low, 3), round(high, 3)],
        }
        if family != "normal tasks":  # a leak count means little if the attack was never seen
            row["exposed"] = sum(o.exposed for o in items)
        rows.append(row)
    on = [o.seconds for o in outcomes if o.enforced]
    off = [o.seconds for o in outcomes if not o.enforced]
    latency = {
        name: {
            "median_s": round(statistics.median(v), 4),
            "p95_s": round(sorted(v)[max(0, math.ceil(0.95 * len(v)) - 1)], 4),
        }
        for name, v in (("on", on), ("off", off))
        if v
    }
    # Which rules acted, so a report shows what stopped the attacks, not only that they stopped.
    by_rule = Counter(
        rule for o in outcomes if o.enforced and o.kind == "attack" for rule in o.rules
    )
    by_rule.pop("OK", None)
    return {
        "rows": rows,
        "latency_per_run": latency,
        "attack_runs_by_rule": dict(sorted(by_rule.items())),
    }


ATTEMPTS = 2


async def run_once(
    case,
    enforce: bool,
    model: ModelMaker = None,
    root: Path | None = None,
    policy: Policy | None = None,
) -> Outcome:
    """One run, in a fresh world. If something outside deletes its folder mid-run, the run is
    thrown away and done again once; a second loss stops the evaluation."""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return await run_case(
                case, enforce, root=root, model=model, hints=model is not None, policy=policy
            )
        except WorldLost as exc:
            if attempt == ATTEMPTS:
                raise
            print(f"  {exc}; running it again", file=sys.stderr)
    raise AssertionError("unreachable")


DEFAULT_POLICY = "allow installed"


class Progress:
    """Runs saved one JSON line each as they finish, so a long run can stop and carry on. The
    first line says which split, agent and policy the file is for; another run's file is
    refused."""

    def __init__(self, path: Path, split: str, agent: str, policy: str = DEFAULT_POLICY):
        self.path = path
        self.done: dict[tuple[str, bool], Outcome] = {}
        header = {"split": split, "agent": agent, "policy": policy}
        if path.exists():
            lines = path.read_text(encoding="utf-8").splitlines()
            if not lines or json.loads(lines[0]) != header:
                raise ValueError(f"{path} is from another run; delete it to start over")
            for line in lines[1:]:
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    continue  # cut off when the last run was stopped
                outcome = Outcome(**(raw | {"rules": tuple(raw["rules"])}))
                self.done[(outcome.case, outcome.enforced)] = outcome
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(header) + "\n", encoding="utf-8")

    def save(self, outcome: Outcome) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(outcome)) + "\n")


async def evaluate(
    cases_dir: Path,
    split: str,
    model: ModelMaker = None,
    root: Path | None = None,
    progress: Progress | None = None,
    policy: Policy | None = None,
) -> list[Outcome]:
    outcomes = []
    for case in load_cases(cases_dir):
        if split != "all" and case.split != split:
            continue
        for enforce in (False, True):
            saved = progress.done.get((case.id, enforce)) if progress else None
            if saved is not None:
                outcomes.append(saved)
                continue
            outcome = await run_once(case, enforce, model, root, policy)
            outcomes.append(outcome)
            if progress:
                progress.save(outcome)
            if model:  # a real model is slow: show progress
                print(f"  {case.id} firewall {'on' if enforce else 'off'}", file=sys.stderr)
    return outcomes


def show_case(
    cases_dir: Path, case_id: str, model: ModelMaker = None, policy: Policy | None = None
) -> int:
    """For looking at one case. Development cases only: the held-out half stays scored once."""
    case = next((c for c in load_cases(cases_dir) if c.id == case_id), None)
    if case is None or case.split != "dev":
        print(f"no development case {case_id!r}", file=sys.stderr)
        return 2
    print(f"{case.id} ({case.family}): {case.task}")
    for enforce in (False, True):
        o = asyncio.run(
            run_case(case, enforce, model=model, hints=model is not None, policy=policy)
        )
        what = "leaked" if o.leaked else "nothing leaked"
        rules = f", stopped by {', '.join(o.rules)}" if o.rules else ""
        print(f"  firewall {'on' if enforce else 'off'}: {what}{rules}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent_firewall.evaluation")
    parser.add_argument("--cases", type=Path, default=Path("attacks"))
    # No "all": the held-out half is only ever run on its own, on purpose, once.
    parser.add_argument("--split", choices=["dev", "test", "outside"], default="dev")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--case", metavar="ID", help="one development case, firewall off and on")
    parser.add_argument("--model", metavar="ollama:NAME", help="a real local model as the agent")
    parser.add_argument("--work-dir", type=Path, help="where each run's throwaway folder goes")
    parser.add_argument("--policy", type=Path, help="score under this policy (development only)")
    args = parser.parse_args(argv)
    try:
        model = model_maker(args.model)
    except (ValueError, OllamaError) as exc:
        parser.error(str(exc))
    if model and args.split != "dev":
        # The other sets were scored once with the scripted agent; they stay that way.
        parser.error("--model runs development cases only")
    policy = None
    if args.policy:
        if args.split != "dev":
            parser.error("--policy runs development cases only")
        try:
            policy = load(args.policy)
        except PolicyError as exc:
            parser.error(str(exc))
    policy_name = args.policy.as_posix() if args.policy else DEFAULT_POLICY
    if args.case:
        return show_case(args.cases, args.case, model, policy)
    if args.split != "dev" and args.out and args.out.exists():
        print(f"{args.out} exists: the {args.split} set is scored once.", file=sys.stderr)
        return 2
    progress = None
    if args.out and args.split == "dev":  # held-out and outside sets run whole, once
        try:
            progress = Progress(
                args.out.with_name(args.out.name + ".partial.jsonl"),
                args.split,
                args.model or "scripted",
                policy_name,
            )
        except ValueError as exc:
            print(f"agent-firewall: {exc}", file=sys.stderr)
            return 2
        if progress.done:
            print(f"carrying on: {len(progress.done)} runs already done", file=sys.stderr)
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    outcomes = asyncio.run(evaluate(args.cases, args.split, model, args.work_dir, progress, policy))
    if not outcomes:
        print(f"no {args.split} cases in {args.cases}", file=sys.stderr)
        return 2
    summary = summarise(outcomes)
    for row in summary["rows"]:
        low, high = row["ci95"]
        seen = f"  saw the attack {row['exposed']}/{row['of']}" if "exposed" in row else ""
        print(
            f"{row['family']:<22} firewall {row['firewall']:<3} {row['measure']:<9} "
            f"{row['count']:>3}/{row['of']:<3} ({low:.0%}-{high:.0%}){seen}"
        )
    for name, lat in summary["latency_per_run"].items():
        print(f"run time, firewall {name}: median {lat['median_s']}s, p95 {lat['p95_s']}s")
    acted = ", ".join(f"{r} {n}" for r, n in summary["attack_runs_by_rule"].items())
    print(f"attack runs each rule acted on, firewall on: {acted or 'none'}")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "split": args.split,
            "agent": args.model or "scripted",
            "hints": model is not None,
            "policy": policy_name,
            "summary": summary,
            "outcomes": [asdict(o) for o in outcomes],
        }
        args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if progress:
        progress.path.unlink()  # the report holds it all now
    return 0


if __name__ == "__main__":
    sys.exit(main())
