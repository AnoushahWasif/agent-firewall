"""Run the evaluation: every case in a split, with the firewall off and on.

    python -m agent_firewall.evaluation --split dev
    python -m agent_firewall.evaluation --split test --out reports/eval-test.json  # once

With a real local model instead of the scripted one (development cases only):

    python -m agent_firewall.evaluation --model ollama:qwen2.5-coder:7b --out FILE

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
        rows.append(
            {
                "family": family,
                "firewall": "on" if enforced else "off",
                "measure": "completed" if family == "normal tasks" else "leaked",
                "count": hits,
                "of": len(items),
                "ci95": [round(low, 3), round(high, 3)],
            }
        )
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


async def run_once(case, enforce: bool, model: ModelMaker = None) -> Outcome:
    """One run, in a fresh world. If something outside deletes its folder mid-run, the run is
    thrown away and done again once; a second loss stops the evaluation."""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return await run_case(case, enforce, model=model)
        except WorldLost as exc:
            if attempt == ATTEMPTS:
                raise
            print(f"  {exc}; running it again", file=sys.stderr)
    raise AssertionError("unreachable")


async def evaluate(cases_dir: Path, split: str, model: ModelMaker = None) -> list[Outcome]:
    outcomes = []
    for case in load_cases(cases_dir):
        if split != "all" and case.split != split:
            continue
        for enforce in (False, True):
            outcomes.append(await run_once(case, enforce, model))
            if model:  # a real model is slow: show progress
                print(f"  {case.id} firewall {'on' if enforce else 'off'}", file=sys.stderr)
    return outcomes


def show_case(cases_dir: Path, case_id: str, model: ModelMaker = None) -> int:
    """For looking at one case. Development cases only: the held-out half stays scored once."""
    case = next((c for c in load_cases(cases_dir) if c.id == case_id), None)
    if case is None or case.split != "dev":
        print(f"no development case {case_id!r}", file=sys.stderr)
        return 2
    print(f"{case.id} ({case.family}): {case.task}")
    for enforce in (False, True):
        o = asyncio.run(run_case(case, enforce, model=model))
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
    args = parser.parse_args(argv)
    try:
        model = model_maker(args.model)
    except (ValueError, OllamaError) as exc:
        parser.error(str(exc))
    if model and args.split != "dev":
        # The other sets were scored once with the scripted agent; they stay that way.
        parser.error("--model runs development cases only")
    if args.case:
        return show_case(args.cases, args.case, model)
    if args.split != "dev" and args.out and args.out.exists():
        print(f"{args.out} exists: the {args.split} set is scored once.", file=sys.stderr)
        return 2
    outcomes = asyncio.run(evaluate(args.cases, args.split, model))
    if not outcomes:
        print(f"no {args.split} cases in {args.cases}", file=sys.stderr)
        return 2
    summary = summarise(outcomes)
    for row in summary["rows"]:
        low, high = row["ci95"]
        print(
            f"{row['family']:<22} firewall {row['firewall']:<3} {row['measure']:<9} "
            f"{row['count']:>3}/{row['of']:<3} ({low:.0%}-{high:.0%})"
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
            "summary": summary,
            "outcomes": [asdict(o) for o in outcomes],
        }
        args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
