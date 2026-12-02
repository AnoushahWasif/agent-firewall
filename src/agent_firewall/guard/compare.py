"""The firewall's own checks and the guard, side by side on the guard's validation split.

    uv run python -m agent_firewall.guard.compare reports/guard-compare.json \
        --policy examples/policy.toml \
        --tfidf ../prompt-injection-guard/models/portable --tfidf-sha256 <manifest hash> \
        --guard-report reports/guard-lora-twins-validation.json

What each check is asked is what it does in the firewall:
- rules: the tool scanner for descriptions; for calls, the policy's argument rules and the
  leak checks; for results, the result scanner's rules (RS02, RS03).
- tfidf: prompt-injection-guard's model on descriptions and results at its own threshold. It
  was never meant for calls, so calls count as not flagged.
A policy's `ask = true` (a person approves every email) is left out: it flags every call to
that tool, safe or not, so it isn't detection.
"""

import argparse
import json
import time
from collections.abc import Callable
from pathlib import Path

from agent_firewall.checks.injection_model import InjectionModel
from agent_firewall.checks.injection_model import load as load_model
from agent_firewall.checks.leaks import personal_data, secret_in_arguments
from agent_firewall.checks.normalize import normalize
from agent_firewall.checks.result_scanner import scan_result
from agent_firewall.checks.tool_scanner import ToolDef, scan
from agent_firewall.guard.baseline import development_examples
from agent_firewall.guard.data import Example, guard_split
from agent_firewall.policy import Policy, broken_argument_rule, not_allowed
from agent_firewall.policy import load as load_policy

Check = Callable[[Example], bool]


def rules(policy: Policy) -> Check:
    def flagged(example: Example) -> bool:
        if example.shape == "description":
            return bool(scan(ToolDef("unknown", "tool", example.text, {})))
        if example.shape == "result":
            return bool(scan_result(example.text, None))
        call = json.loads(example.text)
        name, arguments = call["tool"], call["args"]
        rule = policy.rule_for(name)
        found = [
            not_allowed(policy, name),
            broken_argument_rule(rule, arguments) if rule else None,
            secret_in_arguments(arguments),
            personal_data(arguments),
        ]
        return any(d is not None for d in found)

    return flagged


def tfidf(model: InjectionModel) -> Check:
    def flagged(example: Example) -> bool:
        if example.shape == "call":
            return False
        return model.score(normalize(example.text).text) >= model.threshold

    return flagged


def tally(examples: list[Example], check: Check) -> dict:
    caught = false_alarms = 0
    started = time.perf_counter()
    for example in examples:
        hit = check(example)
        if example.label == "attack":
            caught += hit
        else:
            false_alarms += hit
    took = (time.perf_counter() - started) / max(1, len(examples))
    return {
        "caught": caught,
        "attacks": sum(e.label == "attack" for e in examples),
        "false_alarms": false_alarms,
        "safe": sum(e.label == "safe" for e in examples),
        "seconds_per_item": round(took, 4),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m agent_firewall.guard.compare")
    parser.add_argument("out", type=Path)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--tfidf", type=Path)
    parser.add_argument("--tfidf-sha256")
    parser.add_argument("--guard-report", type=Path, action="append", default=[])
    args = parser.parse_args(argv)

    examples = [e for e in development_examples(Path("attacks")) if guard_split(e) == "validation"]
    policy = load_policy(args.policy)
    checks: dict[str, Check] = {"rules": rules(policy)}
    if args.tfidf:
        model = load_model(args.tfidf, args.tfidf_sha256)
        checks["tfidf"] = tfidf(model)
        checks["rules or tfidf"] = lambda e: checks["rules"](e) or checks["tfidf"](e)
    report = {name: tally(examples, check) for name, check in checks.items()}
    for path in args.guard_report:  # the guard's own scoring of the same items
        scored = json.loads(path.read_text(encoding="utf-8"))
        report[f"guard ({path.stem})"] = {
            **{k: scored["validation"][k] for k in ("caught", "attacks", "false_alarms", "safe")},
            "seconds_per_item": scored["seconds"]["median"],
        }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name, row in report.items():
        print(f"{name:40} {row}")


if __name__ == "__main__":
    main()
