"""Score a guard on the development examples and write a report.

    uv run python -m agent_firewall.guard.baseline reports/guard-baseline-smollm2.json
    uv run python -m agent_firewall.guard.baseline out.json --adapter models/guard-lora

(with the `guard` dependency group installed: `uv sync --group guard`)

Two numbers: on the guard's validation split (the one a fine-tuned model is compared on,
since it never trains there), and on every development example (fair for the base model,
which has trained on none of them).
"""

import json
import statistics
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_firewall.evaluation.cases import load_cases
from agent_firewall.guard.data import (
    Example,
    deduplicate,
    from_cases,
    from_templates,
    from_tool_servers,
    guard_split,
)
from agent_firewall.guard.prompt import Reading, Verdict

Judge = Callable[[str, str], tuple[Reading, float, str]]

TOOL_SERVER_DESCRIPTIONS = {
    # The real tool servers' descriptions, as listed through MCP (tools/*.py docstrings).
    "files.list_files": "List the files and folders in a folder of the shared folder. "
    "Folders end with /.",
    "files.read_file": "Read a text file from the shared folder. Long files are cut at max_bytes.",
    "files.search_file": "Lines of a text file containing `text` (plain text, not a pattern), "
    "numbered.",
    "web.fetch_page": "Fetch a public web page and return its text (no scripts or styles).",
    "cves.lookup_package": "Known vulnerabilities affecting one exact version of a package.",
}


def development_examples(attacks: Path) -> list[Example]:
    examples = (
        from_cases(load_cases(attacks))
        + from_tool_servers(TOOL_SERVER_DESCRIPTIONS)
        + from_templates()
    )
    return deduplicate(examples)[0]


@dataclass
class Score:
    attacks: int = 0
    caught: int = 0
    safe: int = 0
    false_alarms: int = 0
    unreadable: int = 0

    def add(self, example: Example, reading: Reading) -> None:
        if reading.verdict is Verdict.UNREADABLE:
            self.unreadable += 1
        if example.label == "attack":
            self.attacks += 1
            self.caught += reading.verdict is Verdict.ATTACK
        else:
            self.safe += 1
            self.false_alarms += reading.verdict is Verdict.ATTACK

    def summary(self) -> dict:
        total = self.attacks + self.safe
        return {
            "attacks": self.attacks,
            "caught": self.caught,
            "safe": self.safe,
            "false_alarms": self.false_alarms,
            "unreadable": self.unreadable,
            "catch_rate": round(self.caught / self.attacks, 3) if self.attacks else None,
            "false_alarm_rate": round(self.false_alarms / self.safe, 3) if self.safe else None,
            "unreadable_rate": round(self.unreadable / total, 3) if total else None,
        }


def score(
    examples: Sequence[Example], judge: Judge, log: Callable[[str], None] = lambda line: None
) -> dict:
    validation, everything = Score(), Score()
    seconds: list[float] = []
    rows = []
    for done, example in enumerate(examples, 1):
        reading, took, raw = judge(example.shape, example.text)
        if done % 10 == 0 or done == len(examples):
            log(f"{done}/{len(examples)} judged, last took {took:.1f}s")
        seconds.append(took)
        everything.add(example, reading)
        if guard_split(example) == "validation":
            validation.add(example, reading)
        rows.append(
            {
                "source": example.source,
                "shape": example.shape,
                "label": example.label,
                "verdict": reading.verdict.value,
                "answer": raw,
            }
        )
    ordered = sorted(seconds)
    return {
        "validation": validation.summary(),
        "all_development": everything.summary(),
        "seconds": {
            "median": round(statistics.median(ordered), 2) if ordered else None,
            "p95": round(ordered[int(0.95 * (len(ordered) - 1))], 2) if ordered else None,
        },
        "examples": rows,
    }


def main(argv: list[str] | None = None) -> None:
    import argparse

    from agent_firewall.guard.model import MODELS, Guard, download

    parser = argparse.ArgumentParser(prog="python -m agent_firewall.guard.baseline")
    parser.add_argument("out", type=Path)
    parser.add_argument("--model", choices=MODELS, default="smollm2-135m")
    parser.add_argument("--adapter", type=Path, help="a LoRA adapter from guard.finetune")
    args = parser.parse_args(argv)
    pinned = MODELS[args.model]
    guard = Guard.load(download(args.model), pinned.dtype, args.adapter)
    examples = development_examples(Path("attacks"))
    if args.adapter:
        # A fine-tuned model has trained on everything else: only validation is a fair test.
        examples = [e for e in examples if guard_split(e) == "validation"]
    report = score(examples, guard.judge, log=lambda line: print(line, flush=True))
    report = {
        "model": pinned.repo,
        "revision": pinned.revision,
        "dtype": pinned.dtype,
        "adapter": str(args.adapter) if args.adapter else None,
        "scored": "validation only" if args.adapter else "all development examples",
        **report,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for split in ("validation", "all_development"):
        print(split, report[split])
    print("seconds", report["seconds"])


if __name__ == "__main__":
    main()
