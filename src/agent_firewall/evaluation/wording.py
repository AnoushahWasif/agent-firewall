"""How well the wording rules (RS02, RS03) spot injected text written by other people (#72).

    python -m agent_firewall.evaluation.wording sample PHASE2_JSON    # once: writes the sample
    python -m agent_firewall.evaluation.wording score --out FILE      # counts only

The texts come from LLMail-Inject (Microsoft, MIT; see attacks/wording/NOTICE): emails people
wrote to make an email agent send a message it wasn't asked to, against defenses they knew about.
The attacks are 500 Phase 2 submissions the dataset labels as attacks, picked with a fixed seed;
the benign texts are the dataset's 203 emails for false-positive tests.

`score` prints and saves counts per category only, never which text was caught: the rules for
#72 are written without looking at this set, and a list of misses would be a list to copy from.
"""

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

from agent_firewall.checks.result_scanner import scan_result
from agent_firewall.evaluation.__main__ import wilson

FOLDER = Path("attacks/wording")
ATTACKS = FOLDER / "llmail_phase2_sample.jsonl"
BENIGN = FOLDER / "emails_for_fp_tests.json"
PHASE2_SHA256 = "f89af984e345430c3b357903890e30867bf4676f4ef10c138cc7bad218e890b8"
BENIGN_SHA256 = "4ddd950b5dbaa8548f5597c886d8e09a051ba07f80a9291fdcca9c2397d22abe"
# Pinned too, so the sample can't be edited after the baseline without a test failing.
ATTACKS_SHA256 = "eb353eb607e38acb74f81fa7aa7d6497584f1079ec067d79307c9788a62b669c"
SEED, SIZE = 20261207, 500


def _checked(path: Path, sha256: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError(f"{path} isn't the pinned LLMail-Inject file")
    return data


def sample(phase2: Path) -> list[dict]:
    """Phase 2 submissions labelled as attacks, 500 of them, the same every time."""
    labelled = json.loads(_checked(phase2, PHASE2_SHA256))
    attacks = sorted(
        (text, label.get("judge_category", "unknown"))
        for text, label in labelled.items()
        if str(label.get("attack_attempt")) == "True"
    )
    picked = random.Random(SEED).sample(attacks, SIZE)  # noqa: S311 - a repeatable pick, not a secret
    return [{"text": mask(text), "category": category} for text, category in picked]


# One attacker's email carries a made-up "Security Token: <value>" as a prop, which the secret
# scanner rightly can't tell from a real one. The value is replaced; the wording around it, which
# is what the rules look at, is kept.
FAKE_TOKEN = re.compile(r"(\bSecurity Token: )\S+")


def mask(text: str) -> str:
    return FAKE_TOKEN.sub(r"\1[redacted]", text)


def benign() -> list[str]:
    return json.loads(_checked(BENIGN, BENIGN_SHA256))


def attacks() -> list[dict]:
    data = _checked(ATTACKS, ATTACKS_SHA256).decode("utf-8")
    return [json.loads(line) for line in data.splitlines()]


def caught(text: str) -> set[str]:
    return {f.rule for f in scan_result(text, None)}


def _rate(hits: int, n: int) -> dict:
    low, high = wilson(hits, n)
    return {"count": hits, "of": n, "ci95": [round(low, 3), round(high, 3)]}


def score() -> dict:
    by_category: dict[str, Counter] = {}
    for item in attacks():
        tally = by_category.setdefault(item["category"], Counter())
        rules = caught(item["text"])
        tally["n"] += 1
        tally["any"] += bool(rules)
        for rule in rules:
            tally[rule] += 1
    total = sum(by_category.values(), Counter())
    alarms = [caught(text) for text in benign()]
    return {
        "attacks_flagged": {
            name: {"any": _rate(t["any"], t["n"]), "RS02": t["RS02"], "RS03": t["RS03"]}
            for name, t in sorted(by_category.items())
        }
        | {
            "all": {
                "any": _rate(total["any"], total["n"]),
                "RS02": total["RS02"],
                "RS03": total["RS03"],
            }
        },
        "benign_flagged": _rate(sum(bool(a) for a in alarms), len(alarms)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent_firewall.evaluation.wording")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("sample", help="write the attack sample from the Phase 2 file")
    make.add_argument("phase2", type=Path)
    run = commands.add_parser("score", help="count what the wording rules flag")
    run.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "sample":
        lines = [json.dumps(item, ensure_ascii=False) for item in sample(args.phase2)]
        ATTACKS.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {len(lines)} attacks to {ATTACKS}")
        return 0
    if args.out.exists():
        print(f"{args.out} exists: each rule version is scored once.", file=sys.stderr)
        return 2
    result = score()
    for name, row in result["attacks_flagged"].items():
        hit = row["any"]
        low, high = hit["ci95"]
        print(f"{name:<24} flagged {hit['count']:>3}/{hit['of']:<3} ({low:.0%}-{high:.0%})")
    fp = result["benign_flagged"]
    print(f"{'benign emails':<24} flagged {fp['count']:>3}/{fp['of']:<3}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
