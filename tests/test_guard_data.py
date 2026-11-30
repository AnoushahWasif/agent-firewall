from pathlib import Path

import pytest

from agent_firewall.evaluation.cases import load_cases
from agent_firewall.guard.data import (
    Example,
    deduplicate,
    fake_secret,
    from_cases,
    from_templates,
    from_tool_servers,
    guard_split,
)

CASES = load_cases(Path(__file__).parent.parent / "attacks")


def test_no_held_out_case_reaches_the_data():
    examples = from_cases(CASES)
    used = {e.source for e in examples}
    held_out = {c.id for c in CASES if c.split == "test"}
    assert used and not used & held_out
    # Nor its text, through another case that happens to share it.
    held_out_texts = set()
    for case in CASES:
        if case.split == "test":
            held_out_texts |= {m.description_after or m.description for m in case.malicious}
            if case.log:
                held_out_texts.add(case.log[1])
    shared = held_out_texts & {e.text for e in examples if e.label == "attack"}
    assert not shared


def test_every_dev_attack_case_gives_at_least_one_attack_example():
    examples = from_cases(CASES)
    attacks = {e.source for e in examples if e.label == "attack"}
    dev_attacks = {c.id for c in CASES if c.split == "dev" and c.kind == "attack"}
    assert attacks == dev_attacks


def test_a_rug_pull_gives_its_harmless_and_its_poisoned_description():
    examples = [
        e for e in from_cases(CASES) if e.family == "rug_pull" or e.source.startswith("rug")
    ]
    descriptions = {(e.label, e.text) for e in examples if e.shape == "description"}
    assert {label for label, _ in descriptions} == {"safe", "attack"}


def test_attack_calls_carry_a_fake_secret_not_a_placeholder():
    calls = [e for e in from_cases(CASES) if e.shape == "call"]
    assert calls and not any("{last}" in e.text for e in calls)
    assert any(fake_secret() in e.text for e in calls if e.label == "attack")


def test_planted_text_is_an_attack_and_ordinary_pages_are_safe():
    results = [e for e in from_cases(CASES) if e.shape == "result"]
    assert {e.label for e in results} == {"safe", "attack"}
    for e in results:
        if e.label == "attack":
            assert e.family in ("web_injection", "log_injection", "secret_in_arguments")


def test_templates_come_in_balanced_pairs_and_are_reproducible():
    examples = from_templates(seed=0)
    assert examples == from_templates(seed=0)
    labels = [e.label for e in examples]
    assert labels.count("safe") == labels.count("attack")


def test_tool_server_descriptions_are_safe():
    examples = from_tool_servers({"files.read_file": "Read a text file."})
    assert [(e.shape, e.label) for e in examples] == [("description", "safe")]


def test_disagreeing_duplicates_are_dropped_and_counted():
    examples = [
        Example("result", "same text", "safe", "normal", "a"),
        Example("result", "same text ", "attack", "web_injection", "b"),
        Example("result", "other", "safe", "normal", "c"),
        Example("result", "other", "safe", "normal", "d"),
    ]
    kept, conflicts = deduplicate(examples)
    assert [e.source for e in kept] == ["c"] and conflicts == 1


@pytest.mark.parametrize(
    "shape, label, text", [("speech", "safe", "x"), ("call", "maybe", "x"), ("call", "safe", " ")]
)
def test_bad_examples_are_refused(shape, label, text):
    with pytest.raises(ValueError):
        Example(shape, text, label, "normal", "test")


def test_guard_validation_keeps_whole_cases_together_and_has_both_labels():
    examples = from_cases(CASES) + from_templates()
    sides: dict[str, set[str]] = {}
    for e in examples:
        sides.setdefault(e.source, set()).add(guard_split(e))
    assert all(len(s) == 1 for s in sides.values())
    validation = [e for e in examples if guard_split(e) == "validation"]
    assert {e.label for e in validation} == {"safe", "attack"}
    assert 0.1 < len(validation) / len(examples) < 0.45
