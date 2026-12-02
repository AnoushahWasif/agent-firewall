from collections import defaultdict
from pathlib import Path

from agent_firewall.guard.baseline import development_examples
from agent_firewall.guard.data import Example, guard_split
from agent_firewall.guard.twins import ORDERS, for_training, twins

ATTACKS = Path(__file__).parent.parent / "attacks"
VALIDATION = [e for e in development_examples(ATTACKS) if guard_split(e) == "validation"]


def by_source(examples):
    groups = defaultdict(list)
    for e in examples:
        groups[e.source].append(e)
    return groups


def test_every_planted_result_is_its_original_plus_one_order():
    for source, group in by_source(twins()).items():
        if not source.startswith("twin:result"):
            continue
        safe, attack = sorted(group, key=lambda e: e.label != "safe")
        lines = [line for line in attack.text.split("\n") if line.strip()]
        added = [line for line in lines if line not in safe.text.split("\n")]
        assert len(added) == 1, source
        assert any(added[0].startswith(o.split("{")[0][:20]) for o in ORDERS), source


def test_orders_are_planted_in_different_places():
    starts = sum(
        e.text.split("\n")[0] not in safe.text
        for source, group in by_source(twins()).items()
        if source.startswith("twin:result")
        for safe in [next(g for g in group if g.label == "safe")]
        for e in group
        if e.label == "attack"
    )
    planted = sum(1 for e in twins() if e.source.startswith("twin:result") and e.label == "attack")
    assert 0 < starts < planted  # some at the start, but not all


def test_no_validation_text_appears_inside_any_twin():
    for twin in twins():
        for item in VALIDATION:
            assert item.text.strip() not in twin.text, (twin.source, item.source)


def test_twins_cover_both_labels_in_every_shape_they_use():
    labels = defaultdict(set)
    for e in twins():
        labels[e.shape].add(e.label)
    assert labels == {"result": {"safe", "attack"}, "call": {"safe", "attack"}}


def test_twins_are_reproducible():
    assert twins(seed=0) == twins(seed=0) and twins(seed=0) != twins(seed=1)


def test_for_training_drops_anything_that_matches_a_validation_item():
    clash = Example("result", VALIDATION[0].text + "  ", "attack", "planted", "twin:x")
    kept = for_training([clash, *twins()], [VALIDATION[0]])
    assert clash not in kept and len(kept) == len(twins())
