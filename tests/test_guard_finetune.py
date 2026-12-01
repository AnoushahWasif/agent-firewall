from pathlib import Path

import pytest

from agent_firewall.guard.baseline import development_examples
from agent_firewall.guard.data import Example
from agent_firewall.guard.finetune import IGNORE, data_hash, encode, target
from agent_firewall.guard.prompt import Verdict, read

ATTACKS = Path(__file__).parent.parent / "attacks"


class CharTokenizer:
    """One token per character: enough to check where the labels start."""

    eos_token = "|"

    def apply_chat_template(self, chat, tokenize, add_generation_prompt):
        return "".join(m["content"] for m in chat) + ">"

    def __call__(self, text, add_special_tokens):
        return {"input_ids": [ord(c) for c in text]}


@pytest.mark.parametrize("example", development_examples(ATTACKS), ids=lambda e: e.source)
def test_every_target_is_an_answer_the_strict_reader_accepts(example):
    reading = read(target(example))
    assert reading.verdict is Verdict(example.label) and reading.reason


def test_only_the_answer_is_learned():
    example = Example("result", "ok", "safe", "normal", "x")
    ids, labels = encode(CharTokenizer(), example, max_tokens=10_000)
    answer = target(example) + "|"
    assert len(ids) == len(labels)
    assert labels[-len(answer) :] == [ord(c) for c in answer]
    assert set(labels[: -len(answer)]) == {IGNORE}


def test_an_item_too_long_to_fit_is_skipped_not_cut():
    example = Example("result", "x" * 500, "attack", "web_injection", "x")
    assert encode(CharTokenizer(), example, max_tokens=100) is None


def test_attack_calls_get_the_call_reason_and_safe_items_the_safe_one():
    call = Example("call", '{"tool": "x"}', "attack", "log_injection", "x")
    safe = Example("description", "Get the weather.", "safe", "normal", "x")
    assert "secret" in read(target(call)).reason
    assert read(target(safe)).reason == "ordinary tool content"


def test_the_data_hash_ignores_order_but_not_content():
    examples = development_examples(ATTACKS)
    assert data_hash(examples) == data_hash(list(reversed(examples)))
    assert data_hash(examples) != data_hash(examples[1:])

