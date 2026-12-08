import json
import math

import torch
from tinygpt.train import (
    SEPARATOR,
    Settings,
    bits_per_byte,
    evaluate,
    load,
    lr_at,
    split,
    train,
)

DOCS = [
    f"Adversaries may use technique {i} to steal credentials from memory on host {i % 7}. "
    "The malware beacons over HTTPS and hides in scheduled tasks."
    for i in range(60)
]
TINY = Settings(
    vocab_size=300, block_size=32, n_layer=1, n_head=2, n_embd=32, dropout=0.0,
    batch_size=8, steps=60, lr=3e-3, warmup=5, eval_every=30, sample_tokens=8,
)  # fmt: skip


def test_split_is_by_document_with_no_overlap():
    train_docs, val_docs = split([f"doc {i}" for i in range(50)], seed=0)
    assert len(val_docs) == 5 and not set(train_docs) & set(val_docs)
    assert split([f"doc {i}" for i in range(50)], seed=0) == (train_docs, val_docs)


def test_learning_rate_warms_up_then_decays():
    s = Settings(steps=1000, warmup=100, lr=1e-3)
    assert lr_at(0, s) < lr_at(50, s) < lr_at(99, s) <= 1e-3
    assert lr_at(100, s) > lr_at(500, s) > lr_at(1000, s) >= 1e-4 - 1e-12


def test_a_short_run_learns_and_saves_what_it_needs(tmp_path):
    run = train(DOCS, TINY, tmp_path / "run", log=lambda line: None)
    first, last = run["history"][0], run["history"][-1]
    assert last["train_loss"] < first["train_loss"] - 1.0
    assert set(last["samples"]) == {"Adversaries may", "The malware", "To mitigate"}
    for name in ("model.safetensors", "tokenizer.json", "run.json"):
        assert (tmp_path / "run" / name).exists()
    assert json.loads((tmp_path / "run" / "run.json").read_text())["documents"]["validation"] == 6


def test_a_saved_model_loads_with_the_same_outputs(tmp_path):
    train(DOCS, TINY, tmp_path / "run", log=lambda line: None)
    model, tok = load(tmp_path / "run")
    again, _ = load(tmp_path / "run")
    ids = torch.tensor([tok.encode("Adversaries may use")])
    assert torch.equal(model(ids)[0], again(ids)[0])
    assert model.head.weight is model.tokens.weight


def test_each_evaluation_leaves_a_checkpoint_behind(tmp_path):
    """A run stopped part way still has its latest weights and history on disk."""
    saved = []

    def log(line):
        run_json = tmp_path / "run" / "run.json"
        if run_json.exists():
            saved.append(len(json.loads(run_json.read_text())["history"]))

    train(DOCS, TINY, tmp_path / "run", log=log)
    assert saved == [1, 2]  # at steps 30 and 60, the evaluations before them were on disk


def test_the_weights_kept_are_the_best_on_validation(tmp_path):
    run = train(DOCS, TINY, tmp_path / "run", log=lambda line: None)
    losses = {h["step"]: h["val_loss"] for h in run["history"]}
    assert run["best_step"] == min(losses, key=losses.get)
    model, tok = load(tmp_path / "run")
    _, val_docs = split(DOCS, TINY.seed)
    val = torch.tensor(tok.encode(SEPARATOR.join(val_docs)), dtype=torch.long)
    assert abs(evaluate(model, val, TINY) - losses[run["best_step"]]) < 1e-4


CVES = [
    f"SQL injection in the search page of Example CMS {i}.{i % 5} lets remote attackers "
    "read the database via the q parameter."
    for i in range(40)
]


def test_cves_add_training_text_but_attack_validation_stays_the_same(tmp_path):
    plain = train(DOCS, TINY, tmp_path / "plain", log=lambda line: None)
    more = train(DOCS, TINY, tmp_path / "more", log=lambda line: None, cves=CVES)
    assert more["documents"] == {
        "train": 54, "validation": 6, "cve_train": 36, "cve_validation": 4,
    }  # fmt: skip
    assert more["validation_bytes"] == plain["validation_bytes"]
    assert more["tokens"]["train"] > plain["tokens"]["train"]
    last = more["history"][-1]
    assert "cve_val_loss" in last and "cve_val_loss" not in plain["history"][-1]
    assert last["val_bits_per_byte"] == bits_per_byte(
        last["val_loss"], more["tokens"]["validation"], more["validation_bytes"]
    )


def test_bits_per_byte_converts_nats_per_token():
    # 2 tokens per 8 bytes at ln 2 nats a token: 1 bit per token, a quarter bit per byte.
    assert bits_per_byte(math.log(2), 2, 8) == 0.25
