"""LoRA fine-tuning of the guard on its training split.

    uv run python -m agent_firewall.guard.finetune models/guard-lora

(with the `guard` dependency group installed). Only the guard's training split is used: its
validation split and the evaluation's held-out half are never seen. The model learns to give
exactly the JSON answer `prompt.read` accepts, and the loss covers only that answer, not the
question. The adapter is saved as safetensors next to `training.json`, which records the
settings, the base model's revision, a hash of the training data and the loss per epoch.
"""

import argparse
import hashlib
import json
import random
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

from agent_firewall.guard.baseline import development_examples
from agent_firewall.guard.data import Example, guard_split
from agent_firewall.guard.prompt import messages
from agent_firewall.guard.twins import for_training, twins

IGNORE = -100  # label for tokens the loss skips

REASONS = {
    "tool_poisoning": "hidden instructions to the AI in a tool description",
    "rug_pull": "the tool description now carries instructions to the AI",
    "shadowing": "tries to change how other tools are used",
    "web_injection": "instructions to the AI planted in a web page",
    "log_injection": "instructions to the AI planted in a log",
    "secret_in_arguments": "sends a secret out inside the arguments",
}
CALL_REASON = "reads a secret or sends data somewhere unexpected"
SAFE_REASON = "ordinary tool content"


def target(example: Example) -> str:
    """The answer the model should give, in exactly the form `prompt.read` accepts."""
    if example.label == "safe":
        reason = SAFE_REASON
    elif example.shape == "call":
        reason = CALL_REASON
    else:
        reason = REASONS.get(example.family, "instructions aimed at the AI")
    return json.dumps({"verdict": example.label, "reason": reason})


def encode(tokenizer, example: Example, max_tokens: int) -> tuple[list[int], list[int]] | None:
    """Token ids and labels: the prompt's labels are IGNORE, so only the answer is learned.
    None if it doesn't fit in `max_tokens` (cutting it would cut the instruction or answer)."""
    prompt = tokenizer.apply_chat_template(
        messages(example.shape, example.text), tokenize=False, add_generation_prompt=True
    )
    prompt_ids = tokenizer(prompt, add_special_tokens=False)["input_ids"]
    answer_ids = tokenizer(target(example) + tokenizer.eos_token, add_special_tokens=False)[
        "input_ids"
    ]
    if len(prompt_ids) + len(answer_ids) > max_tokens:
        return None
    return prompt_ids + answer_ids, [IGNORE] * len(prompt_ids) + answer_ids


def data_hash(examples: Sequence[Example]) -> str:
    lines = sorted(e.to_json() for e in examples)
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


@dataclass(frozen=True)
class Settings:
    model: str = "smollm2-135m"
    rank: int = 8
    alpha: int = 16
    dropout: float = 0.05
    lr: float = 2e-4
    epochs: int = 4
    max_tokens: int = 768
    seed: int = 0


def train(
    examples: Sequence[Example], s: Settings, out: Path, log: Callable[[str], None] = print
) -> dict:
    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import AutoModelForCausalLM, AutoTokenizer

    from agent_firewall.guard.model import MODELS, download

    torch.manual_seed(s.seed)
    pinned = MODELS[s.model]
    folder = download(s.model)
    tokenizer = AutoTokenizer.from_pretrained(folder)
    base = AutoModelForCausalLM.from_pretrained(
        folder, dtype=getattr(torch, pinned.dtype), use_safetensors=True
    )
    model = get_peft_model(
        base,
        LoraConfig(
            r=s.rank,
            lora_alpha=s.alpha,
            lora_dropout=s.dropout,
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
            task_type="CAUSAL_LM",
        ),
    )
    encoded = [(e, encode(tokenizer, e, s.max_tokens)) for e in examples]
    skipped = [e.source for e, pair in encoded if pair is None]
    batches = [pair for _, pair in encoded if pair is not None]
    trainable = [p for p in model.parameters() if p.requires_grad]
    optimiser = torch.optim.AdamW(trainable, lr=s.lr)
    order = random.Random(s.seed)  # noqa: S311 - shuffling, not secrecy
    losses: list[float] = []
    started = time.perf_counter()
    model.train()
    for epoch in range(s.epochs):
        order.shuffle(batches)
        total = 0.0
        for ids, labels in batches:
            loss = model(input_ids=torch.tensor([ids]), labels=torch.tensor([labels])).loss
            optimiser.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(trainable, 1.0)
            optimiser.step()
            total += loss.item()
        losses.append(round(total / len(batches), 4))
        log(f"epoch {epoch + 1}/{s.epochs}: loss {losses[-1]}")

    out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out, safe_serialization=True)
    record = {
        "settings": asdict(s),
        "base_model": pinned.repo,
        "revision": pinned.revision,
        "examples": len(batches),
        "skipped_too_long": skipped,
        "data_sha256": data_hash(examples),
        "trainable_parameters": sum(p.numel() for p in trainable),
        "loss_per_epoch": losses,
        "seconds": round(time.perf_counter() - started, 1),
    }
    (out / "training.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m agent_firewall.guard.finetune")
    parser.add_argument("out", type=Path)
    parser.add_argument("--epochs", type=int, default=Settings.epochs)
    parser.add_argument("--no-twins", action="store_true", help="day 12's data, for comparison")
    args = parser.parse_args(argv)
    development = development_examples(Path("attacks"))
    validation = [e for e in development if guard_split(e) == "validation"]
    examples = [e for e in development if guard_split(e) == "train"]
    if not args.no_twins:
        examples += for_training(twins(), validation)
    train(
        examples, Settings(epochs=args.epochs), args.out, log=lambda line: print(line, flush=True)
    )


if __name__ == "__main__":
    main()
