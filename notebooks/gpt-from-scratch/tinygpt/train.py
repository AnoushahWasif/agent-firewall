"""Train the tokenizer and the tiny GPT on ATT&CK descriptions.

    uv run --group gpt python -m tinygpt.train --out runs/tinygpt      (from this folder)

Documents are split into training and validation before anything else, and the tokenizer is
trained on the training documents only, so validation text tells it nothing. The run writes
its weights as safetensors (no pickle), its settings and tokenizer as JSON, and a log of the
losses and samples taken along the way.
"""

import argparse
import json
import math
import random
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import torch
from safetensors.torch import load_file, save_file

from tinygpt.data import documents, download
from tinygpt.model import GPT, Config
from tinygpt.tokenizer import Tokenizer

SEPARATOR = "\n\n"


@dataclass(frozen=True)
class Settings:
    vocab_size: int = 1024
    block_size: int = 128
    n_layer: int = 4
    n_head: int = 4
    n_embd: int = 192
    dropout: float = 0.1
    batch_size: int = 32
    steps: int = 3000
    lr: float = 1e-3
    warmup: int = 100
    eval_every: int = 250
    sample_tokens: int = 60
    seed: int = 0


def split(docs: list[str], seed: int, validation: float = 0.1) -> tuple[list[str], list[str]]:
    order = list(range(len(docs)))
    random.Random(seed).shuffle(order)  # noqa: S311 - a data split, not cryptography
    cut = max(1, int(len(docs) * validation))
    return [docs[i] for i in order[cut:]], [docs[i] for i in order[:cut]]


def lr_at(step: int, s: Settings) -> float:
    """Linear warm-up, then cosine decay to a tenth of the peak."""
    if step < s.warmup:
        return s.lr * (step + 1) / s.warmup
    progress = (step - s.warmup) / max(1, s.steps - s.warmup)
    return s.lr * (0.1 + 0.9 * 0.5 * (1 + math.cos(math.pi * progress)))


def batch(data: torch.Tensor, s: Settings, generator: torch.Generator):
    starts = torch.randint(0, len(data) - s.block_size - 1, (s.batch_size,), generator=generator)
    x = torch.stack([data[i : i + s.block_size] for i in starts])
    y = torch.stack([data[i + 1 : i + 1 + s.block_size] for i in starts])
    return x, y


@torch.no_grad()
def evaluate(model: GPT, data: torch.Tensor, s: Settings, batches: int = 20) -> float:
    model.eval()
    generator = torch.Generator().manual_seed(1234)  # the same windows every time
    losses = [model(*batch(data, s, generator))[1].item() for _ in range(batches)]
    model.train()
    return sum(losses) / len(losses)


def sample(model: GPT, tok: Tokenizer, prompt: str, tokens: int) -> str:
    model.eval()
    torch.manual_seed(0)
    ids = torch.tensor([tok.encode(prompt)], dtype=torch.long)
    out = model.generate(ids, tokens, temperature=0.8, top_k=40)
    model.train()
    return tok.decode(out[0].tolist())


PROMPTS = ["Adversaries may", "The malware", "To mitigate"]


def train(docs: list[str], s: Settings, out: Path, log=print) -> dict:
    torch.manual_seed(s.seed)
    train_docs, val_docs = split(docs, s.seed)
    tok = Tokenizer.train(SEPARATOR.join(train_docs), s.vocab_size)
    encode = lambda ds: torch.tensor(tok.encode(SEPARATOR.join(ds)), dtype=torch.long)  # noqa: E731
    train_ids, val_ids = encode(train_docs), encode(val_docs)
    config = Config(tok.size, s.block_size, s.n_layer, s.n_head, s.n_embd, s.dropout)
    model = GPT(config)
    optimiser = torch.optim.AdamW(model.parameters(), lr=s.lr, weight_decay=0.1)
    generator = torch.Generator().manual_seed(s.seed)
    history: list[dict] = []
    best, best_step = math.inf, 0
    started = time.perf_counter()
    for step in range(s.steps + 1):
        if step % s.eval_every == 0 or step == s.steps:
            entry = {
                "step": step,
                "train_loss": evaluate(model, train_ids, s),
                "val_loss": evaluate(model, val_ids, s),
                "seconds": round(time.perf_counter() - started, 1),
                "samples": {p: sample(model, tok, p, s.sample_tokens) for p in PROMPTS},
            }
            history.append(entry)
            log(f"step {step}: train {entry['train_loss']:.3f}, val {entry['val_loss']:.3f}")
            # The weights kept are the ones with the lowest validation loss so far: once the
            # model starts memorising the training text, later weights are worse, not better.
            # The history is written every time, so a run stopped part way keeps both.
            improved = entry["val_loss"] < best
            if improved:
                best, best_step = entry["val_loss"], step
            summary = {
                "settings": asdict(s),
                "parameters": model.parameters_count(),
                "documents": {"train": len(train_docs), "validation": len(val_docs)},
                "tokens": {"train": len(train_ids), "validation": len(val_ids)},
                "best_step": best_step,
                "history": history,
            }
            save(model, tok, summary, out, weights=improved)
        if step == s.steps:
            break
        for group in optimiser.param_groups:
            group["lr"] = lr_at(step, s)
        _, loss = model(*batch(train_ids, s, generator))
        optimiser.zero_grad(set_to_none=True)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        optimiser.step()

    return summary


def save(model: GPT, tok: Tokenizer, summary: dict, out: Path, weights: bool = True) -> None:
    out.mkdir(parents=True, exist_ok=True)
    if weights:
        # Tied weights: save the embedding once; the output layer is rebuilt from it on load.
        state = {k: v for k, v in model.state_dict().items() if k != "head.weight"}
        save_file(state, str(out / "model.safetensors"))
    tok.save(out / "tokenizer.json")
    (out / "run.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def load(folder: Path) -> tuple[GPT, Tokenizer]:
    run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    tok = Tokenizer.load(folder / "tokenizer.json")
    s = Settings(**run["settings"])
    model = GPT(Config(tok.size, s.block_size, s.n_layer, s.n_head, s.n_embd, 0.0))
    missing, unexpected = model.load_state_dict(
        load_file(str(folder / "model.safetensors")), strict=False
    )
    if unexpected or set(missing) != {"head.weight"}:
        raise ValueError("the saved weights don't match the model")
    model.head.weight = model.tokens.weight
    return model.eval(), tok


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m tinygpt.train")
    parser.add_argument("--out", type=Path, default=Path("runs/tinygpt"))
    parser.add_argument("--data", type=Path, default=Path("data/enterprise-attack.json"))
    parser.add_argument("--steps", type=int, default=Settings.steps)
    args = parser.parse_args(argv)
    docs = documents(download(args.data).read_bytes())
    train(docs, Settings(steps=args.steps), args.out, log=lambda line: print(line, flush=True))


if __name__ == "__main__":
    main()
