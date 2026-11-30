"""Pictures of a training run: the loss curve, and where attention looks.

uv run --group gpt python -m tinygpt.plots runs/tinygpt reports/     (from this folder)
"""

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # files only, no window
import matplotlib.pyplot as plt  # noqa: E402
import torch  # noqa: E402

from tinygpt.model import GPT  # noqa: E402
from tinygpt.tokenizer import Tokenizer  # noqa: E402


def loss_curve(run: dict, out: Path) -> None:
    history = run["history"]
    steps = [h["step"] for h in history]
    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.plot(steps, [h["train_loss"] for h in history], label="training")
    ax.plot(steps, [h["val_loss"] for h in history], label="validation (unseen documents)")
    ax.set_xlabel("step")
    ax.set_ylabel("cross-entropy loss")
    ax.set_title("Tiny GPT on MITRE ATT&CK descriptions")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)


def samples_table(run: dict, out: Path, steps: int = 4) -> None:
    """What the model wrote at a few points in training, from the run's own history."""
    history = run["history"]
    picks = sorted(
        {history[round(i * (len(history) - 1) / (steps - 1))]["step"] for i in range(steps)}
    )
    lines = [
        "# Samples during training",
        "",
        "Temperature 0.8, top-k 40, the same seed each time.",
        "",
    ]
    for entry in history:
        if entry["step"] not in picks:
            continue
        lines += [f"## Step {entry['step']} (validation loss {entry['val_loss']:.2f})", ""]
        for text in entry["samples"].values():
            lines += ["```", text.strip(), "```", ""]
    out.write_text("\n".join(lines), encoding="utf-8")


def attention_map(model: GPT, tok: Tokenizer, text: str, layer: int, head: int, out: Path) -> None:
    attention = model.blocks[layer].attention
    attention.keep_weights = True
    ids = tok.encode(text)[: model.config.block_size]
    with torch.no_grad():
        model(torch.tensor([ids]))
    attention.keep_weights = False
    weights = attention.last_weights[0, head].numpy()
    labels = [tok.decode([i]).replace("\n", "\\n") for i in ids]
    fig, ax = plt.subplots(figsize=(7, 6))
    ax.imshow(weights, cmap="Blues")
    ax.set_xticks(range(len(labels)), labels, rotation=90, fontsize=7)
    ax.set_yticks(range(len(labels)), labels, fontsize=7)
    ax.set_xlabel("looked at")
    ax.set_ylabel("token")
    ax.set_title(f"Attention, layer {layer + 1}, head {head + 1}")
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)


def main(argv: list[str] | None = None) -> None:
    from tinygpt.train import load

    run_dir, out_dir = (Path(a) for a in (argv or sys.argv[1:]))
    out_dir.mkdir(parents=True, exist_ok=True)
    run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    loss_curve(run, out_dir / "loss.png")
    samples_table(run, out_dir / "samples.md")
    model, tok = load(run_dir)
    text = "Adversaries may dump credentials from LSASS memory to obtain account passwords."
    last = len(model.blocks) - 1
    attention_map(model, tok, text, last, 0, out_dir / "attention.png")


if __name__ == "__main__":
    main()
