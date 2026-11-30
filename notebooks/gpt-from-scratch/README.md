# A tiny GPT, from scratch

A learning project beside the firewall. It shows how the models the firewall stands guard over actually work, written out in plain PyTorch with no model libraries.

| File | What it is |
|---|---|
| `tinygpt/tokenizer.py` | Byte-level BPE: starts from the 256 bytes, then merges the most frequent neighbouring pair, again and again |
| `tinygpt/model.py` | A decoder-only transformer: token and position embeddings, causal self-attention computed step by step, MLP, pre-norm residual blocks, tied output layer, sampling with temperature and top-k |
| `tests/` | The tokenizer round-trips any text; no position can see a later one; the loss starts near ln(vocab) and falls when the model learns one batch |

```bash
uv sync --group gpt          # PyTorch, CPU build; not needed for the firewall
uv run pytest notebooks/gpt-from-scratch
```

Training on security text, with loss curves and samples, is the next step (day 10).

It's deliberately tiny, a few million parameters, so it can't do the guard model's job. That job needs a pretrained model fine-tuned for it (days 11 to 13), and showing why is part of the point.
