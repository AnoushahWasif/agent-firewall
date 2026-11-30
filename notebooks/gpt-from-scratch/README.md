# A tiny GPT, from scratch

A learning project beside the firewall. It shows how the models the firewall stands guard over actually work, written out in plain PyTorch with no model libraries, and trained on a laptop CPU on MITRE ATT&CK's technique descriptions.

![Loss curve](reports/loss.png)

| File | What it is |
|---|---|
| `tinygpt/tokenizer.py` | Byte-level BPE: starts from the 256 bytes, then merges the most frequent neighbouring pair, again and again |
| `tinygpt/model.py` | A decoder-only transformer: token and position embeddings, causal self-attention computed step by step, MLP, pre-norm residual blocks, tied output layer, sampling with temperature and top-k |
| `tinygpt/data.py` | ATT&CK's STIX bundle from a pinned commit, checked by SHA-256; one document per technique, group, software, mitigation and campaign description |
| `tinygpt/train.py` | Split by document, tokenizer trained on training documents only, AdamW with warm-up and cosine decay, a checkpoint at every evaluation (the best on validation is kept) |
| `tinygpt/plots.py` | The loss curve, an attention map and the samples below |
| `tests/` | Round-trips, causality, a loss that starts near ln(vocab) and falls, splits with no overlap, checkpoints that load back the same |

```bash
uv sync --group gpt                                             # PyTorch, CPU build
cd notebooks/gpt-from-scratch
uv run python -m tinygpt.train --out runs/tinygpt               # about an hour on a laptop CPU
uv run python -m tinygpt.plots runs/tinygpt reports/
uv run pytest
```

## The run

| | |
|---|---|
| Model | 2.0 million parameters: 4 layers, 4 heads, width 192, context 128 tokens |
| Tokenizer | byte-level BPE, 1,024 tokens, trained on the training documents only |
| Data | 1,823 ATT&CK documents: 1,641 for training (357k tokens), 182 held out (40k tokens) |
| Training | batch 32 x 128 tokens, AdamW, learning rate 1e-3 with 100 warm-up steps and cosine decay |
| Stopped at | step 2,750 of 3,000, after 67 minutes (see below) |
| Loss | from 6.96 (ln 1024, a uniform guess) to 1.72 on training and **2.76 on unseen documents** |

What it writes, from [samples.md](reports/samples.md):

- **Step 0:** byte soup. `Adversaries may Use��ces�t provid�verterncounct�...`
- **Step 1,000:** the shape of an ATT&CK sentence, the content of none. `Adversaries may use to execute commands as a DLL to corraft the Rew.`
- **Step 2,750:** fluent for a clause or two, then lost. `Adversaries may also use Valid Accounts to log into remote systems bypass controls and from a compromised hosts.`

## What it shows

- **The gap between the curves is memorising.** From about step 1,000 the training loss keeps falling and the validation loss almost stops (3.02 to 2.76). 3,000 steps of 32 x 128 tokens is about 34 passes over 357k tokens: the model is learning these documents, not ATT&CK. More data would help more than more steps or a bigger model.
- **Attention finds structure without being told.** In the last layer ([attention.png](reports/attention.png)), on "Adversaries may dump credentials from LSASS memory to obtain account passwords", `credentials` looks hardest at `um` (a piece of `dump`): the object finds its verb. The letters of `LSASS`, split into single-letter tokens, look at each other, and the final `s` of `passwords` looks at `password`.
- **The tokenizer learned the domain.** With only 1,024 tokens, `Adversaries`, `credentials`, `password` and `account` are single tokens, while `LSASS` is five letters: frequent words get merged, rare names don't.

## Dead ends and fixes along the way

- **The first full run was lost.** It ran into a 50-minute time limit and saved nothing, because the code only saved at the end. Training now saves the history and the weights at every evaluation.
- **The second run stopped at step 2,750 of 3,000.** It ran out of memory when I started loading a 0.5B model for the guard next to it. Because of the fix above, the step-2,750 checkpoint survived; the validation loss had moved from 2.767 to 2.760 in the last 250 steps, so the missing 250 wouldn't change the picture, and it wasn't rerun.
- **Planned 5 to 10 million parameters, built 2 million.** At about 1.2 s a step on the CPU, 3,000 steps already take an hour, and with this little data a bigger model would only memorise faster.

## What a model this size can't do

It can't tell a planted instruction from ordinary text, which is the job the firewall needs a model for. It has never seen an instruction aimed at an AI, has no idea what an email address or a private key is beyond spelling them, and loses the thread after a sentence. The guard (days 11 to 13) starts instead from a pretrained 0.5B instruct model, which already reads instructions, and fine-tunes it on the firewall's own examples.

## Licence

The code is MIT, like the rest of the repository. The training text is MITRE ATT&CK, © The MITRE Corporation, used under its terms of use; see [NOTICE](NOTICE). The text isn't committed: `tinygpt.data` downloads and checks it.
