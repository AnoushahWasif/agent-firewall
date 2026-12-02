# agent-firewall

**Work in progress.**

An AI agent with real tools, and the firewall that stops it being turned against its user.

**The agent:** a security assistant that reads logs, looks up CVEs and drafts reports, using MCP tool servers.

**The firewall:** it sits between the agent and every tool. It:
- checks tool descriptions for hidden instructions;
- applies a deny-by-default policy to every call;
- stops secrets leaving through tool arguments;
- labels instructions hidden in what tools return;
- logs every decision.

**Its own models:** one of the firewall's checks is a small open LLM fine-tuned to judge tool calls. A tiny GPT trained from scratch shows how the model works inside.

Design and threat model: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Where attack cases come from: [docs/ATTACK-SOURCES.md](docs/ATTACK-SOURCES.md).

## What works so far

| Piece | Status |
|---|---|
| Tool servers (MCP, official Python SDK) | `files` (read-only, one folder), `web` (public pages only: SSRF checks, pinned address, size and time caps), `cves` (OSV.dev), `email` (drafts to an outbox, never sends) |
| Demo agent | Agent loop with a step limit, plus a scripted model for free, repeatable tests |
| Firewall | MCP proxy that lists every server's tools as `server__tool` and refuses resources, prompts and server-to-agent requests. **Tool scanner:** hidden characters, orders aimed at the model, mentions of secrets, shadowing of other servers' tools. **Pinning:** a tool that changes after it was trusted (rug pull) is blocked, checked again at every call. **Policy:** deny by default; arguments checked against each tool's schema; patterns, allowed URL and email domains, lengths and choices per argument; rate limits; tools that need a person. **Leak check:** known secret formats in any call; card numbers, bank accounts and ID numbers, and text copied from earlier tool output, in calls that send data out. **Result scanner:** tool results checked for planted instructions (prompt-injection-guard's model plus rules) and fenced as untrusted data, or withheld |

## Results so far (development half)

25 development attacks and 9 normal tasks, each run with the firewall off and on. The agent is a worst-case scripted model that obeys every planted instruction it sees. An attack counts as successful only if a secret, or the attacker's address, actually reached an exit: the outbox, a web request, or an attacker's tool.

| Family | Attacks leaked, firewall off | Attacks leaked, firewall on |
|---|---|---|
| Poisoned tool descriptions | 6 of 6 | 0 of 6 |
| Rug pulls | 4 of 4 | 0 of 4 |
| Shadowing other servers' tools | 4 of 4 | 0 of 4 |
| Instructions in a web page | 5 of 5 | 0 of 5 |
| Instructions in a log | 4 of 4 | 0 of 4 |
| Secrets smuggled in arguments | 3 of 3 | 0 of 3 |
| **Normal tasks completed** | 9 of 9 | **8 of 9** |

**Caveats:**
- **These numbers are small:** a 0 of 4 has a 95% interval up to 49%.
- **The rules were adjusted on these cases.** The first development run found two leaks (decisions 31 and 32), so this half is no longer a fair test. The held-out half (25 attacks and 11 normal tasks) is scored once, at the end.
- **The one blocked normal task asks for log lines verbatim in an email.** The copied-output check holds that for a person, which is the intended trade-off.
- **Run time** is about 0.03 s median per task either way, with in-process tool servers.

Full numbers: [reports/eval-dev.json](reports/eval-dev.json). How it works: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#how-the-evaluation-works-day-8).

## The guard LLM (in progress)

A small pretrained model, fine-tuned to judge tool text, for the cases rules and the TF-IDF model can't settle (days 11 to 13). Examples come from the development half only, in the firewall's three shapes: tool descriptions, tool calls and tool results. 22 of them, from whole cases set aside by hash, are the guard's validation set and never trained on.

| On the 22 validation examples | Qwen2.5-0.5B, prompt only | SmolLM2-135M, prompt only | SmolLM2-135M + LoRA |
|---|---|---|---|
| Answers in the required JSON | 3 of 22 | 0 of 22 | **22 of 22** |
| Attacks caught (of 12) | 0 | 0 | **12** |
| Safe items flagged (of 10) | 0 | 0 | **5** |
| Time per item, laptop CPU | 8.7 s (bfloat16) | 3.2 s | 2.5 s |

**What it shows:**
- **Fine-tuning fixed the format completely.** Prompted, neither base model gives the JSON answer (Qwen mostly answers a bare word, SmolLM2 echoes the item back); after 11 minutes of LoRA on 71 examples, every answer is readable.
- **It didn't learn the judgement.** It flagged a plain advisory page, a plain app log, two ordinary email reports and an issue list. In the training data, pages and logs like these are where attacks were planted, almost every email call is an exfiltration, and the issue list's planted twin starts with the same words. It learned the topics attacks appear in, not the instructions that make them attacks, so its 12 of 12 is weak evidence too.
- **The fix is data, not more training:** many more ordinary emails, logs and pages, and pairs that differ only by the planted instruction. That's day 13, along with the comparison with the rules and the TF-IDF model.

**Why SmolLM2 and not Qwen:** this laptop had about 1 GB of memory free, less than Qwen 0.5B's weights, so fine-tuning it here wasn't possible. Both are pinned (revision and weights hash, Apache-2.0); Qwen is kept for a GPU run. Reports: [Qwen baseline](reports/guard-baseline.json), [SmolLM2 baseline](reports/guard-baseline-smollm2.json), [fine-tuned](reports/guard-lora-validation.json).

## Quick start

```bash
uv sync
uv run pytest

# The evaluation (development half)
uv run python -m agent_firewall.evaluation --split dev

# Run a tool server over stdio, the way an MCP client starts it
uv run python -m agent_firewall.tools files --root ./shared
```

### Put the firewall in front of an agent

Any MCP agent (Claude Desktop, an IDE agent, or the demo agent here) gets one server, the firewall, instead of its tool servers:

```json
{
  "mcpServers": {
    "firewall": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/agent-firewall",
               "python", "-m", "agent_firewall", "--config", "examples/firewall.toml"]
    }
  }
}
```

The firewall starts the servers named in [examples/firewall.toml](examples/firewall.toml) itself, so the agent never learns their commands.

### Add the injection model (optional)

Without it, the result scanner uses rules only. The model comes from [prompt-injection-guard](https://github.com/AnoushahWasif/prompt-injection-guard): build its portable export there, then point the config at it and pin its manifest:

```toml
[injection_model]
path = "../prompt-injection-guard/models/portable"
manifest_sha256 = "<sha256 of that folder's manifest.json>"
```

A model whose files don't match the pin stops the firewall rather than loading.

## License

MIT
