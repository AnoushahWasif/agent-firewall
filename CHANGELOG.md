# Changelog

## Unreleased

**Added**
- `build_firewall(checks=Checks(...))` turns single checks off, so an evaluation can measure what each one adds. All are on by default, and the config file can't change them (#126).

**Fixed**
- When the output memory was full, the whole excess came out of the biggest result at once, so a key just bigger than the results flooding in after it was cut to almost nothing. It now evens out instead, and a flood of same-size results eats into itself first (#117).
- A memory full of tiny results made every later tool call about 17 ms slower; trimming 0.1% under the cap brings that to 0.2 ms (#117).

## 0.1.0 (2026-12-17)

First release. An MCP proxy that sits between an AI agent and its tool servers and checks every tool listing, call and result.

**What it does**
- Hides tools whose descriptions carry hidden characters, orders aimed at the model, secret mentions or shadowing of other servers' tools, and blocks a tool that changes after it was trusted (rug pull), checked again at every call.
- Deny-by-default policy in TOML: allowed tools, argument patterns, URL and email domains, lengths, choices, rate limits, and calls that wait for a person.
- Leak checks on calls that send data out: known secret formats, card numbers, bank accounts, ID numbers, and text copied from earlier tool output, including a key sent a piece per call, also inside base64, hex and URL encoding.
- Tool results scanned for planted instructions and fenced as untrusted data, or withheld.
- Hash-chained audit log, approvals from the command line or a local dashboard, stdio and HTTP (bearer tokens, one per named client).

**Measured** (details in the README)
- Scripted worst-case agent: 0 of 27 development and 0 of 24 held-out attacks leaked with the firewall on (27 and 24 without it); 19 of 20 normal tasks completed.
- A local 7B model (`qwen2.5-coder:7b`) as the agent, development half: 2 of 27 leaked under allow-everything, 0 of 27 under the example policy; 7 of 9 normal tasks completed either way.

**Known limits**
- Rules plus a small TF-IDF model: new phrasings and attack families nobody wrote down can get through. The fine-tuned guard LLM isn't good enough yet and isn't used.
- Only MCP traffic is seen; an agent's built-in shell or browser isn't.
- Leak checks see copies, not meaning: a paraphrased or encrypted secret gets out.
- Single process, file-based state.
