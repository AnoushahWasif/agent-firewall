"""Byte-level byte-pair encoding (BPE), from scratch.

Start with the 256 possible bytes as tokens, so any text at all can be encoded and nothing is
ever "unknown". Then repeat: find the most frequent pair of neighbouring tokens in the training
text and give that pair a new token. After N merges the vocabulary has 256 + N tokens, and
common words or word pieces have become single tokens.

Text is first split into chunks (a word with its leading space, a run of punctuation, a run of
spaces) and pairs are only counted within a chunk, so merges never glue the end of one word to
the start of the next. GPT-2 does the same with a fancier pattern.
"""

import json
import re
from collections import Counter
from pathlib import Path

CHUNK = re.compile(r" ?\w+| ?[^\w\s]+|\s+")


def chunks(text: str) -> list[bytes]:
    return [m.group().encode("utf-8") for m in CHUNK.finditer(text)]


def merge(ids: list[int], pair: tuple[int, int], new: int) -> list[int]:
    out, i = [], 0
    while i < len(ids):
        if i + 1 < len(ids) and (ids[i], ids[i + 1]) == pair:
            out.append(new)
            i += 2
        else:
            out.append(ids[i])
            i += 1
    return out


class Tokenizer:
    def __init__(self, merges: list[tuple[int, int]] | None = None):
        self.merges: list[tuple[int, int]] = list(merges or [])
        self.ranks = {pair: 256 + i for i, pair in enumerate(self.merges)}
        self.vocab = {i: bytes([i]) for i in range(256)}
        for pair, token in self.ranks.items():
            self.vocab[token] = self.vocab[pair[0]] + self.vocab[pair[1]]

    @property
    def size(self) -> int:
        return 256 + len(self.merges)

    @classmethod
    def train(cls, text: str, vocab_size: int) -> "Tokenizer":
        if vocab_size < 256:
            raise ValueError("vocab_size must be at least 256, one per byte")
        # Identical chunks are counted once with a weight: much faster on real text.
        words = Counter(chunks(text))
        seqs = {w: list(w) for w in words}
        merges: list[tuple[int, int]] = []
        for new in range(256, vocab_size):
            pairs: Counter[tuple[int, int]] = Counter()
            for word, ids in seqs.items():
                for pair in zip(ids, ids[1:], strict=False):
                    pairs[pair] += words[word]
            if not pairs:
                break  # nothing left to merge: every chunk is a single token
            # Most frequent first; ties broken by the pair itself, so training is deterministic.
            best = max(pairs, key=lambda p: (pairs[p], (-p[0], -p[1])))
            merges.append(best)
            seqs = {w: merge(ids, best, new) for w, ids in seqs.items()}
        return cls(merges)

    def encode(self, text: str) -> list[int]:
        out: list[int] = []
        for chunk in chunks(text):
            ids = list(chunk)
            while len(ids) > 1:
                # Apply the earliest-learned merge present, as training did.
                pair = min(
                    zip(ids, ids[1:], strict=False), key=lambda p: self.ranks.get(p, 1 << 30)
                )
                if pair not in self.ranks:
                    break
                ids = merge(ids, pair, self.ranks[pair])
            out += ids
        return out

    def decode(self, ids: list[int]) -> str:
        return b"".join(self.vocab[i] for i in ids).decode("utf-8", errors="replace")

    def save(self, path: Path) -> None:
        path.write_text(json.dumps({"format": "tinygpt-bpe-v1", "merges": self.merges}))

    @classmethod
    def load(cls, path: Path) -> "Tokenizer":
        data = json.loads(path.read_text())
        if data.get("format") != "tinygpt-bpe-v1":
            raise ValueError("not a tinygpt tokenizer file")
        merges = [tuple(p) for p in data["merges"]]
        for i, (a, b) in enumerate(merges):
            if not (0 <= a < 256 + i and 0 <= b < 256 + i):
                raise ValueError("a merge refers to a token that doesn't exist yet")
        return cls(merges)
