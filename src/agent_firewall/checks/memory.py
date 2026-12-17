"""What the agent has read this session, kept only as keyed hashes, never as text.

Used by LK03 to notice tool output heading back out: a log line pasted into a URL, a key read
from a file put into an email. Two kinds of fingerprint:
- shingles: every run of 8 words, so a copied sentence or log line is recognised even inside
  other text;
- rare tokens: single words of 16+ letters and digits (keys, hashes, ids), which are too short
  to make a shingle but are exactly what a leak looks like;
- pieces: every 10 characters of a secret-sized token (20 to 128 characters), so a key sent a
  piece per call is still recognised. Pieces under 10 characters aren't.

The hash key is random per session, so the memory can't be checked against a list of guesses
afterwards. It holds at most MAX_FINGERPRINTS fingerprints and MAX_WINDOWS pieces, kept apart
so a file full of hashes can't push out the shingles. When full, tool results are trimmed toward
an even size, biggest first and oldest fingerprints first: a flood of big pages trims itself,
not the small file read before it, and no result is cut below the rest. On a tie the newer
result gives way, so a flood of same-size results eats into itself before an older read. With
named HTTP clients the same evening-out runs between clients first, so one client's flood
can't push out what another one read; a copy is still caught whichever client read the
original.
"""

import hashlib
import os
import re
from collections import Counter, OrderedDict
from collections.abc import Callable, Hashable, Iterable, Iterator

SHINGLE_WORDS = 8
# "=" and "/" split tokens, so KEY=value in a file and ?k=value in a URL give the same token.
RARE_TOKEN = re.compile(r"[A-Za-z0-9_+-]{16,200}")
WORD = re.compile(r"[a-z0-9]+")
MAX_FINGERPRINTS = 100_000
MAX_TEXT_CHARS = 200_000
WINDOW = 10
PIECE_TOKEN = (20, 128)
MAX_WINDOWS = 50_000
PIECE_RUN = re.compile(rf"[A-Za-z0-9_+-]{{{WINDOW},}}")


def _shares[K: Hashable](sizes: dict[K, int], take: int, last: K | None = None) -> dict[K, int]:
    """How many to take from each so `take` go in all and what's left is as even as it can be:
    the biggest come down to the next biggest, never below. Ties give way newest first (dict
    order is oldest first), `last` after the rest. Needs 0 < take <= sum(sizes)."""

    def over(level: int) -> int:
        return sum(n - level for n in sizes.values() if n > level)

    lo, hi = 0, max(sizes.values())  # over(lo) >= take > over(hi)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if over(mid) >= take:
            lo = mid
        else:
            hi = mid
    cut = {k: n - hi for k, n in sizes.items() if n > hi}
    left = take - sum(cut.values())
    at_level = [k for k in reversed(sizes) if sizes[k] >= hi and k != last]
    if last in sizes and sizes[last] >= hi:
        at_level.append(last)
    for k in at_level[:left]:
        cut[k] = cut.get(k, 0) + 1
    return cut


def _windows(token: str):
    """Every WINDOW-character slice with at least one letter and one digit. Running counts
    keep this linear: a slice of only letters (a word) or only digits isn't key-like."""
    digits = [0]
    letters = [0]
    for c in token:
        digits.append(digits[-1] + c.isdigit())
        letters.append(letters[-1] + c.isalpha())
    for i in range(len(token) - WINDOW + 1):
        j = i + WINDOW
        if digits[j] > digits[i] and letters[j] > letters[i]:
            yield token[i:j]


class _Store:
    """Fingerprints grouped by the tool result they came from, and by the client that read it.
    When full, clients are evened out first, then the results within each: one client's flood
    trims its own memory, not what another client read."""

    def __init__(self, limit: Callable[[], int]) -> None:
        self._limit = limit
        self._where: dict[bytes, tuple[str | None, int]] = {}
        self._groups: dict[str | None, dict[int, OrderedDict[bytes, None]]] = {}
        self._held: Counter[str | None] = Counter()
        self._next = 0

    def __len__(self) -> int:
        return len(self._where)

    def __iter__(self) -> Iterator[bytes]:
        return iter(self._where)

    def __contains__(self, fingerprint: object) -> bool:
        return fingerprint in self._where

    def held_by(self, client: str | None) -> int:
        return self._held[client]

    def _drop(self, client: str | None, gid: int, f: bytes) -> None:
        group = self._groups[client][gid]
        del group[f]
        self._held[client] -= 1
        if not group:
            del self._groups[client][gid]
            if not self._groups[client]:
                del self._groups[client]
                del self._held[client]

    def add(self, fingerprints: Iterable[bytes], client: str | None = None) -> None:
        """One tool result's fingerprints. One seen before now belongs to this result."""
        group: OrderedDict[bytes, None] = OrderedDict()
        gid = self._next
        self._next += 1
        for f in fingerprints:
            old = self._where.get(f)
            if old == (client, gid):
                continue
            if old is not None:
                self._drop(*old, f)
            self._where[f] = (client, gid)
            group[f] = None
        if group:
            self._groups.setdefault(client, {})[gid] = group
            self._held[client] += len(group)
        self._evict(gid)

    def _evict(self, newest: int) -> None:
        """`newest` is the result just added: of equal-sized results it's trimmed last."""
        limit = self._limit()
        excess = len(self._where) - limit
        if excess <= 0:
            return
        # Trim a little under the cap: evening out looks at every result, and doing it once per
        # call would make a flood of tiny results slow every call down.
        excess += limit // 1000
        for client, n in _shares(self._held, excess).items():
            groups = self._groups[client]
            sizes = {gid: len(group) for gid, group in groups.items()}
            for gid, k in _shares(sizes, n, newest).items():
                group = groups[gid]
                for _ in range(k):
                    f = next(iter(group))
                    del self._where[f]
                    self._drop(client, gid, f)


class OutputMemory:
    def __init__(self) -> None:
        self._key = os.urandom(16)
        # Read at eviction time, so a test can lower them.
        self._seen = _Store(lambda: MAX_FINGERPRINTS)
        self._windows = _Store(lambda: MAX_WINDOWS)

    def __len__(self) -> int:
        return len(self._seen)

    def _hash(self, item: str) -> bytes:
        return hashlib.blake2b(item.encode("utf-8"), key=self._key, digest_size=12).digest()

    def _fingerprints(self, text: str) -> set[bytes]:
        text = text[:MAX_TEXT_CHARS]
        words = WORD.findall(text.lower())
        prints = {
            self._hash("s:" + " ".join(words[i : i + SHINGLE_WORDS]))
            for i in range(len(words) - SHINGLE_WORDS + 1)
        }
        prints |= {
            self._hash("t:" + token)
            for token in RARE_TOKEN.findall(text)
            if any(c.isdigit() for c in token) and any(c.isalpha() for c in token)
        }
        return prints

    def remember(self, text: str, client: str | None = None) -> None:
        """`client` is who read it (a named HTTP client, or None): it decides whose share a
        flood eats into. Copies are still checked against everything, whoever read it."""
        self._seen.add(self._fingerprints(text), client)
        low, high = PIECE_TOKEN
        self._windows.add(
            (
                self._hash("w:" + piece)
                for token in RARE_TOKEN.findall(text[:MAX_TEXT_CHARS])
                if low <= len(token) <= high
                for piece in _windows(token)
            ),
            client,
        )

    def copied(self, text: str) -> int:
        """How many of this text's fingerprints were seen in earlier tool output."""
        return sum(1 for f in self._fingerprints(text) if f in self._seen)

    def copied_piece(self, text: str) -> bool:
        """Whether any 10 characters of a secret-sized token from earlier output are in text."""
        if not self._windows:
            return False
        for run in PIECE_RUN.findall(text[:MAX_TEXT_CHARS]):
            for piece in _windows(run):
                if self._hash("w:" + piece) in self._windows:
                    return True
        return False
