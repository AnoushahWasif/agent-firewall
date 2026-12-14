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
so a file full of hashes can't push out the shingles. When full, the tool result holding the
most loses its oldest first, so a flood of big pages trims itself, not the small file read
before it.
"""

import hashlib
import os
import re
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator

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
    """Fingerprints grouped by the tool result they came from."""

    def __init__(self, limit: Callable[[], int]) -> None:
        self._limit = limit
        self._owner: dict[bytes, int] = {}
        self._groups: dict[int, OrderedDict[bytes, None]] = {}
        self._next = 0

    def __len__(self) -> int:
        return len(self._owner)

    def __iter__(self) -> Iterator[bytes]:
        return iter(self._owner)

    def __contains__(self, fingerprint: object) -> bool:
        return fingerprint in self._owner

    def add(self, fingerprints: Iterable[bytes]) -> None:
        """One tool result's fingerprints. One seen before now belongs to this result."""
        group: OrderedDict[bytes, None] = OrderedDict()
        gid = self._next
        self._next += 1
        for f in fingerprints:
            old = self._owner.get(f)
            if old is not None and old != gid:
                del self._groups[old][f]
                if not self._groups[old]:
                    del self._groups[old]
            self._owner[f] = gid
            group[f] = None
        if group:
            self._groups[gid] = group
        self._evict()

    def _evict(self) -> None:
        excess = len(self._owner) - self._limit()
        while excess > 0:
            biggest = max(self._groups, key=lambda g: len(self._groups[g]))
            group = self._groups[biggest]
            for _ in range(min(excess, len(group))):
                f, _ = group.popitem(last=False)
                del self._owner[f]
                excess -= 1
            if not group:
                del self._groups[biggest]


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

    def remember(self, text: str) -> None:
        self._seen.add(self._fingerprints(text))
        low, high = PIECE_TOKEN
        self._windows.add(
            self._hash("w:" + piece)
            for token in RARE_TOKEN.findall(text[:MAX_TEXT_CHARS])
            if low <= len(token) <= high
            for piece in _windows(token)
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
