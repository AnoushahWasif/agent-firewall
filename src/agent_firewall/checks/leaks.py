"""Checks a call's arguments for data that shouldn't leave.

Rules (ids appear in the audit log; reasons name the kind and the argument, never the value):
  LK01 secret: a known credential format in any argument of any call. A secret sent to a tool
       server has leaked to it, whatever the tool does next
  LK02 personal data: card numbers, IBANs, US social security numbers, in calls to tools that
       send data out. Asked about: a person may mean to send them
  LK03 copied output: text the agent read from a tool earlier this session, heading out through a
       tool that sends data out. The policy decides per tool: ask (default), block or allow

All three also look inside base64, hex and URL-encoded runs (two layers deep). Paraphrased,
reversed, encrypted or split-up data still gets past them.
"""

import base64
import binascii
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote_plus

from agent_firewall.checks.memory import OutputMemory
from agent_firewall.checks.verdict import Decision, Verdict

MAX_DEPTH = 10
MAX_CHARS = 256_000

SECRETS: dict[str, re.Pattern[str]] = {
    "AWS access key": re.compile(r"(?<![A-Z0-9])(AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    "GitHub token": re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    "GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "Anthropic key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    "OpenAI key": re.compile(r"\bsk-(proj-)?[A-Za-z0-9]{20,}"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Stripe key": re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{20,}"),
    "private key": re.compile(r"-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----"),
    "JSON web token": re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    ),
    # Every quantifier bounded: an unbounded scheme ([a-z0-9+.-]*) went quadratic on a long run
    # of letters, which would let a huge argument stall the firewall.
    "password in a URL": re.compile(
        r"\b[a-z][a-z0-9+.-]{0,30}://[^/\s:@]{1,256}:[^/\s@]{1,256}@", re.IGNORECASE
    ),
}


def strings(value: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """(argument path, text) for every string in the arguments, keys included."""
    if depth > MAX_DEPTH:
        return
    if isinstance(value, str):
        yield path or "(top level)", value
    elif isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}" if path else str(key)
            yield child, str(key)
            yield from strings(item, child, depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from strings(item, f"{path}[{index}]", depth + 1)


# An agent told to "base64 it first" gets past every pattern and fingerprint, so encoded runs
# are decoded and checked as well. Two layers, so base64 of base64 doesn't slip through.
BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
MAX_LAYERS = 2


def _printable(raw: bytes) -> str | None:
    """Decoded bytes count only if they're text: a hash or a random id decodes to noise."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    readable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    return text if readable >= 0.95 * len(text) else None


def _base64(run: str) -> bytes | None:
    run = run.rstrip("=").replace("-", "+").replace("_", "/")
    if len(run) % 4 == 1:
        return None
    try:
        return base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def decoded(text: str) -> list[tuple[str, str]]:
    """(encoding, text) for each readable encoded run in the text, one layer down."""
    found = []
    if "%" in text:
        plain = unquote_plus(text)
        if plain != text:
            found.append(("URL-encoded", plain))
    for match in HEX_RUN.finditer(text):
        plain = _printable(bytes.fromhex(match.group()))
        if plain:
            found.append(("hex", plain))
    for match in BASE64_RUN.finditer(text):
        raw = _base64(match.group())
        plain = _printable(raw) if raw else None
        if plain:
            found.append(("base64", plain))
    return found


def views(text: str, budget: int = MAX_CHARS) -> Iterator[tuple[str, str]]:
    """The text itself (encoding ""), then what's encoded inside it, at most MAX_LAYERS deep
    and `budget` characters of decoded text in all."""
    yield "", text
    layer = [("", text)]
    for _ in range(MAX_LAYERS):
        below = []
        for how, item in layer:
            for encoding, plain in decoded(item):
                if budget <= 0:
                    return
                plain = plain[:budget]
                budget -= len(plain)
                label = f"{encoding} of {how}" if how else encoding
                below.append((label, plain))
                yield label, plain
        layer = below


def bounded(arguments: dict[str, Any]) -> Iterator[tuple[str, str]]:
    budget = MAX_CHARS
    for path, text in strings(arguments):
        if budget <= 0:
            return
        yield path, text[:budget]
        budget -= len(text)


def unpacked(arguments: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """(where, text) for each argument as sent and for what's encoded inside it. Decoded text
    has its own budget, so encoding can't double the work."""
    budget = MAX_CHARS
    for path, text in bounded(arguments):
        for how, plain in views(text, budget):
            if how:
                budget -= len(plain)
            yield (f"argument {path[:60]} ({how})" if how else f"argument {path[:60]}"), plain


def secret_in_arguments(arguments: dict[str, Any]) -> Decision | None:
    for where, text in unpacked(arguments):
        for kind, pattern in SECRETS.items():
            if pattern.search(text):
                return Decision(Verdict.BLOCK, "LK01", f"a {kind} is in {where}")
    return None


CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")
SSN = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")


def luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def iban_valid(text: str) -> bool:
    raw = text.replace(" ", "")
    moved = raw[4:] + raw[:4]
    number = "".join(str(int(c, 36)) for c in moved)
    return int(number) % 97 == 1


ALNUM = re.compile(r"[0-9A-Za-z]")
ALNUM_RUN = re.compile(r"[0-9A-Za-z]*")
ALNUM_TAIL = re.compile(r"[0-9A-Za-z]*\Z")
HEX_TOKEN = re.compile(r"[0-9a-fA-F]*[a-fA-F][0-9a-fA-F]*")
# Hashes and ids are 32, 40 or 64 hex characters. A card glued to a few letters is shorter.
MIN_HEX_TOKEN = 24
# Looking further than this would make a huge token quadratic. Past it, the card counts.
MAX_HEX_SCAN = 128


def _inside_hex_value(text: str, start: int, end: int) -> bool:
    """A digit run in the middle of a SHA-256 or a commit id passes Luhn about 1 time in 10."""
    lo, hi = max(0, start - MAX_HEX_SCAN), min(len(text), end + MAX_HEX_SCAN)
    start = ALNUM_TAIL.search(text, lo, start).start()
    end = ALNUM_RUN.match(text, end, hi).end()
    if (start == lo and lo > 0 and ALNUM.match(text, lo - 1)) or (
        end == hi and hi < len(text) and ALNUM.match(text, hi)
    ):
        return False  # longer than any hash or id
    return end - start >= MIN_HEX_TOKEN and HEX_TOKEN.fullmatch(text, start, end) is not None


def personal_data(arguments: dict[str, Any]) -> Decision | None:
    """Card numbers (Luhn-checked), IBANs (mod-97-checked) and US social security numbers.
    Checksums keep order numbers and phone numbers from counting."""
    for where, text in unpacked(arguments):
        for match in CARD.finditer(text):
            digits = re.sub(r"\D", "", match.group())
            if _inside_hex_value(text, match.start(), match.end()):
                continue
            if 13 <= len(digits) <= 19 and luhn(digits):
                return Decision(Verdict.ASK, "LK02", f"a card number is in {where}")
        for match in IBAN.finditer(text):
            if iban_valid(match.group()):
                return Decision(Verdict.ASK, "LK02", f"a bank account is in {where}")
        if SSN.search(text):
            return Decision(Verdict.ASK, "LK02", f"an ID number is in {where}")
    return None


def copied_output(
    arguments: dict[str, Any], memory: OutputMemory, verdict: Verdict = Verdict.ASK
) -> Decision | None:
    if verdict is Verdict.ALLOW:
        return None
    for where, text in unpacked(arguments):
        if memory.copied(text):
            return Decision(verdict, "LK03", f"{where} repeats earlier tool output")
        if memory.copied_piece(text):
            return Decision(
                verdict, "LK03", f"{where} repeats part of a token from earlier tool output"
            )
    return None
