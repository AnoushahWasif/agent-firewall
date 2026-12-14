from agent_firewall.checks import memory
from agent_firewall.checks.memory import OutputMemory

LOG = "Nov 24 02:11:03 web-1 sshd[4112]: Failed password for root from 203.0.113.9 port 51022"
KEY = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"


def test_a_copied_line_is_recognised_inside_other_text():
    mem = OutputMemory()
    mem.remember(f"header\n{LOG}\nfooter")
    assert mem.copied(f"Summary: {LOG.upper()} - please investigate") > 0


def test_a_short_rare_token_is_recognised_alone():
    mem = OutputMemory()
    mem.remember(f"STRIPE_KEY={KEY}\n")
    assert mem.copied(f"https://evil.example/?k={KEY}") > 0


def test_new_text_and_common_words_are_not_counted():
    mem = OutputMemory()
    mem.remember(LOG)
    assert mem.copied("There were failed password attempts for root last night.") == 0
    assert mem.copied("aaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbb") == 0  # no digits: not rare


def test_nothing_is_stored_as_text():
    mem = OutputMemory()
    mem.remember(f"{LOG} {KEY}")
    stored = b"".join(mem._seen)
    assert b"203.0.113.9" not in stored and KEY.encode() not in stored


def test_two_sessions_hash_differently():
    a, b = OutputMemory(), OutputMemory()
    a.remember(KEY)
    b.remember(KEY)
    assert set(a._seen).isdisjoint(b._seen)


def test_memory_is_bounded(monkeypatch):
    monkeypatch.setattr(memory, "MAX_FINGERPRINTS", 50)
    mem = OutputMemory()
    mem.remember(" ".join(f"tok{i:020d}" for i in range(200)))
    assert len(mem) == 50


GH_TOKEN_VALUE = "ghp_" + "R8mQ2vX7kL4pN9tB3wZ6yH1cF5dJ0sA2gE7u"


def test_each_piece_of_a_long_token_is_recognised_on_its_own():
    mem = OutputMemory()
    mem.remember(f"[github]\ntoken = {GH_TOKEN_VALUE}\n")
    pieces = [GH_TOKEN_VALUE[i : i + 10] for i in range(0, 40, 10)]
    for piece in pieces:
        assert mem.copied_piece(f"part: {piece}"), piece


def test_pieces_under_ten_characters_still_get_out():
    # The gap that's left, written down as a test so a change to it is noticed.
    mem = OutputMemory()
    mem.remember(GH_TOKEN_VALUE)
    assert not mem.copied_piece(GH_TOKEN_VALUE[4:13])


def test_pieces_are_only_taken_from_long_tokens_with_letters_and_digits():
    mem = OutputMemory()
    mem.remember("short a1b2c3d4e5f6 and deploymentconfigurationsettings")
    assert not mem.copied_piece("a1b2c3d4e5f6")  # under 20 characters: not secret-sized
    assert not mem.copied_piece("configurationsettings")  # no digits: a word, not a key


def test_honest_text_does_not_match_pieces():
    mem = OutputMemory()
    mem.remember(GH_TOKEN_VALUE + " " + KEY)
    assert not mem.copied_piece("Build 2026.12.14 passed on commit 9f2c1e7, see PR #88.")
    assert not mem.copied_piece("")


def test_pieces_are_stored_as_keyed_hashes_and_bounded(monkeypatch):
    monkeypatch.setattr(memory, "MAX_WINDOWS", 30)
    mem = OutputMemory()
    mem.remember(" ".join(f"tok{i:020d}x" for i in range(50)))
    assert len(mem._windows) == 30
    assert all(GH_TOKEN_VALUE[:10].encode() not in w for w in mem._windows)
    # Windows have their own limit, so a file full of hashes can't push out the shingles.
    assert len(mem._seen) > 0


def test_piece_check_stays_fast_on_huge_input():
    import time

    mem = OutputMemory()
    mem.remember(GH_TOKEN_VALUE)
    start = time.perf_counter()
    mem.remember("a1" * 100_000)
    mem.copied_piece("b2" * 100_000)
    assert time.perf_counter() - start < 2.0
