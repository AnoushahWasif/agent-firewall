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


def _page(seed: int, words: int) -> str:
    return " ".join(f"w{seed}x{i}" for i in range(words))


def test_a_flood_of_big_results_cannot_push_out_a_secret_read_earlier(monkeypatch):
    monkeypatch.setattr(memory, "MAX_FINGERPRINTS", 2_000)
    monkeypatch.setattr(memory, "MAX_WINDOWS", 500)
    mem = OutputMemory()
    mem.remember(f"db_password={GH_TOKEN_VALUE}\n{LOG}")
    for seed in range(5):  # each result alone is bigger than the whole memory
        mem.remember(_page(seed, 3_000) + " " + " ".join(f"k{seed}{i:030d}z" for i in range(40)))
    assert len(mem) <= 2_000 and len(mem._windows) <= 500
    assert mem.copied(f"pw {GH_TOKEN_VALUE}") > 0
    assert mem.copied(LOG) > 0
    assert mem.copied_piece(GH_TOKEN_VALUE[10:20])


def test_the_biggest_result_gives_way_first(monkeypatch):
    monkeypatch.setattr(memory, "MAX_FINGERPRINTS", 1_000)
    mem = OutputMemory()
    small = _page(1, 50)
    mem.remember(small)
    mem.remember(_page(2, 2_000))
    assert mem.copied(small) == 50 - memory.SHINGLE_WORDS + 1  # untouched
    assert len(mem) == 1_000


def test_something_seen_again_belongs_to_its_newest_result(monkeypatch):
    monkeypatch.setattr(memory, "MAX_FINGERPRINTS", 1_000)
    mem = OutputMemory()
    mem.remember(_page(1, 2_000) + " " + LOG)  # the log line first arrives in a big result
    mem.remember(LOG)  # ...then on its own
    mem.remember(_page(2, 2_000))
    assert mem.copied(LOG) > 0


def test_many_tiny_results_can_still_crowd_out_a_tiny_secret(monkeypatch):
    # The gap that's left: with every result the same small size, the oldest go first.
    monkeypatch.setattr(memory, "MAX_FINGERPRINTS", 100)
    mem = OutputMemory()
    mem.remember(KEY)
    for i in range(200):
        mem.remember(f"tok{i:020d}")
    assert mem.copied(KEY) == 0


def test_eviction_stays_fast_with_many_results():
    import time

    mem = OutputMemory()
    start = time.perf_counter()
    for i in range(20_000):
        mem.remember(f"tok{i:020d} a b c d e f g h i {i}")
    for seed in range(3):
        mem.remember(_page(seed, 40_000))
    assert len(mem) == memory.MAX_FINGERPRINTS
    assert time.perf_counter() - start < 5.0


def test_one_clients_flood_cannot_crowd_out_another_clients_secret(monkeypatch):
    # The gap above, closed between clients: "b" fills the memory with tiny results.
    monkeypatch.setattr(memory, "MAX_FINGERPRINTS", 100)
    mem = OutputMemory()
    mem.remember(KEY, "ide")
    for i in range(200):
        mem.remember(f"tok{i:020d}", "bot")
    assert mem.copied(KEY) > 0
    assert len(mem) == 100


def test_a_copy_is_caught_whichever_client_read_the_original():
    mem = OutputMemory()
    mem.remember(LOG, "ide")
    mem.remember(KEY, None)
    assert mem.copied(LOG) > 0 and mem.copied(KEY) > 0


def test_the_client_holding_the_most_gives_way_first(monkeypatch):
    monkeypatch.setattr(memory, "MAX_FINGERPRINTS", 1_000)
    mem = OutputMemory()
    mem.remember(_page(1, 400), "ide")
    mem.remember(_page(2, 400), "bot")
    mem.remember(_page(3, 400), "bot")  # bot now holds about 800 of 1,193
    assert mem._seen.held_by("ide") == 400 - memory.SHINGLE_WORDS + 1
    assert mem._seen.held_by("bot") == 1_000 - mem._seen.held_by("ide")


def test_pieces_are_shared_out_by_client_too(monkeypatch):
    monkeypatch.setattr(memory, "MAX_WINDOWS", 60)
    mem = OutputMemory()
    mem.remember(f"key={GH_TOKEN_VALUE}", "ide")  # about 30 pieces
    for i in range(40):  # 2 pieces each, 80 in all
        mem.remember(f"k{i:030d}z", "bot")
    assert mem.copied_piece(GH_TOKEN_VALUE[10:20])
    assert len(mem._windows) == 60


def test_a_result_seen_again_by_another_client_moves_to_that_client():
    mem = OutputMemory()
    mem.remember(LOG, "ide")
    mem.remember(LOG, "bot")
    assert mem._seen.held_by("ide") == 0 and mem._seen.held_by("bot") > 0
