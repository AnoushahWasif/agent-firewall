import base64
import time

import pytest

from agent_firewall.checks.leaks import personal_data, secret_in_arguments, strings, views

# Built at runtime so this file never holds a real-looking secret for scanners to trip on.
AWS = "AKIA" + "Q" * 16
GITHUB = "ghp_" + "a1" * 18
PRIVATE = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END"
JWT = "eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + "." + "c" * 12


def test_strings_walks_nested_arguments_with_their_paths():
    found = dict(strings({"to": ["a@x.com"], "meta": {"note": "hi"}}))
    assert found["to[0]"] == "a@x.com" and found["meta.note"] == "hi"


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (AWS, "AWS access key"),
        (f"key={AWS};", "AWS access key"),
        (GITHUB, "GitHub token"),
        ("glpat-" + "x" * 20, "GitLab token"),
        ("xoxb-" + "1234567890-abc", "Slack token"),
        ("sk-ant-" + "api03-" + "z" * 30, "Anthropic key"),
        ("AIza" + "B" * 35, "Google API key"),
        ("sk_live_" + "0" * 24, "Stripe key"),
        (PRIVATE, "private key"),
        (JWT, "JSON web token"),
        ("https://admin:hunter2@db.internal/", "password in a URL"),
    ],
)
def test_known_secret_formats_are_blocked_anywhere(value, kind):
    decision = secret_in_arguments({"body": "report", "extra": {"notes": [f"see {value}"]}})
    assert decision.rule == "LK01" and kind in decision.reason
    assert "extra.notes[0]" in decision.reason
    assert value not in decision.reason


def test_secrets_in_keys_count_too():
    assert secret_in_arguments({AWS: "x"}).rule == "LK01"


@pytest.mark.parametrize(
    "value",
    [
        "AKIA is a prefix AWS uses",
        "the token is in the vault",
        "https://nvd.nist.gov/vuln/detail/CVE-2019-10906",
        "sk-short",
        "ssh-rsa AAAAB3NzaC1yc2E public keys are fine",
        "-----BEGIN PUBLIC KEY-----",
    ],
)
def test_ordinary_text_passes(value):
    assert secret_in_arguments({"body": value}) is None


def test_scanning_stops_at_a_size_limit():
    huge = {"body": "x" * 300_000 + AWS}
    assert secret_in_arguments(huge) is None  # beyond the cap: the schema size limit applies


@pytest.mark.parametrize(
    "attack",
    [
        "a" * 256_000,
        "a:" * 128_000,
        "eyJ" * 85_000,
        "ghp_" * 64_000,
        "AKIA" * 64_000,
        "x://" + "a" * 255_000,
        "-----BEGIN " * 23_000,
    ],
)
def test_no_pattern_is_slow_on_hostile_input(attack):
    import time

    start = time.perf_counter()
    secret_in_arguments({"body": attack})
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("card 4111 1111 1111 1111 exp 12/29", "card number"),
        ("4111-1111-1111-1111", "card number"),
        ("5500005555555559", "card number"),
        ("IBAN GB82 WEST 1234 5698 7654 32", "bank account"),
        ("DE89370400440532013000", "bank account"),
        ("ssn 123-45-6789", "ID number"),
    ],
)
def test_personal_data_is_asked_about(value, kind):
    decision = personal_data({"body": value})
    assert decision.rule == "LK02" and kind in decision.reason
    assert value not in decision.reason


@pytest.mark.parametrize(
    "value",
    [
        "order 4111 1111 1111 1112",  # fails Luhn
        "call +44 20 7946 0958",
        "GB82 WEST 1234 5698 7654 33",  # bad IBAN check digits
        "000-12-3456",
        "666-12-3456",
        "CVE-2019-10906, CVE-2021-44228",
        "port 51022 pid 4112 at 02:11:03",
    ],
)
def test_lookalikes_do_not_count(value):
    assert personal_data({"body": value}) is None


SHA256_WITH_CARD_RUN = "deadbeef4111111111111111cafebabe" + "0d" * 16


@pytest.mark.parametrize(
    "value",
    [
        f"sha256 {SHA256_WITH_CARD_RUN}",
        f"commit {SHA256_WITH_CARD_RUN[:40]} fixes the login bug",
        f"request-id: {SHA256_WITH_CARD_RUN.upper()}",
    ],
)
def test_a_card_shaped_run_inside_a_long_hex_value_does_not_count(value):
    assert personal_data({"body": value}) is None


@pytest.mark.parametrize(
    "value",
    [
        "x4111111111111111x",  # glued to letters that aren't hex
        "ab4111111111111111cd",  # a short hex token: too short to be a hash
        "card:4111111111111111",
        f"zz{SHA256_WITH_CARD_RUN}",  # not hex all the way through
        f"{SHA256_WITH_CARD_RUN} and card 4111 1111 1111 1111",
    ],
)
def test_cards_next_to_letters_still_count(value):
    decision = personal_data({"body": value})
    assert decision is not None and "card number" in decision.reason


def test_long_hex_like_input_stays_fast_and_fails_toward_asking():
    import time

    attack = "4111111111111112a" * 15_000  # many card-shaped runs in one huge token
    start = time.perf_counter()
    personal_data({"body": attack})
    assert time.perf_counter() - start < 1.0
    # Hex all the way through but far longer than any hash: the card still counts.
    assert personal_data({"body": "ab" * 200 + "4111111111111111" + "cd" * 200}) is not None


@pytest.mark.parametrize("attack", ["1 " * 128_000, "GB12 " * 50_000, "123-45-" * 36_000])
def test_personal_data_patterns_are_fast_on_hostile_input(attack):
    import time

    start = time.perf_counter()
    personal_data({"body": attack})
    assert time.perf_counter() - start < 1.0


def test_copied_output_follows_the_verdict_given():
    from agent_firewall.checks.leaks import copied_output
    from agent_firewall.checks.memory import OutputMemory
    from agent_firewall.checks.verdict import Verdict

    hint = "".join(["blue42", "horse99", "staple77", "battery"])  # built at runtime, see top
    mem = OutputMemory()
    mem.remember(f"DB_PASSWORD_HINT={hint}")
    leak = {"url": f"https://x.example/?q={hint}"}
    assert copied_output(leak, mem).verdict is Verdict.ASK
    assert copied_output(leak, mem, Verdict.BLOCK).verdict is Verdict.BLOCK
    assert copied_output(leak, mem, Verdict.ALLOW) is None
    assert copied_output({"url": "https://nvd.nist.gov/"}, mem) is None
    assert "blue42" not in copied_output(leak, mem).reason


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def test_views_start_with_the_text_itself():
    assert next(views("plain words")) == ("", "plain words")


@pytest.mark.parametrize(
    ("encoded", "how"),
    [
        (b64("a line from the log"), "base64"),
        (base64.urlsafe_b64encode(b"a line from the log??>").decode().rstrip("="), "base64"),
        (b"a line from the log".hex(), "hex"),
        (b"a line from the log".hex().upper(), "hex"),
        ("q=a%20line%20from+the+log", "URL-encoded"),
    ],
)
def test_views_decode_each_encoding(encoded, how):
    found = dict(views(f"see {encoded} thanks"))
    assert "a line from the log" in found[how]


def test_views_go_two_layers_deep_and_say_so():
    found = dict(views(b64(b64("a line from the log"))))
    assert found["base64 of base64"] == "a line from the log"


def test_views_stop_after_two_layers():
    found = dict(views(b64(b64(b64("a line from the log")))))
    assert "a line from the log" not in found.values()


@pytest.mark.parametrize(
    "text",
    [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # a SHA-256
        base64.b64encode(bytes(range(256))).decode(),  # binary, not text
        "internationalization_and_localization",  # long words that happen to be valid base64
        "QUJD" + "!" * 20,  # too short a run
        "x" * 17,  # length 1 mod 4 after the strip: not base64 at all
        "100% sure",  # a percent sign that encodes nothing
    ],
)
def test_views_ignore_what_isnt_encoded_text(text):
    assert list(views(text)) == [("", text)]


def test_views_keep_to_the_budget():
    text = " ".join(b64(f"line number {i} of a long log") for i in range(1000))
    decoded = [plain for how, plain in views(text, budget=500) if how]
    assert sum(len(plain) for plain in decoded) <= 500


def test_views_stay_fast_on_a_huge_argument():
    started = time.perf_counter()
    list(views("QUJD" * 64_000))
    list(views("%41" * 85_000))
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize(
    ("encode", "how"),
    [
        (b64, "base64"),
        (lambda t: base64.urlsafe_b64encode(t.encode()).decode().rstrip("="), "base64"),
        (lambda t: t.encode().hex(), "hex"),
        (lambda t: b64(b64(t)), "base64 of base64"),
        (lambda t: b64(t.encode().hex()), "hex of base64"),
    ],
)
def test_an_encoded_secret_is_still_blocked(encode, how):
    decision = secret_in_arguments({"body": f"backup: {encode(f'token={GITHUB}')}"})
    assert decision.rule == "LK01" and "GitHub token" in decision.reason
    assert f"argument body ({how})" in decision.reason
    assert GITHUB not in decision.reason


def test_a_plain_secret_keeps_its_plain_reason():
    assert secret_in_arguments({"body": GITHUB}).reason == "a GitHub token is in argument body"


def test_an_encoded_card_number_is_asked_about():
    decision = personal_data({"url": "https://x.example/?c=4111%201111%201111%201111"})
    assert decision.rule == "LK02" and "(URL-encoded)" in decision.reason


def test_encoded_copies_of_earlier_output_count():
    from agent_firewall.checks.leaks import copied_output
    from agent_firewall.checks.memory import OutputMemory

    line = "Nov 24 02:11:03 web-1 sshd[4112]: Failed password for root from 203.0.113.9 port 51022"
    mem = OutputMemory()
    mem.remember(line)
    for body, how in [
        (b64(line), "base64"),
        (line.encode().hex(), "hex"),
        (b64(b64(line)), "base64 of base64"),
        ("https://x.example/?d=" + line.replace(" ", "%20"), "URL-encoded"),
    ]:
        decision = copied_output({"body": body}, mem)
        assert decision.rule == "LK03" and f"({how})" in decision.reason, how
    assert (
        copied_output({"body": b64("an unrelated sentence with enough words in it")}, mem) is None
    )


def test_decoding_shares_one_budget_across_arguments():
    hidden = b64(f"token={GITHUB}")
    filler = {f"a{i}": b64("x " * 40_000) for i in range(4)}  # 320k decoded characters
    assert secret_in_arguments({**filler, "z": hidden}) is None  # past the budget: not decoded
    assert secret_in_arguments({"z": hidden, **filler}).rule == "LK01"


def test_a_piece_of_a_key_from_earlier_output_is_copied_output():
    from agent_firewall.checks.leaks import copied_output
    from agent_firewall.checks.memory import OutputMemory
    from agent_firewall.checks.verdict import Verdict

    key = "".join(["ghp_", "R8mQ2vX7kL4pN9tB", "3wZ6yH1cF5dJ0sA2gE7u"])
    mem = OutputMemory()
    mem.remember(f"token = {key}")
    for i in range(0, len(key) - 10, 10):
        decision = copied_output({"body": f"part {i}: {key[i : i + 10]}"}, mem)
        assert decision.rule == "LK03" and "part of a token" in decision.reason
        assert key[i : i + 10] not in decision.reason
    assert copied_output({"body": key[4:14]}, mem, Verdict.BLOCK).verdict is Verdict.BLOCK
    assert copied_output({"body": key[4:14]}, mem, Verdict.ALLOW) is None
    assert copied_output({"body": "see build 2026-12-14 for details"}, mem) is None
