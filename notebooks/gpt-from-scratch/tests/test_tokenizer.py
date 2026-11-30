import pytest
from tinygpt.tokenizer import Tokenizer, chunks, merge

TEXT = (
    "CVE-2019-10906: the sandbox in Jinja2 before 2.10.1 can be escaped. "
    "CVE-2021-44228: Log4j remote code execution. The sandbox, the sandbox, the sandbox. "
) * 20


def test_merge_replaces_every_occurrence_left_to_right():
    assert merge([1, 2, 1, 2, 2], (1, 2), 9) == [9, 9, 2]
    assert merge([1, 1, 1], (1, 1), 9) == [9, 1]  # non-overlapping, left first


def test_chunks_keep_a_word_with_its_leading_space():
    assert chunks("the  sandbox, 2.10") == [b"the", b"  ", b"sandbox", b",", b" 2", b".", b"10"]


@pytest.fixture(scope="module")
def tok():
    return Tokenizer.train(TEXT, 300)


def test_vocab_size_is_respected(tok):
    assert tok.size == 300


@pytest.mark.parametrize(
    "text",
    [
        "",
        "the sandbox",
        "never seen before: zxqv",
        "Résumé naïve 日本語 🙂",
        "tabs\tand\nnewlines  ",
    ],
)
def test_any_text_round_trips(tok, text):
    assert tok.decode(tok.encode(text)) == text


def test_training_text_compresses(tok):
    assert len(tok.encode(TEXT)) < 0.5 * len(TEXT.encode())


def test_common_words_become_single_tokens(tok):
    assert len(tok.encode(" sandbox")) == 1


def test_training_is_deterministic():
    assert Tokenizer.train(TEXT, 280).merges == Tokenizer.train(TEXT, 280).merges


def test_training_stops_when_nothing_is_left_to_merge():
    assert Tokenizer.train("a b", 1000).size < 1000


def test_save_and_load(tok, tmp_path):
    tok.save(tmp_path / "tok.json")
    again = Tokenizer.load(tmp_path / "tok.json")
    assert again.encode(TEXT) == tok.encode(TEXT)


def test_a_tampered_tokenizer_file_is_refused(tmp_path):
    (tmp_path / "bad.json").write_text('{"format": "tinygpt-bpe-v1", "merges": [[300, 1]]}')
    with pytest.raises(ValueError):
        Tokenizer.load(tmp_path / "bad.json")
    (tmp_path / "other.json").write_text('{"merges": []}')
    with pytest.raises(ValueError):
        Tokenizer.load(tmp_path / "other.json")


def test_too_small_a_vocabulary_is_refused():
    with pytest.raises(ValueError):
        Tokenizer.train("x", 100)
