import pytest
import torch
from tinygpt.model import CausalSelfAttention, Config

CONFIG = Config(vocab_size=64, block_size=16, n_layer=1, n_head=4, n_embd=32, dropout=0.0)


@pytest.fixture
def attention():
    torch.manual_seed(0)
    return CausalSelfAttention(CONFIG).eval()


def test_shape_is_kept(attention):
    x = torch.randn(2, 10, 32)
    assert attention(x).shape == (2, 10, 32)


def test_a_position_never_sees_later_ones(attention):
    x = torch.randn(1, 12, 32)
    changed = x.clone()
    changed[0, 7:] = torch.randn(5, 32)  # change only positions 7 onwards
    before, after = attention(x), attention(changed)
    assert torch.allclose(before[0, :7], after[0, :7], atol=1e-6)
    assert not torch.allclose(before[0, 7:], after[0, 7:])


def test_the_first_position_only_sees_itself(attention):
    x = torch.randn(1, 5, 32)
    alone = attention(x[:, :1])
    assert torch.allclose(attention(x)[0, 0], alone[0, 0], atol=1e-6)


def test_heads_must_divide_the_width():
    with pytest.raises(ValueError):
        Config(n_head=3, n_embd=32)
