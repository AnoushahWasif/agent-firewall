import pytest
import torch
from tinygpt.model import GPT, Config

CONFIG = Config(vocab_size=64, block_size=16, n_layer=2, n_head=4, n_embd=32, dropout=0.0)


@pytest.fixture
def model():
    torch.manual_seed(0)
    return GPT(CONFIG)


def test_logits_and_loss_shapes(model):
    ids = torch.randint(0, 64, (3, 10))
    logits, loss = model(ids, targets=ids)
    assert logits.shape == (3, 10, 64) and loss.shape == ()
    assert model(ids)[1] is None


def test_an_untrained_model_guesses_uniformly(model):
    ids = torch.randint(0, 64, (8, 16))
    targets = torch.randint(0, 64, (8, 16))  # independent of the input
    _, loss = model(ids, targets=targets)
    # Uniform over 64 tokens is ln(64) = 4.16; small random weights start close to it. (With the
    # input itself as target, tied weights give the untrained model a head start: 3.83.)
    assert abs(loss.item() - torch.log(torch.tensor(64.0)).item()) < 0.3


def test_the_whole_model_is_causal(model):
    model.eval()
    ids = torch.randint(0, 64, (1, 12))
    changed = ids.clone()
    changed[0, 6:] = (changed[0, 6:] + 1) % 64
    assert torch.allclose(model(ids)[0][0, :6], model(changed)[0][0, :6], atol=1e-5)


def test_output_layer_shares_the_token_embedding(model):
    assert model.head.weight is model.tokens.weight


def test_loss_falls_when_learning_one_batch(model):
    torch.manual_seed(1)
    ids = torch.randint(0, 64, (4, 16))
    optimiser = torch.optim.AdamW(model.parameters(), lr=3e-3)
    first = None
    for _ in range(60):
        _, loss = model(ids[:, :-1], targets=ids[:, 1:])
        first = first if first is not None else loss.item()
        optimiser.zero_grad()
        loss.backward()
        optimiser.step()
    assert loss.item() < 0.3 * first  # it can memorise a tiny batch


def test_generate_adds_tokens_and_respects_the_context(model):
    out = model.generate(torch.zeros(1, 3, dtype=torch.long), new_tokens=20, top_k=5)
    assert out.shape == (1, 23) and int(out.max()) < 64


def test_too_long_a_context_is_refused(model):
    with pytest.raises(ValueError):
        model(torch.zeros(1, 17, dtype=torch.long))


def test_temperature_must_be_positive(model):
    with pytest.raises(ValueError):
        model.generate(torch.zeros(1, 1, dtype=torch.long), 1, temperature=0)
