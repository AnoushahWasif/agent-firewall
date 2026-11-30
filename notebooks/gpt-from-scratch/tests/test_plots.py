import torch
from tinygpt.model import GPT, Config
from tinygpt.plots import attention_map, loss_curve
from tinygpt.tokenizer import Tokenizer


def test_loss_curve_is_written(tmp_path):
    run = {
        "history": [
            {"step": 0, "train_loss": 5.0, "val_loss": 5.1},
            {"step": 10, "train_loss": 3.0, "val_loss": 3.4},
        ]
    }
    loss_curve(run, tmp_path / "loss.png")
    assert (tmp_path / "loss.png").stat().st_size > 1000


def test_attention_map_reads_real_causal_weights(tmp_path):
    torch.manual_seed(0)
    tok = Tokenizer.train("Adversaries may dump credentials. " * 20, 270)
    model = GPT(Config(tok.size, 32, 2, 2, 32, 0.0)).eval()
    attention_map(model, tok, "Adversaries may dump credentials.", 1, 0, tmp_path / "a.png")
    weights = model.blocks[1].attention.last_weights[0, 0]
    assert torch.allclose(weights.sum(-1), torch.ones(weights.shape[0]), atol=1e-5)  # rows sum to 1
    assert torch.all(weights.triu(1) == 0)  # nothing above the diagonal: no looking ahead
    assert not model.blocks[1].attention.keep_weights  # switched off again
    assert (tmp_path / "a.png").exists()
