import re

import pytest

from agent_firewall.guard.model import MODELS, WeightsMismatch, download, sha256_of


@pytest.mark.parametrize("name", sorted(MODELS))
def test_every_model_is_pinned_to_a_commit_and_a_weights_hash(name):
    pinned = MODELS[name]
    assert re.fullmatch(r"[0-9a-f]{40}", pinned.revision)
    assert re.fullmatch(r"[0-9a-f]{64}", pinned.weights_sha256)
    assert pinned.dtype in ("float32", "bfloat16")


def fake_hub(monkeypatch, folder, calls):
    hub = pytest.importorskip("huggingface_hub")

    def snapshot_download(repo, revision, allow_patterns):
        calls.append((repo, revision, allow_patterns))
        return str(folder)

    monkeypatch.setattr(hub, "snapshot_download", snapshot_download)


def test_weights_that_dont_match_their_hash_are_refused(monkeypatch, tmp_path):
    (tmp_path / "model.safetensors").write_bytes(b"not the pinned weights")
    calls = []
    fake_hub(monkeypatch, tmp_path, calls)
    with pytest.raises(WeightsMismatch):
        download("smollm2-135m")
    (repo, revision, patterns) = calls[0]
    assert revision == MODELS["smollm2-135m"].revision
    assert not any(p.endswith((".bin", ".pt", ".pkl")) or p == "*" for p in patterns)


def test_matching_weights_are_returned(monkeypatch, tmp_path):
    weights = tmp_path / "model.safetensors"
    weights.write_bytes(b"pretend weights")
    fake_hub(monkeypatch, tmp_path, [])
    monkeypatch.setitem(
        MODELS,
        "test",
        MODELS["smollm2-135m"].__class__("r/m", "0" * 40, sha256_of(weights), "float32"),
    )
    assert download("test") == tmp_path
