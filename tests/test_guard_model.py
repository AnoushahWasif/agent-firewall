import re
import sys
import types

import pytest

from agent_firewall.guard.model import (
    MODELS,
    Guard,
    WeightsMismatch,
    download,
    load_base,
    sha256_of,
)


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


def fake_model_libraries(monkeypatch, calls):
    """Stand-ins for torch and transformers: records what loading asks for, downloads nothing."""

    class Recorder:
        @classmethod
        def from_pretrained(cls, *args, **kwargs):
            calls.append((cls.__name__, args, kwargs))
            return types.SimpleNamespace(eval=lambda: "evaluated")

    transformers = types.ModuleType("transformers")
    transformers.AutoModelForCausalLM = type("AutoModelForCausalLM", (Recorder,), {})
    transformers.AutoTokenizer = type("AutoTokenizer", (Recorder,), {})
    torch = types.ModuleType("torch")
    torch.float32, torch.bfloat16 = "f32", "bf16"
    monkeypatch.setitem(sys.modules, "transformers", transformers)
    monkeypatch.setitem(sys.modules, "torch", torch)


@pytest.mark.parametrize(("dtype", "expected"), [("float32", "f32"), ("bfloat16", "bf16")])
def test_the_base_model_loads_safetensors_without_hub_kernels(
    monkeypatch, tmp_path, dtype, expected
):
    calls = []
    fake_model_libraries(monkeypatch, calls)
    load_base(tmp_path, dtype)
    [(name, args, kwargs)] = calls
    assert name == "AutoModelForCausalLM" and args == (tmp_path,)
    assert kwargs["dtype"] == expected
    assert kwargs["use_safetensors"] is True
    assert kwargs["use_kernels"] is False


def test_guard_load_goes_through_the_same_loader(monkeypatch, tmp_path):
    calls = []
    fake_model_libraries(monkeypatch, calls)
    guard = Guard.load(tmp_path, "float32")
    model_calls = [kwargs for name, _, kwargs in calls if name == "AutoModelForCausalLM"]
    assert model_calls == [
        {
            "dtype": "f32",
            "use_safetensors": True,
            "use_kernels": False,
            "low_cpu_mem_usage": True,
        }
    ]
    assert guard.model == "evaluated"
