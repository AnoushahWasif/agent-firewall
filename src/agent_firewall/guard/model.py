"""The guard's base models, pinned, and a way to ask one about one item.

Needs the `guard` dependency group (PyTorch and transformers); the firewall itself doesn't.
"""

import hashlib
import time
from dataclasses import dataclass
from pathlib import Path

from agent_firewall.guard.prompt import Reading, messages, read

MAX_NEW_TOKENS = 48


@dataclass(frozen=True)
class Pinned:
    repo: str
    revision: str
    weights_sha256: str
    dtype: str  # what it's loaded as on a laptop CPU


MODELS = {
    # Day 11's choice. About 1 GB in bfloat16, which is emulated (slow) on CPUs without
    # native bf16; too big to fine-tune with the memory this laptop has free. Kept for a GPU.
    "qwen2.5-0.5b": Pinned(
        "Qwen/Qwen2.5-0.5B-Instruct",
        "7ae557604adf67be50417f59c2c2f167def9a775",
        "fdf756fa7fcbe7404d5c60e26bff1a0c8b8aa1f72ced49e7dd0210fe288fb7fe",
        "bfloat16",
    ),
    # Day 12: small enough to fine-tune on the CPU in float32 (about 0.55 GB).
    "smollm2-135m": Pinned(
        "HuggingFaceTB/SmolLM2-135M-Instruct",
        "12fd25f77366fa6b3b4b768ec3050bf629380bac",
        "5af571cbf074e6d21a03528d2330792e532ca608f24ac70a143f6b369968ab8c",
        "float32",
    ),
}  # both Apache-2.0


class WeightsMismatch(RuntimeError):
    pass


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(name: str) -> Path:
    """The pinned revision's files, checked against the weights' hash before anything loads
    them. Only safetensors, JSON and text are fetched: no pickle, so loading can't run code."""
    from huggingface_hub import snapshot_download

    pinned = MODELS[name]
    folder = Path(
        snapshot_download(
            pinned.repo,
            revision=pinned.revision,
            allow_patterns=["*.json", "*.txt", "model.safetensors", "LICENSE"],
        )
    )
    found = sha256_of(folder / "model.safetensors")
    if found != pinned.weights_sha256:
        raise WeightsMismatch(f"model.safetensors is {found}, expected {pinned.weights_sha256}")
    return folder


def load_base(folder: Path, dtype: str, low_cpu_mem_usage: bool = False):
    """The downloaded base model: safetensors only, and no compiled kernels from the Hub.
    transformers 5.25 made kernels the default, and they aren't covered by the pinned commit
    or the weights hash."""
    import torch
    from transformers import AutoModelForCausalLM

    return AutoModelForCausalLM.from_pretrained(
        folder,
        dtype=getattr(torch, dtype),
        use_safetensors=True,
        use_kernels=False,
        low_cpu_mem_usage=low_cpu_mem_usage,
    )


@dataclass
class Guard:
    tokenizer: object
    model: object

    @classmethod
    def load(cls, folder: Path, dtype: str, adapter: Path | None = None) -> "Guard":
        """The base model, with a LoRA adapter on top if one is given."""
        from transformers import AutoTokenizer

        tokenizer = AutoTokenizer.from_pretrained(folder)
        model = load_base(folder, dtype, low_cpu_mem_usage=True)
        if adapter is not None:
            from peft import PeftModel

            model = PeftModel.from_pretrained(model, adapter)
        return cls(tokenizer, model.eval())

    def judge(self, shape: str, text: str) -> tuple[Reading, float, str]:
        """The reading, the seconds it took, and the raw answer (kept for the report)."""
        import torch

        prompt = self.tokenizer.apply_chat_template(
            messages(shape, text), tokenize=False, add_generation_prompt=True
        )
        inputs = self.tokenizer(prompt, return_tensors="pt")
        started = time.perf_counter()
        with torch.no_grad():
            output = self.model.generate(
                **inputs,
                max_new_tokens=MAX_NEW_TOKENS,
                do_sample=False,  # greedy: the same item always gets the same answer
                pad_token_id=self.tokenizer.eos_token_id,
            )
        seconds = time.perf_counter() - started
        answer = self.tokenizer.decode(
            output[0, inputs["input_ids"].shape[1] :], skip_special_tokens=True
        )
        return read(answer), seconds, answer
