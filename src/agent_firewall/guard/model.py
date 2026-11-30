"""The guard's base model, pinned, and a way to ask it about one item.

Needs the `guard` dependency group (PyTorch and transformers); the firewall itself doesn't.
"""

import hashlib
import time
from dataclasses import dataclass
from pathlib import Path

from agent_firewall.guard.prompt import Reading, messages, read

BASE_MODEL = "Qwen/Qwen2.5-0.5B-Instruct"
REVISION = "7ae557604adf67be50417f59c2c2f167def9a775"  # Apache-2.0
WEIGHTS_SHA256 = "fdf756fa7fcbe7404d5c60e26bff1a0c8b8aa1f72ced49e7dd0210fe288fb7fe"
MAX_NEW_TOKENS = 48
DTYPE = "bfloat16"


class WeightsMismatch(RuntimeError):
    pass


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download() -> Path:
    """The pinned revision's files, checked against the weights' hash before anything loads
    them. Only safetensors is fetched: no pickle, so loading can't run code."""
    from huggingface_hub import snapshot_download

    folder = Path(
        snapshot_download(
            BASE_MODEL,
            revision=REVISION,
            allow_patterns=["*.json", "*.txt", "model.safetensors", "LICENSE"],
        )
    )
    found = sha256_of(folder / "model.safetensors")
    if found != WEIGHTS_SHA256:
        raise WeightsMismatch(f"model.safetensors is {found}, expected {WEIGHTS_SHA256}")
    return folder


@dataclass
class Guard:
    tokenizer: object
    model: object

    @classmethod
    def load(cls, folder: Path) -> "Guard":
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        tokenizer = AutoTokenizer.from_pretrained(folder)
        # bfloat16 halves the memory (about 1 GB for 0.5B parameters); float32 ran out of
        # memory beside other work. Its numbers differ slightly from float32's, so reports
        # record the dtype.
        model = AutoModelForCausalLM.from_pretrained(
            folder, dtype=getattr(torch, DTYPE), use_safetensors=True, low_cpu_mem_usage=True
        ).eval()
        return cls(tokenizer, model)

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
