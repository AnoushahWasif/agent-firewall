"""A decoder-only transformer (the GPT shape), written out by hand.

Kept deliberately plain: attention is computed step by step instead of with PyTorch's fused
function, so each part of the maths is visible.
"""

import math
from dataclasses import dataclass

import torch
from torch import nn
from torch.nn import functional as F


@dataclass(frozen=True)
class Config:
    vocab_size: int = 512
    block_size: int = 128  # the longest context the model can see
    n_layer: int = 4
    n_head: int = 4
    n_embd: int = 128
    dropout: float = 0.1

    def __post_init__(self):
        if self.n_embd % self.n_head:
            raise ValueError("n_embd must divide evenly between the heads")


class CausalSelfAttention(nn.Module):
    """Every position looks back at the positions before it (never ahead) and takes a weighted
    mix of what it finds there. Several heads do this in parallel, each with its own idea of
    what to look for, and their results are joined."""

    def __init__(self, config: Config):
        super().__init__()
        self.n_head = config.n_head
        self.qkv = nn.Linear(config.n_embd, 3 * config.n_embd)
        self.out = nn.Linear(config.n_embd, config.n_embd)
        self.dropout = nn.Dropout(config.dropout)
        # Set to True to keep the last attention weights, for plotting. Off while training.
        self.keep_weights = False
        self.last_weights: torch.Tensor | None = None
        # mask[i, j] is True where position i may look at position j: only j <= i.
        mask = torch.tril(torch.ones(config.block_size, config.block_size, dtype=torch.bool))
        self.register_buffer("mask", mask, persistent=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        batch, length, width = x.shape
        head = width // self.n_head
        q, k, v = self.qkv(x).split(width, dim=2)
        # (batch, length, width) -> (batch, heads, length, head size)
        q, k, v = (t.view(batch, length, self.n_head, head).transpose(1, 2) for t in (q, k, v))
        scores = q @ k.transpose(-2, -1) / math.sqrt(head)  # how well each query fits each key
        scores = scores.masked_fill(~self.mask[:length, :length], float("-inf"))  # no peeking
        weights = F.softmax(scores, dim=-1)
        if self.keep_weights:
            self.last_weights = weights.detach()
        weights = self.dropout(weights)
        mixed = weights @ v
        return self.out(mixed.transpose(1, 2).reshape(batch, length, width))


class MLP(nn.Module):
    """After attention mixes positions, each position is processed on its own: widen 4x,
    a GELU non-linearity, narrow back."""

    def __init__(self, config: Config):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(config.n_embd, 4 * config.n_embd),
            nn.GELU(),
            nn.Linear(4 * config.n_embd, config.n_embd),
            nn.Dropout(config.dropout),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


class Block(nn.Module):
    """Attention then MLP, each added back onto its input (a residual), each with layer norm
    before it ("pre-norm", as GPT-2 does), which keeps deep stacks trainable."""

    def __init__(self, config: Config):
        super().__init__()
        self.norm1 = nn.LayerNorm(config.n_embd)
        self.attention = CausalSelfAttention(config)
        self.norm2 = nn.LayerNorm(config.n_embd)
        self.mlp = MLP(config)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = x + self.attention(self.norm1(x))
        return x + self.mlp(self.norm2(x))


class GPT(nn.Module):
    def __init__(self, config: Config):
        super().__init__()
        self.config = config
        self.tokens = nn.Embedding(config.vocab_size, config.n_embd)
        self.positions = nn.Embedding(config.block_size, config.n_embd)
        self.dropout = nn.Dropout(config.dropout)
        self.blocks = nn.ModuleList(Block(config) for _ in range(config.n_layer))
        self.norm = nn.LayerNorm(config.n_embd)
        self.head = nn.Linear(config.n_embd, config.vocab_size, bias=False)
        # The output layer shares its weights with the token embedding ("weight tying"): fewer
        # parameters, and reading and writing a token use the same vectors.
        self.head.weight = self.tokens.weight
        self.apply(self._init)

    @staticmethod
    def _init(module: nn.Module) -> None:
        if isinstance(module, nn.Linear | nn.Embedding):
            nn.init.normal_(module.weight, mean=0.0, std=0.02)
        if isinstance(module, nn.Linear) and module.bias is not None:
            nn.init.zeros_(module.bias)

    def parameters_count(self) -> int:
        return sum(p.numel() for p in self.parameters())

    def forward(
        self, ids: torch.Tensor, targets: torch.Tensor | None = None
    ) -> tuple[torch.Tensor, torch.Tensor | None]:
        """Logits for the next token at every position, and the loss if targets are given."""
        length = ids.shape[1]
        if length > self.config.block_size:
            raise ValueError(f"at most {self.config.block_size} tokens fit in the context")
        where = torch.arange(length, device=ids.device)
        x = self.dropout(self.tokens(ids) + self.positions(where))
        for block in self.blocks:
            x = block(x)
        logits = self.head(self.norm(x))
        if targets is None:
            return logits, None
        # reshape, not view: a sliced target such as ids[:, 1:] is not contiguous in memory.
        loss = F.cross_entropy(logits.reshape(-1, logits.shape[-1]), targets.reshape(-1))
        return logits, loss

    @torch.no_grad()
    def generate(
        self, ids: torch.Tensor, new_tokens: int, temperature: float = 1.0, top_k: int | None = None
    ) -> torch.Tensor:
        """Append `new_tokens` tokens, one at a time, each sampled from the model's prediction."""
        if temperature <= 0:
            raise ValueError("temperature must be above 0")
        for _ in range(new_tokens):
            context = ids[:, -self.config.block_size :]  # only the last block_size tokens fit
            logits, _ = self(context)
            logits = logits[:, -1, :] / temperature
            if top_k is not None:
                cutoff = torch.topk(logits, min(top_k, logits.shape[-1])).values[:, -1:]
                logits = logits.masked_fill(logits < cutoff, float("-inf"))
            next_id = torch.multinomial(F.softmax(logits, dim=-1), num_samples=1)
            ids = torch.cat([ids, next_id], dim=1)
        return ids
