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
        weights = self.dropout(F.softmax(scores, dim=-1))
        mixed = weights @ v
        return self.out(mixed.transpose(1, 2).reshape(batch, length, width))
