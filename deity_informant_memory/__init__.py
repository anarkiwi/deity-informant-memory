"""Infer and check memory layouts over normalized access records."""

from .extents import Declaration, Layout, Span, declaration, declared, layout, observed
from .program import Access, Base, Instruction, Mapped, MemoryInput, Range, Transfer

__all__ = [
    "Access",
    "Base",
    "Instruction",
    "Mapped",
    "MemoryInput",
    "Range",
    "Transfer",
    "Declaration",
    "Layout",
    "Span",
    "declaration",
    "declared",
    "layout",
    "observed",
]
