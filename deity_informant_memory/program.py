"""Frozen inputs and lookup indices for a single resolved address space."""

from __future__ import annotations

import collections
from itertools import pairwise
from math import gcd
from typing import Literal

import msgspec
from deity_informant_ir import Site, Span


class Record(msgspec.Struct, frozen=True, forbid_unknown_fields=True):
    """The layout boundary contains no architecture callbacks."""


class Access(Record):
    slot: int
    store: bool
    addresses: tuple[int, ...]
    nodes: tuple[int, ...] = ()
    data: bool = True


class Transfer(Record):
    """Operands in encoding order, with targets by byte for relative transfers."""

    operands: tuple[int, ...]
    targets: tuple[int, ...] = ()
    byteorder: Literal["big", "little"] = "little"


class Instruction(Record):
    site: Site
    length: int
    accesses: tuple[Access, ...] = ()
    modulus: int | None = None
    indirect: Literal["pre", "post"] | None = None
    definitions: tuple[int, ...] = ()
    cyclic: bool = False
    sources: tuple[int, ...] = ()
    immediate: int | None = None
    transfer: Transfer | None = None


class Base(Record):
    """The observed (base, index) pairs for one slot, and its flow node."""

    pc: int
    store: bool
    slot: int
    pairs: tuple[tuple[int, int], ...]
    node: int


class Range(Record):
    values: tuple[int, ...]
    why: tuple[str, ...] = ()

    @property
    def stride(self):
        return gcd(*(b - a for a, b in pairwise(self.values))) or 1

    def json(self):
        lo, hi = (self.values[0], self.values[-1]) if self.values else (None, None)
        return {
            "lo": lo,
            "hi": hi,
            "count": len(self.values),
            "stride": self.stride,
            "why": list(self.why),
        }


class Mapped(Record):
    bank: int
    pc: int
    store: bool
    slot: int
    base: int
    region: str
    address: int
    index: int


class MemoryInput(Record):
    """Instruction and access facts for a flat projection, with mapped runs separate."""

    size: int
    index_count: int
    instructions: tuple[Instruction, ...]
    bases: tuple[Base, ...] = ()
    accesses: tuple[tuple[int, bool, tuple[int, ...]], ...] = ()
    stored: tuple[int, ...] = ()
    code: tuple[int, ...] = ()
    fixed: tuple[int, ...] = ()
    data: tuple[int, ...] = ()
    pointers: tuple[int, ...] = ()
    volatile: tuple[Span, ...] = ()
    reserved: tuple[tuple[Span, str], ...] = ()
    links: tuple[tuple[int, int], ...] = ()
    tags: tuple[tuple[int, str, int], ...] = ()
    copies: tuple[tuple[int, ...], ...] = ()
    loops: tuple[tuple[int, bool], ...] = ()
    indices: tuple[tuple[int, Range], ...] = ()
    mapped: tuple[Mapped, ...] = ()
    mapped_fetches: tuple[int, ...] = ()
    images: tuple[bytes, ...] = ()


class Program:
    """Lookup indices shared by the partitioner and reports."""

    def __init__(self, source: MemoryInput):
        self.size, self.index_count = source.size, source.index_count
        if min(self.size, self.index_count) <= 0:
            raise ValueError("nonpositive domain")
        self.insn = {inst.site.pc.offset: inst for inst in source.instructions}
        if len(self.insn) != len(source.instructions):
            raise ValueError("one projected instruction required per address")
        self.width = max((i.length for i in source.instructions), default=0)
        self.slots = {}
        for pc, inst in self.insn.items():
            if not 0 <= pc < self.size or not 1 <= inst.length <= self.size:
                raise ValueError("instruction outside memory")
            if inst.modulus is not None and not self.index_count <= inst.modulus <= self.size:
                raise ValueError("invalid wrapping modulus")
            if inst.transfer and (
                not inst.transfer.operands
                or inst.transfer.targets
                and (len(inst.transfer.targets) != 256 or len(inst.transfer.operands) != 1)
            ):
                raise ValueError("invalid transfer operands")
            for a in inst.accesses:
                if any(x < 0 or x >= self.size for x in a.addresses):
                    raise ValueError("slot outside memory")
            if inst.transfer and any(x < 0 or x >= self.size for x in inst.transfer.operands):
                raise ValueError("transfer outside memory")
            self.slots[pc] = [(a.slot, a.store, a.addresses) for a in inst.accesses]
        self.bases = {}
        self.nodes = {}
        for b in source.bases:
            key = b.pc, b.store, b.slot
            if key in self.bases or not b.pairs:
                raise ValueError("duplicate or empty indexed slot")
            if b.pc in self.insn and (mod := self.insn[b.pc].modulus) is not None:
                if any(not 0 <= a < mod or not 0 <= x < self.index_count for a, x in b.pairs):
                    raise ValueError("indexed slot outside domain")
            self.bases[key] = b.pairs
            self.nodes[key] = b.node
        self.access_map = {(pc, w): at for pc, w, at in source.accesses}
        self.stored, self.code, self.fixed, self.data, self.pointers = map(
            set,
            (source.stored, source.code, source.fixed, source.data, source.pointers),
        )
        self.volatile = tuple((s.start.offset, s.start.offset + s.length) for s in source.volatile)
        self.reserved = tuple(
            (s.start.offset, s.start.offset + s.length, why) for s, why in source.reserved
        )
        if any(not 0 <= lo < hi <= self.size for lo, hi, *_ in (*self.volatile, *self.reserved)):
            raise ValueError("excluded region outside memory")
        for addresses in (
            self.stored,
            self.code,
            self.fixed,
            self.data,
            self.pointers,
            *self.access_map.values(),
        ):
            if addresses and (min(addresses) < 0 or max(addresses) >= self.size):
                raise ValueError("access outside memory")
        self.loops = frozenset(source.loops)
        self.indices = dict(source.indices)
        for r in self.indices.values():
            if r.values and (
                r.values[0] < 0
                or r.values[-1] >= self.index_count
                or any(a >= b for a, b in pairwise(r.values))
            ):
                raise ValueError("expected ascending indices within domain")
        self.links = source.links
        self.tags = collections.defaultdict(dict)
        for node, tag, pc in source.tags:
            self.tags[node][tag] = pc
        self.place = {pc: n for n, group in enumerate(source.copies) for pc in group}
        self.memories = source.images
        if any(len(m) != self.size for m in self.memories):
            raise ValueError("image size mismatch")

    def index_defs(self, pc):
        return frozenset(self.insn[pc].definitions)

    def device(self, a):
        return any(lo <= a < hi for lo, hi in self.volatile)

    def excluded(self, a):
        return self.device(a) or any(lo <= a < hi for lo, hi, _ in self.reserved)

    def copies(self, keys):
        sig = collections.defaultdict(list)
        for k in keys:
            if k[0] in self.place:
                sig[self.place[k[0]], k[1]].append(k)
        return {k: ks for ks in sig.values() if len(ks) > 1 for k in ks}


class UnionFind:
    """Disjoint sets with path halving and deterministic first-root merges."""

    def __init__(self):
        self.parent = {}

    def find(self, v):
        p = self.parent
        while v in p:
            p[v] = p.get(p[v], p[v])
            v = p[v]
        return v

    def union(self, a, b):
        x, y = self.find(a), self.find(b)
        if x != y:
            self.parent[y] = x
        return True


#: The kinds of the sink tags that are no device register: address bytes, index, code.
KINDS = {
    "alo": "lo",
    "ahi": "hi",
    "index": "index",
    "opcode": "opcode",
    "branch": "branch",
}


def kind(tag):
    """The kind of sink ``tag``: an address byte, index or code tag's own, a device register's
    by its name's word half (``_LO``, ``_HI``), else a control value."""
    if tag in KINDS:
        return KINDS[tag]
    return "lo" if tag.endswith("_LO") else "hi" if tag.endswith("_HI") else "ctl"


def label(pc, store):
    """An access's name: R or W and its instruction."""
    return f"{'W' if store else 'R'}${pc:04X}"


class Flow:
    """Directed value flow between nodes; a node's type is the set of sink tags reachable from
    it (:meth:`types`), each with one instruction tagging it."""

    def __init__(self):
        self.succ = collections.defaultdict(set)
        self.tags, self.tagwhy = {}, {}

    def edge(self, a, b):
        """Value flows from ``a`` to ``b``."""
        if a != b:
            self.succ[a].add(b)

    def types(self, tagged):
        """Propagate each sink tag backward, keeping its least instruction.

        Process sources in increasing witness order. A previously reached node
        already has the best witness for this tag, including on cycles, so each
        incoming edge is traversed at most once per tag.
        """
        pred = collections.defaultdict(list)
        for src, targets in self.succ.items():
            for dest in targets:
                pred[dest].append(src)
        tags = {}
        seeds = [(pc, tag, node) for node, row in tagged.items() for tag, pc in row.items()]
        for pc, tag, node in sorted(seeds, key=lambda seed: seed[0]):
            pending = [node]
            while pending:
                current = pending.pop()
                row = tags.setdefault(current, {})
                if tag not in row:
                    row[tag] = pc
                    pending.extend(pred.get(current, ()))
        pending = [node for node, row in tagged.items() if not row]
        while pending:
            current = pending.pop()
            if current not in tags:
                tags[current] = {}
                pending.extend(pred.get(current, ()))
        self.tagwhy = tags
        self.tags = {n: set(ts) for n, ts in tags.items()}
