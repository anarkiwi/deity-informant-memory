"""The layout of the certified runs: its objects and what each site reaches of them."""

from __future__ import annotations

import collections
from dataclasses import dataclass


from . import records, report, transfers
from .partition import Partition
from .program import Flow


@dataclass
class Overrun:  # pylint: disable=too-many-instance-attributes
    """An access past its object's extent ``[start, end)``: its instruction, kind, base, the
    addresses the runs access past it, and ``reach`` past the last byte its proven index
    reaches."""

    pc: int
    store: bool
    base: int
    past: list
    reach: int
    start: int
    end: int

    def json(self):
        """JSON-ready record."""
        return {
            "pc": self.pc,
            "store": self.store,
            "base": self.base,
            "past": [self.past[0], self.past[-1], len(self.past)],
            "reach": self.reach - 1,
            "extent": [self.start, self.end - 1],
        }


class Layout(Partition):  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """The tables, objects, block operations and overruns of the certified runs ``P``."""

    mapped = ()
    mapped_fetches = frozenset()

    pointers = transfers.pointers
    address_tables = transfers.address_tables
    dispatch = transfers.dispatch
    splits = records.splits
    volatile_entries = report.volatile_entries
    entry_counts = report.entry_counts
    counts = report.counts
    extents = report.extents
    json = report.json

    def __init__(self, P, code):
        super().__init__(P, code)
        self.flow, self.tags, self.tagwhy = Flow(), {}, {}
        self.claims = collections.defaultdict(list)
        self.of_site, self.types = {}, []
        self._build()

    def _build(self):
        """Find the tables and objects, their overruns and record types."""
        for (_, store), st in self.site.items():
            if store:
                self.flow.edge(st["node"], ("F", st["base"]))
            else:
                self.flow.edge(("F", st["base"]), st["node"])
        for src, dest in self.P.links:
            self.flow.edge(src, dest)
        self.flow.types(self.P.tags)
        self.tags, self.tagwhy = self.flow.tags, self.flow.tagwhy
        self._tables()
        self._claims()
        self._objects()
        for o in self.objects:
            o["overruns"] = self._overruns(o)
        self.of_site = {
            k: n
            for n, o in enumerate(self.objects)
            for j in o["tables"]
            for k in self.tables[j].sites
        }
        self.types = records.types(self)

    def _claims(self):
        """``claims`` ``{address: [claim]}``: every access's value class there, but block
        operations'."""
        P = self.P
        for pc, inst in P.insn.items():
            for access in inst.accesses:
                k = pc, access.store
                at = access.addresses
                if k in self.block or all(P.excluded(a) for a in at):
                    continue
                nodes = [self.site[k]["node"]] if k in self.site else access.nodes
                if not nodes:
                    continue
                c = {
                    "pc": pc,
                    "store": access.store,
                    "site": k,
                    "indexed": inst.modulus is not None or inst.indirect is not None,
                    "tags": set().union(*(self.tags.get(n, set()) for n in nodes)),
                    "why": {t: w for n in nodes for t, w in self.tagwhy.get(n, {}).items()},
                }
                for a in at:
                    self.claims[a].append(c)

    def view(self, k, o):
        """``(start, end)`` of the bytes site ``k`` of object ``o`` indexes: the object's, its
        table's end where an index family's domain ends the table first."""
        t = self.tables[self.owner[k]]
        return o["start"], min(o["end"], t.end if t.end is not None else o["end"])

    def kind(self, a):
        """The :data:`report.ENTRIES` kind of byte ``a`` by the run facts: volatile (or the stack
        page), self-modified code (executed and written), a variable (written), unchanging
        code (executed), song data (``song_data``), else unread."""
        P = self.P
        if P.excluded(a):
            return "volatile"
        w, x = a in P.stored, a in P.code
        if w or x:
            return "smc" if w and x else "variable" if w else "code"
        return "data" if a in P.data else "unread"

    def entries(self, o):
        """``[[lo, hi, kind]]`` (``hi`` inclusive): object ``o``'s overrun entries, from its
        end to the furthest byte its read sites' proven ranges reach (:meth:`reach`; a store
        outside it does nothing), in runs of one :data:`report.ENTRIES` kind."""
        ks = [
            k for j in o["tables"] for k in self.tables[j].sites if not k[1] and k not in self.block
        ]
        top = min(max((self.reach(k) for k in ks), default=0), self.P.size)
        out = []
        for a in range(o["end"], top):
            kind_ = self.kind(a)
            if out and out[-1][2] == kind_:
                out[-1][1] = a
            else:
                out.append([a, a, kind_])
        return out

    def _overruns(self, o):
        """The accesses of object ``o``'s tables outside the bytes each indexes."""
        out = []
        for j in o["tables"]:
            t = self.tables[j]
            for k in t.sites:
                start, end = self.view(k, o)
                at = t.at[k] | self.site[k]["wrapped"]
                past = sorted(a for a in at if not start <= a < end)
                if past:
                    b = self.site[k]["base"]
                    reach = max(self.reach(k), past[-1] + 1)
                    out.append(Overrun(k[0], k[1], b, past, reach, start, end))
        o["entries"] = self.entries(o)
        return out

    def overruns(self):
        """Every overrun, by instruction."""
        return sorted(
            (r for o in self.objects for r in o["overruns"]),
            key=lambda r: (r.pc, r.store),
        )

    def extent(self, pc, store):
        """``(start, end, stride, reach, base)`` of the bytes site ``(pc, store)`` indexes
        (:meth:`view`; ``end`` exclusive, ``reach`` past the last byte it may access and at
        least ``end``, :meth:`reach`), None where it is no site of an object."""
        k = (pc, store)
        n = self.of_site.get(k)
        if n is None:
            return None
        o = self.objects[n]
        start, end = self.view(k, o)
        return (
            start,
            end,
            self.tables[self.owner[k]].stride,
            max(end, self.reach(k)),
            self.site[k]["base"],
        )

    def patched(self, pc):
        """Whether a store of the runs may write an operand byte of the instruction at ``pc``."""
        n = self.P.insn[pc].length if pc in self.P.insn else 1
        return any((pc + k) % self.P.size in self.P.stored for k in range(1, n))
