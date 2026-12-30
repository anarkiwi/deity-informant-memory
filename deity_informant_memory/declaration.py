"""Tables given from outside (docs/extents.md, *Declared tables*)."""

from __future__ import annotations

import collections
from dataclasses import dataclass, field

from .layout import Layout
from .partition import PROOFS, Table
from .program import label


@dataclass(frozen=True)
class Span:
    """A declared table or view: ``[start, end)`` of ``stride``-byte records, its fields
    ``((offset, name), ...)`` and its views (spans inside it, each its own extent)."""

    start: int
    end: int
    stride: int = 1
    name: str | None = None
    fields: tuple = ()
    views: tuple = ()

    @classmethod
    def from_json(cls, d, stride=None):
        """The span of JSON record ``d``; ``stride`` the default (a view's: its table's)."""
        s = cls(
            start=int(d["start"]),
            end=int(d["end"]),
            stride=int(d.get("stride", stride or 1)),
            name=d.get("name"),
            fields=tuple((int(f["offset"]), f.get("name")) for f in d.get("fields", ())),
        )
        if not 0 <= s.start < s.end or s.stride < 1:
            raise ValueError(f"declared table {d}: needs 0 <= start < end, stride >= 1")
        views = tuple(cls.from_json(v, s.stride) for v in d.get("views", ()))
        for v in views:
            if not s.start <= v.start < v.end <= s.end:
                raise ValueError(f"view ${v.start:04X}..${v.end - 1:04X} outside its table")
        return cls(**{**vars(s), "views": views})

    def json(self):
        """JSON-ready record."""
        out = {"start": self.start, "end": self.end, "stride": self.stride}
        if self.name is not None:
            out["name"] = self.name
        if self.fields:
            out["fields"] = [{"offset": o, "name": n} for o, n in self.fields]
        if self.views:
            out["views"] = [v.json() for v in self.views]
        return out


@dataclass
class Declaration:
    """An externally given table layout: ``tables`` (:class:`Span`), ``blocks`` ``[(start,
    end)]`` (a site inside one but in no one table is a block operation), and ``overruns`` ``{(pc,
    store): table start}`` the sites declared to overrun that table (None: none declared).
    """

    tables: list
    blocks: list = field(default_factory=list)
    overruns: dict | None = None

    @classmethod
    def from_json(cls, d):
        """The declaration of its JSON form (docs/extents.md, *Declared tables*)."""
        over = d.get("overruns")
        return cls(
            tables=sorted((Span.from_json(t) for t in d.get("tables", ())), key=lambda t: t.start),
            blocks=sorted((int(b["start"]), int(b["end"])) for b in d.get("blocks", ())),
            overruns=(
                None
                if over is None
                else {(int(r["pc"]), bool(r["store"])): int(r["table"]) for r in over}
            ),
        )

    def json(self):
        """The JSON form."""
        out = {
            "tables": [t.json() for t in self.tables],
            "blocks": [{"start": a, "end": b} for a, b in self.blocks],
        }
        if self.overruns is not None:
            out["overruns"] = [
                {"pc": pc, "store": store, "table": t}
                for (pc, store), t in sorted(self.overruns.items())
            ]
        return out

    def spans(self):
        """Every table and view, tables first by start."""
        return [*self.tables, *(v for t in self.tables for v in t.views)]


def declaration(lay):
    """The :class:`Declaration` of layout ``lay``: each object a table of its first table's
    stride, its overrunning sites declared, its block operations' ranges blocks."""
    blocks = sorted(
        {
            (s["base"] + min(s["ix"]), s["base"] + max(s["ix"]) + 1)
            for s in (lay.site[k] for k in lay.block)
        }
    )
    return Declaration(
        tables=[Span(o["start"], o["end"], lay.tables[o["tables"][0]].stride) for o in lay.objects],
        blocks=blocks,
        overruns={(r.pc, r.store): r.start for r in lay.overruns()},
    )


class Declared(Layout):
    """The :class:`Layout` of the certified runs ``P`` over the declared tables ``decl``
    (:class:`Declaration`): each site in the table holding its lowest access (else its base),
    in the narrowest view of it holding its base (else that access); its accesses past the
    table's end its overruns; ``diagnostics`` the sites and declarations the facts contradict.
    """

    def __init__(self, P, decl, code):
        if any(not 0 <= s.start < s.end <= P.size or s.stride < 1 for s in decl.spans()):
            raise ValueError("invalid declared span")
        self.decl, self.homes, self.diagnostics = decl, [], []
        super().__init__(P, code)

    def _build(self):
        """Place each site in its declared table and check the declaration against the facts."""
        self.block = {k for k in self.site if self._sweeps(self.addresses(k))}
        homes = collections.defaultdict(list)
        for k in sorted(self.site):
            if k not in self.block:
                home = self._home(k)
                if home is not None:
                    homes[home].append(k)
        self.homes = sorted(homes, key=lambda s: (s.start, -s.end))
        for s in self.homes:
            ks = homes[s]
            at = {k: set(self.addresses(k)) for k in ks}
            self.tables.append(
                Table(
                    base=s.start,
                    stride=s.stride,
                    sites=ks,
                    at=at,
                    fields=[o for o, _ in s.fields],
                    start=s.start,
                    reach=max(max(a) for a in at.values()) + 1,
                    end=s.end,
                    proof={
                        "kind": "declared",
                        "at": s.end,
                        "detail": f"declared {s.name or 'table'} ${s.start:04X}..${s.end - 1:04X}",
                    },
                )
            )
        self._order()
        for j, t in enumerate(self.tables):
            o = {"start": t.start, "end": t.end, "tables": [j], "reach": t.reach}
            o |= {"proof": t.proof, "begin": None, "joined": []}
            o |= {"least": min(t.reach, t.end), "most": t.end}
            o["overruns"] = self._overruns(o)
            self.objects.append(o)
        self.of_site = {k: j for j, t in enumerate(self.tables) for k in t.sites}
        self._declared_overruns()

    def addresses(self, k):
        """The sorted addresses site ``k`` accesses."""
        s = self.site[k]
        return sorted(s["base"] + x for x in s["ix"])

    def _sweeps(self, at):
        """Whether accesses ``at`` lie in a declared block and in no one declared table."""
        return any(a <= at[0] and at[-1] < b for a, b in self.decl.blocks) and not any(
            t.start <= at[0] and at[-1] < t.end for t in self.decl.tables
        )

    def _diagnose(self, kind_, k, detail):
        self.diagnostics.append({"kind": kind_, "site": label(*k), "detail": detail})

    def _span_at(self, a):
        """The declared table holding address ``a``, None if none."""
        return next((t for t in self.decl.tables if t.start <= a < t.end), None)

    def _home(self, k):
        """The declared table or view site ``k`` indexes, None (a diagnostic) where none
        holds it: a declared overrun's table where the site's accesses start in it and pass
        its end."""
        at, base = self.addresses(k), self.site[k]["base"]
        want = None if self.decl.overruns is None else self.decl.overruns.get(k)
        got = [s for s in self.decl.spans() if s.start == want]
        if got and got[0].start <= at[0] < got[0].end <= at[-1]:
            return got[0]
        table = self._span_at(at[0]) or self._span_at(base)
        if table is None:
            self._diagnose(
                "unplaced",
                k,
                f"base ${base:04X} and ${at[0]:04X} lie in no declared table",
            )
            return None
        p = base if table.start <= base < table.end else at[0]
        held = [v for v in table.views if v.start <= p < v.end]
        return min(held, key=lambda v: v.end - v.start, default=table)

    def _declared_overruns(self):
        """Diagnose each declared overrun the facts contradict (no site, a block operation,
        no access past its table) and, where overruns are declared, each undeclared one.
        """
        if self.decl.overruns is None:
            return
        over = {(r.pc, r.store): r for r in self.overruns()}
        for k, t in sorted(self.decl.overruns.items()):
            if k not in self.site:
                why = "no indexed site of the run facts"
            elif k in self.block:
                why = "a block operation"
            elif all(s.start != t for s in self.decl.spans()):
                why = f"declared table ${t:04X} is no table"
            elif k not in over:
                why = f"no access past its table (declared ${t:04X})"
            elif over[k].start != t:
                why = f"overruns ${over[k].start:04X}, not the declared ${t:04X}"
            else:
                continue
            self._diagnose("contradicted", k, why)
        for k in sorted(set(over) - set(self.decl.overruns)):
            r = over[k]
            self._diagnose("undeclared", k, f"accesses past ${r.start:04X}..${r.end - 1:04X}")

    def counts(self):
        """``{proof kind: objects}`` (all ``declared``), with ``overruns``, ``blocks`` and
        ``diagnostics``."""
        return (
            {
                **dict.fromkeys(PROOFS, 0),
                "declared": len(self.objects),
                "overruns": len(self.overruns()),
                "blocks": len(self.block),
                "disagreements": 0,
                "diagnostics": len(self.diagnostics),
            }
            | self.entry_counts()
            | self.range_counts()
        )

    def json(self):
        """:meth:`Layout.json` with each object's name and the ``diagnostics``."""
        out = super().json()
        for o, s in zip(out["objects"], self.homes):
            if s.name is not None:
                o["name"] = s.name
        out["diagnostics"] = self.diagnostics
        return out
