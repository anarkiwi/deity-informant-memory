"""Where each table starts and ends and which are one object (docs/extents.md, *Ends*)."""

from __future__ import annotations

import collections
from bisect import bisect_left, insort
from dataclasses import dataclass
from typing import TypedDict


from .program import UnionFind, label
from .sites import Sites

#: The proof kinds of an extent's end, in report order: the next table's start or a pointer's
#: base, an index family's domain, the code's index ranges, the value flow, an executed byte,
#: another table's stored byte, a volatile byte.
PROOFS = (
    "anchor",
    "parallel",
    "range",
    "flow",
    "executed",
    "written",
    "volatile",
    "none",
)
#: The proof kinds an end takes from the indexes of its own sites.
SITE_ENDS = ("range", "flow")
#: The proof kinds of an extent's start: the lowest base, the code's least index above it, past
#: executed bytes, past the bytes a lower table claims.
BEGINS = ("base", "range", "executed", "claimed")


def gcd_stride(ixs):
    """The gcd of the gaps between index values ``ixs`` (1 for one value)."""
    ixs, g = sorted(ixs), 0
    for a, b in zip(ixs, ixs[1:]):
        x, y = g, b - a
        while y:
            x, y = y, x % y
        g = x
    return g or 1


@dataclass
class Table:  # pylint: disable=too-many-instance-attributes
    """Indexed sites whose bases lie a field apart within one stride: from ``start`` (``begin``
    its proof) to ``end`` (``proof`` its proof), ``reach`` past the last byte the runs access,
    ``stored`` past the last they store (:meth:`Layout._stored`), which no other evidence ends
    the table below."""

    base: int
    stride: int
    sites: list
    at: dict
    fields: list
    start: int
    reach: int
    end: int | None = None
    proof: dict | None = None
    begin: dict | None = None
    stored: int = 0


class Object(TypedDict, total=False):
    """One object of a layout: the tables sharing its bytes ``[start, end)``, ``reach`` past the
    last the runs access; ``least`` past the last of its own they access and ``most`` where the
    first thing taken for another's starts, its end one of the places between them; with
    ``proof`` of its end, ``begin`` of its start, the value flows ``joined`` to it, its
    ``overruns`` and the ``entries`` they reach."""

    start: int
    end: int
    least: int
    most: int
    tables: list
    reach: int
    proof: dict
    begin: dict | None
    joined: list
    overruns: list
    entries: list


class Partition(Sites):  # pylint: disable=too-many-instance-attributes
    """The tables of the sites and the objects they make, each end with its proof."""

    def __init__(self, P, code):
        super().__init__(P, code)
        self.loops = P.loops
        self.tables, self.starts, self.owner, self.objects = [], [], {}, []
        self.fams, self.spans = [], []
        self.partner, self.same = collections.defaultdict(set), collections.defaultdict(set)
        self.joined, self.disagree = {}, []

    def _tables(self):
        """``tables`` of the sites; ``block`` the loop-bounded (``loops`` or :meth:`_swept`)
        dense sweeps across another table's start, grouped apart."""
        self._group()
        for k in self.site:
            at = sorted(self.tables[self.owner[k]].at[k])
            dense = at[-1] - at[0] + 1 == len(at)
            if dense and any(at[0] < s <= at[-1] for s in self.starts):
                if k in self.loops or self._swept(k):
                    self.block.add(k)
        if self.block:
            self._group()

    def _swept(self, k):
        """Whether site ``k``'s index is a counter one of its definitions steps from its own
        value, over exactly the values the code bounds it to: a loop whatever computes its
        first value."""
        P, v = self.P, self.values(k)
        if len(v) == self.P.index_count or set(v) != self.site[k]["ix"]:
            return False
        return P.insn[k[0]].cyclic

    def _group(self):
        """``tables`` of the sites but block operations, by start: bases a field apart within
        one stride."""
        groups = []
        bybase = {b: [k for k in ks if k not in self.block] for b, ks in self.bybase.items()}
        bybase = {b: ks for b, ks in bybase.items() if ks}
        for b in sorted(bybase):
            st = gcd_stride(set().union(*(self.site[k]["ix"] for k in bybase[b])))
            g = groups[-1] if groups else {"bases": [b], "stride": 0}
            if groups and st == g["stride"] > 1 and b - g["bases"][0] < st:
                g["bases"].append(b)
            else:
                groups.append({"bases": [b], "stride": st})
        self.tables = []
        for g in groups:
            ks = [k for b in g["bases"] for k in bybase[b]]
            at = {k: {self.site[k]["base"] + x for x in self.site[k]["ix"]} for k in ks}
            self.tables.append(
                Table(
                    base=g["bases"][0],
                    stride=g["stride"],
                    sites=ks,
                    at=at,
                    fields=[b - g["bases"][0] for b in g["bases"]],
                    start=min(min(a) for a in at.values()),
                    reach=max(max(a) for a in at.values()) + 1,
                    stored=self._stored(set().union(*(a for k, a in at.items() if k[1]))),
                )
            )
        self._order()

    def _stored(self, at):
        """Past the last of the bytes ``at`` a table's stores write before a volatile or stack
        byte, 0 where they write none."""
        lo, hi = min(at, default=0), min(max(at, default=-1) + 1, self.P.size)
        stop = next((a for a in range(lo, hi) if self.P.excluded(a)), hi)
        return max((a for a in at if a < stop), default=-1) + 1

    def _order(self):
        """Sort the tables by start; ``starts`` and ``owner`` (each site's table)."""
        self.tables.sort(key=lambda t: t.start)
        self.starts = sorted({t.start for t in self.tables})
        self.owner = {k: j for j, t in enumerate(self.tables) for k in t.sites}

    def _start(self):
        """Start each table at the least byte its sites' code ranges reach from their bases
        (``base``, or ``range`` above the lowest base), past executed bytes below its first
        access (``executed``)."""
        P = self.P
        for t in self.tables:
            low = {k: self.site[k]["base"] + self.values(k)[0] for k in t.sites}
            k = min(low, key=low.get)
            s, first = low[k], min(min(a) for a in t.at.values())
            kind_ = "base" if s == t.base else "range"
            why = f"{label(*k)} indexes from ${s:04X}"
            while s < first and s in P.fixed:
                s, kind_ = s + 1, "executed"
                why = f"${s - 1:04X} is an executed opcode or constant operand"
            t.start, t.begin = s, {"kind": kind_, "at": s, "detail": why}
        self._order()

    def _families(self):
        """``fams``: per index family of arrays at two or more starts, its arrays' tables in
        start order and the shortest gap between the bases of consecutive arrays no other
        table starts between and no store of the first crosses (None: none), the entries each
        array holds; ``partner`` per table the tables another array of one of its families
        holds, ``same`` those an array holding it holds; ``spans`` the starts of the
        one-byte-stride families' arrays."""
        fams = [(self.arrays(rng, ks), ks) for _, rng, ks in self.families()]
        uf, items = UnionFind(), {}

        def find(b):
            return uf.find(b)

        for arrs, _ in fams:
            for a in arrs:
                for b in a[1]:
                    items[b] = uf.union(a[1][0], b)
        start = collections.defaultdict(lambda: self.P.size + 1)
        for b in items:
            for k in self.bybase[b]:
                if k not in self.block:
                    start[find(b)] = min(start[find(b)], self.tables[self.owner[k]].start)
        self.fams, self.partner, self.spans = [], collections.defaultdict(set), []
        self.same = collections.defaultdict(set)
        for arrs, ks in fams:
            roots = sorted({find(a[1][0]) for a in arrs}, key=lambda r: start[r])
            tabs = [{self.owner[k] for k in ks if find(self.site[k]["base"]) == r} for r in roots]
            for ts in tabs:
                for j in ts:
                    self.same[j] |= ts
            starts = [start[r] for r in roots]
            if len(set(starts)) < 2:
                continue
            mine = {self.tables[j].start for ts in tabs for j in ts}
            others = sorted(set(self.starts) - mine)
            gaps = [
                y - x
                for (a, x), (b, y), ts in zip(zip(starts, roots), zip(starts[1:], roots[1:]), tabs)
                if not any(a < s < b for s in others)
                and b > a
                and y > x
                and all(self.tables[j].stored <= y for j in ts)
            ]
            self.fams.append(
                {
                    "starts": starts,
                    "tables": tabs,
                    "sites": ks,
                    "gap": min(gaps, default=None),
                }
            )
            for i, ts in enumerate(tabs):
                for j in ts:
                    self.partner[j] |= {x for o, us in enumerate(tabs) if o != i for x in us} - {j}
            if all(self.tables[self.owner[k]].stride == 1 for k in ks):
                self.spans.append((sorted(set(starts)), ks))

    def arrays(self, rng, ks):
        """``[[first base, [bases], lo, hi, index lo, index hi]]`` of one family's bases ``rng``
        (``lo``/``hi`` from the first base): bases a stride or less apart one array, and bases
        whose index values are disjoint from its own."""
        stride = max(self.tables[self.owner[k]].stride for k in ks)
        out = []
        for b, (lo, hi) in rng.items():
            a = out[-1] if out else [b, [b - stride - 1], lo, hi, lo, hi]
            if out and (b - a[1][-1] <= stride or hi < a[4] or a[5] < lo):
                a[1].append(b)
                a[2], a[3] = min(a[2], lo + b - a[0]), max(a[3], hi + b - a[0])
                a[4], a[5] = min(a[4], lo), max(a[5], hi)
            else:
                out.append([b, [b], lo, hi, lo, hi])
        return out

    def _reaches(self):
        """The ``(lo, hi, table, why)`` byte ranges each table claims at the starts so far:
        its index families' domains from its array's start and its sites' value flow inside
        them."""
        dom = collections.defaultdict(lambda: self.P.size)
        claims = []
        for fam in self.fams:
            for ts in fam["tables"] if fam["gap"] else ():
                s = min(self.tables[j].start for j in ts)
                for j in ts:
                    dom[j] = min(dom[j], s + fam["gap"])
                    claims.append((s, s + fam["gap"], j, "its index family's domain ends"))
        for j, t in enumerate(self.tables):
            for k in t.sites:
                v = self.values(k, flow=True)
                if len(v) < self.P.index_count:
                    b = self.site[k]["base"]
                    claims.append(
                        (
                            b + v[0],
                            min(b + v[-1] + 1, dom[j]),
                            j,
                            f"{label(*k)} reads to",
                        )
                    )
        return claims

    def _claimed(self):
        """Move a table's start up past the bytes a lower table claims (:meth:`_reaches`)
        where its own sites' value flow reads none of them (``claimed``), but a start the
        code gives above its base; its families' other arrays above it move as many entries
        where theirs read none either."""
        own = {
            j: min(self.site[k]["base"] + self.values(k, flow=True)[0] for k in t.sites)
            for j, t in enumerate(self.tables)
        }
        changed = True
        while changed:
            changed = False
            claims = self._reaches()
            for u, t in enumerate(self.tables):
                if own[u] <= t.start or t.begin["kind"] == "range":
                    continue
                got = max(
                    (
                        (hi, j, why)
                        for lo, hi, j, why in claims
                        if j != u
                        and j not in self.same[u]
                        and self.tables[j].start < t.start
                        and lo <= t.start < hi
                    ),
                    default=None,
                    key=lambda c: c[0],
                )
                if got is None:
                    continue
                hi, j, why = got
                new = min(hi, own[u])
                d = new - t.start
                t.start = new
                t.begin = {
                    "kind": "claimed",
                    "at": new,
                    "detail": f"the table at ${self.tables[j].start:04X}: {why} ${hi - 1:04X}",
                }
                for i in self.partner[u] - self.same[u]:
                    ti = self.tables[i]
                    if ti.start > new and ti.begin["kind"] != "range" and own[i] >= ti.start + d:
                        ti.start += d
                        ti.begin = {**t.begin, "at": ti.start}
                changed = True
        self._order()

    def _cuts(self):
        """``(cuts, written)``: the sorted ``(address, kind, detail)`` no table runs across, a
        volatile byte, the reserved region or a pointer's base; ``written`` per address the tables
        an indexed store of which writes it."""
        P, out = self.P, []
        for lo, _ in sorted(P.volatile):
            out.append((lo, "volatile", f"${lo:04X} is volatile"))
        out.extend((lo, "volatile", why) for lo, _, why in P.reserved)
        out.append((self.P.size, "range", "the end of memory"))
        for (pc, _, _), pairs in P.bases.items():
            if pc in P.insn and P.insn[pc].indirect == "post":
                for b in self._pointed({b for b, _ in pairs}):
                    out.append((b, "anchor", f"{label(pc, False)} points at ${b:04X}"))
        written = collections.defaultdict(set)
        for j, t in enumerate(self.tables):
            for k in t.sites:
                if k[1]:
                    for a in t.at[k]:
                        written[a].add(j)
        return sorted(out), written

    def _pointed(self, bases):
        """The pointer values ``bases`` one instruction takes, less each past another inside the
        bytes one site's runs index: a pointer stepping through a table starts no other.
        """
        held = set()
        for k, s in self.site.items():
            if k not in self.block:
                lo, hi = s["base"] + min(s["ix"]), s["base"] + max(s["ix"])
                held.update(sorted(b for b in bases if lo <= b <= hi)[1:])
        return bases - held

    def _merge(self, cuts, written):
        """``groups``: the tables of each object, a table holding each table starting at its
        start, each inside the bytes its stores write, or each inside the bytes its sites'
        value flow reaches before a cut (but, unless an array of its own holds it, a table the
        code starts above its base, or an array of an index family whose starts nothing lies
        between that the flow does not read through into a further table), unless the two share
        an index family as other arrays. A table it does not hold cuts the bytes it reaches, so
        an object's tables are consecutive."""
        n = len(self.tables)
        uf = UnionFind()
        members = {j: {j} for j in range(n)}

        self.joined = {}
        clean = set()
        for fam in self.fams:
            if fam["gap"]:
                clean.update(j for ts in fam["tables"] for j in ts)
        for j in sorted(range(n), key=lambda j: self.tables[j].start):
            t = self.tables[j]
            low = max(t.start + 1, t.stored)
            reach, why = low, None
            for k in t.sites:
                v = self.values(k, flow=True)
                b = self.site[k]["base"]
                if len(v) < self.P.index_count and b + v[-1] + 1 > reach:
                    reach, why = b + v[-1] + 1, k
            reach = min([reach] + [c for c, _, _ in cuts if c >= low])
            if t.stride == 1:
                reach = next((a for a in range(low, reach) if a in self.P.fixed), reach)
            views = {u for u, tu in enumerate(self.tables) if t.start < tu.start < t.stored}
            reach = min(
                [reach]
                + [
                    self.tables[i].start
                    for i in self.partner[j] - views
                    if self.tables[i].start > t.start
                ]
            )
            anchored = (
                clean | {u for u, tu in enumerate(self.tables) if tu.begin["kind"] == "range"}
            ) - (self.same[j] | views)
            if not any(k[1] for k in t.sites):
                reach = min([reach] + [a for a, w in written.items() if t.start < a and w - {j}])
            for u in sorted(range(n), key=lambda u: self.tables[u].start):
                tu = self.tables[u]
                same = tu.start == t.start
                inside = t.start < tu.start < reach
                a, b = uf.find(j), uf.find(u)
                if a == b or not (same or inside):
                    continue
                held = any(tu.start < x.start < reach for x in self.tables)
                if (inside and u in anchored and not (u in clean and held)) or (
                    u not in views
                    and any(x in self.partner[y] for x in members[a] for y in members[b])
                ):
                    if inside:
                        reach = tu.start
                    continue
                uf.union(a, b)
                members[a] |= members.pop(b)
                if inside and why is not None:
                    self.joined[u] = {
                        "kind": "flow",
                        "at": tu.start,
                        "detail": f"{label(*why)} reads across ${tu.start:04X}",
                    }
        return sorted(
            (sorted(ms, key=lambda j: self.tables[j].start) for ms in members.values()),
            key=lambda ms: self.tables[ms[0]].start,
        )

    def _bound(self, s, st, sites, flow, low):
        """``(end, open)``: the end of the bytes ``sites`` of a table starting at ``s`` of
        ``st``-byte records reach by their code ranges (or with ``flow`` their value flow),
        whole records for ``st`` above one, from the sites the code bounds where any is
        (records share their index), and no less than ``low``; ``open`` where the code bounds
        some site's index on neither side."""
        tops, bounded, open_ = [], [], False
        for k in sites:
            b, v = self.site[k]["base"], self.values(k, flow)
            open_ |= len(self.values(k)) == self.P.index_count
            tops.append(b + v[-1])
            if len(v) < self.P.index_count:
                bounded.append(b + v[-1])
        if st == 1:
            return min(max(*tops, low - 1) + 1, self.P.size), open_
        r = (max(*(bounded or tops), low - 1) - s) // st
        return min(s + (r + 1) * st, self.P.size), open_

    def _own_end(self, ms, cuts, written, starts):  # pylint: disable=too-many-locals
        """``(end, proof, most)``: where the object of tables ``ms`` ends but for its families:
        past the last byte its stores write, the first of the next object's start or a
        pointer's base (``anchor``), a volatile byte, an executed byte or (where its sites store
        none) another table's stored byte at one of its fields or past its last record's last
        field, and its sites' code ranges (``range``, whole records); else, where that ends it or
        the code bounds some site's index on neither side, their value flow (``flow``). ``most``
        is the first of those but the sites' own ranges and flow: what no fact shows past the
        object lies before it."""
        P = self.P
        s = min(self.tables[j].start for j in ms)
        low = max(s + 1, *(self.tables[j].stored for j in ms))
        st = {self.tables[j].stride for j in ms}
        st = st.pop() if len(st) == 1 else 1
        sites = [k for j in ms for k in self.tables[j].sites]
        fields = {(self.site[k]["base"] - s) % st for k in sites}
        out = [
            next(
                (c for c in cuts if c[0] >= low),
                (self.P.size, "range", "the end of memory"),
            )
        ]
        nxt = next((x for x in starts if x >= low), None)
        if nxt is not None:
            out.append((nxt, "anchor", f"the next table starts at ${nxt:04X}"))
        most = min(out)[0]
        code, open_ = self._bound(s, st, sites, False, low)
        out.append((code, "range", "its sites' code index ranges end"))
        tail = code - st + max(fields) + 1
        limit = min(out)[0]
        stores = any(k[1] for k in sites)
        mine = set(ms)
        for a in range(low, most + 1):
            if a >= tail or (a - s) % st in fields:
                hit = None
                if a in P.fixed:
                    hit = (
                        "executed",
                        f"${a:04X} is an executed opcode or constant operand",
                    )
                elif not stores and written.get(a, set()) - mine:
                    hit = ("written", f"${a:04X} is a store of another table")
                if hit is not None:
                    if a <= limit:
                        at = min(a, max(tail, low))
                        why = hit[1] + (" past its last field" if at < a else "")
                        out.append((at, hit[0], why))
                    most = min(a, most)
                    break
        end, kind_, why = min(out, key=lambda c: (c[0], c[1] == "range"))
        reach, _ = self._bound(s, st, sites, True, low)
        if (open_ or kind_ == "range") and reach < end:
            return (
                reach,
                {"kind": "flow", "at": reach, "detail": "its sites' value flow ends"},
                most,
            )
        return end, {"kind": kind_, "at": end, "detail": why}, most

    def _bounded_groups(self, cuts, written):
        """Split a proposed merge where its combined fields prove an earlier boundary."""
        pending = collections.deque(self._merge(cuts, written))
        firsts = [self.tables[ms[0]].start for ms in pending]
        while pending:
            ms = pending.popleft()
            end, proof, most = self._own_end(ms, cuts, written, firsts)
            split = bisect_left(ms, end, key=lambda j: self.tables[j].start)
            if 0 < split < len(ms):
                insort(firsts, self.tables[ms[split]].start)
                self.joined.pop(ms[split], None)
                pending.appendleft(ms[split:])
                pending.appendleft(ms[:split])
            else:
                yield ms, (end, proof), most

    def _domain(self, fam, own, dom):
        """Give ``dom`` ``{table: (end, entries)}`` the domain of index family ``fam``'s arrays:
        the least of the gap between consecutive arrays and the members' extents ``own`` another
        thing ends. An end its sites' own indexes give (:data:`SITE_ENDS`) bounds those sites
        only. A table holds the entries its runs store, and those they index past that up to the
        least extent one of the family's sites overruns: none shows those indexes to be past the
        arrays."""
        arrays = [(s, j) for s, ts in zip(fam["starts"], fam["tables"]) for j in ts]
        wraps = {self.owner[k] for k in fam["sites"] if self.site[k]["wrapped"]}
        lens = [
            own[j][0] - s
            for s, j in arrays
            if own[j][1]["kind"] not in SITE_ENDS and j not in wraps
        ]
        lens += [fam["gap"]] if fam["gap"] else []
        n = min(lens, default=None)
        if n is None or any(self.tables[j].start >= s + n for s, j in arrays):
            return
        sites = set(fam["sites"])
        top = {k: self.site[k]["base"] + self.values(k, flow=True)[-1] + 1 for k in self.owner}
        past = [
            own[j][0] - s
            for s, j in arrays
            if any(top[k] > own[j][0] for k in sites.intersection(self.tables[j].sites))
        ]
        for s, j in arrays:
            took = max(top[k] for k in self.tables[j].sites) - s
            m = max(n, min([took, *past]), self.tables[j].stored - s)
            if j not in dom or s + m > dom[j][0]:
                dom[j] = (s + m, m)

    def _objects(self):
        """``objects``: the groups of tables (:meth:`_merge`) in address order, each ending at
        the last of its tables' ends: its own (:meth:`_own_end`), or earlier where an index
        family's domain ends it (``parallel``)."""
        self._start()
        self._families()
        self._claimed()
        self._families()
        cuts, written = self._cuts()
        groups, own = [], {}
        for ms, bound, most in self._bounded_groups(cuts, written):
            groups.append((ms, most))
            own.update(dict.fromkeys(ms, bound))
        dom = {}
        for fam in self.fams:
            if any(self.tables[j].stride > 1 for ts in fam["tables"] for j in ts):
                continue
            self._domain(fam, own, dom)
        self.objects = []
        for ms, most in groups:
            for j in ms:
                t = self.tables[j]
                t.end, t.proof = own[j]
                if j in dom and dom[j][0] < t.end:
                    t.end = dom[j][0]
                    t.proof = {
                        "kind": "parallel",
                        "at": t.end,
                        "detail": f"array ${t.start:04X} shares its index family's domain of "
                        f"{dom[j][1]} entries",
                    }
            last = max(ms, key=lambda j, f=ms[0]: (self.tables[j].end, j == f))
            reach, end = max(self.tables[j].reach for j in ms), self.tables[last].end
            o: Object = {
                "start": min(self.tables[j].start for j in ms),
                "tables": ms,
                "reach": reach,
                "end": end,
                "least": min(reach, end),
                "most": max(most, end),
                "proof": self.tables[last].proof,
                "begin": self.tables[ms[0]].begin,
                "joined": [self.joined[j] for j in ms if j in self.joined],
            }
            self.objects.append(o)
        self._disagreements()

    def _disagreements(self):
        """``disagree``: the sites whose code range ends past their table, as far as the code
        lets them read: a diagnostic of where the facts, not the code, end it."""
        self.disagree = []
        for t in self.tables:
            for k in sorted(t.sites):
                v = self.values(k)
                at = self.site[k]["base"] + v[-1] + 1
                if len(v) < self.P.index_count and at > t.end:
                    r = self.code.get(k[0])
                    self.disagree.append(
                        {
                            "site": label(*k),
                            "end": t.end,
                            "proof": t.proof["kind"],
                            "guard": at,
                            "detail": f"{label(*k)}: {'; '.join(r.why) if r else ''}",
                        }
                    )
