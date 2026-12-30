"""The indexed sites of the certified runs (docs/extents.md, *Sites and tables*): their bases,
the indexes they take and may take, and the families sharing an index."""

from __future__ import annotations

import collections


from .program import label


class Sites:
    """The indexed sites of the certified runs ``P`` under the ``code``'s index ranges."""

    def __init__(self, P, code):
        self.P, self.block = P, set()
        self._sites()
        self.code_ranges(code)
        self.copies = self._copies()

    def _sites(self):
        """``site`` ``{(pc, store): {base, index, ix, space, wrapped, node}}``: indexed absolute
        accesses with one base, ``index`` the index values the runs take and ``ix`` those the
        table is indexed by (:meth:`_wrap`); ``bybase`` the sites of each base."""
        P, bases = self.P, collections.defaultdict(set)
        for (pc, _, _), pairs in P.bases.items():
            bases[pc].update(b for b, _ in pairs)
        self.site = {}
        for (pc, store, i), pairs in sorted(P.bases.items()):
            if pc not in P.insn:
                continue
            b, *more = sorted(bases[pc])
            if P.insn[pc].modulus is not None and not more and not P.excluded(b):
                s = self.site.setdefault(
                    (pc, store),
                    {"base": b, "index": set(), "node": P.nodes[pc, store, i]},
                )
                s["index"].update(x for _, x in pairs)
        for (pc, _), s in self.site.items():
            self._wrap(s, P.insn[pc].modulus)
        self.bybase = collections.defaultdict(list)
        for k, s in self.site.items():
            self.bybase[s["base"]].append(k)

    @staticmethod
    def _wrap(s, space):
        """Fit site ``s`` to the ``space`` its addresses wrap in: where every run wraps, the
        index is a negative offset and the base that much lower; where some do, ``ix`` holds the
        indexes that do not and ``wrapped`` the addresses of those that do."""
        past = {x for x in s["index"] if s["base"] + x >= space}
        s["space"], s["wrapped"] = space, set()
        if past and past == s["index"]:
            s["base"] -= space
        else:
            s["wrapped"] = {s["base"] + x - space for x in past}
        s["ix"] = s["index"] if s["base"] < 0 else s["index"] - past

    def _copies(self):
        """The copies of each site whose runs' indexes are one value flow: those of one base, or
        of a class of three or more, as two copies alone do not show their operands to be one
        family (``flow.graph.copies``)."""
        got = self.P.copies(self.site)
        return {
            k: ks
            for k, ks in got.items()
            if len(ks) > 2 or len({self.site[q]["base"] for q in ks}) == 1
        }

    def families(self):
        """``[(defs, {base: (lo, hi)}, [site])]``: index families of two or more bases, the
        sites but block operations sharing their index register's definitions."""
        fam = collections.defaultdict(list)
        for k in self.site:
            ds = self.P.index_defs(k[0])
            if ds and k not in self.block:
                fam[ds].append(k)
        out = []
        for ds, ks in sorted(fam.items(), key=lambda x: sorted(x[1])):
            rng = {}
            for k in ks:
                ix = self.site[k]["index"]
                lo, hi = rng.get(self.site[k]["base"], (min(ix), max(ix)))
                rng[self.site[k]["base"]] = (min(lo, *ix), max(hi, *ix))
            if len(rng) > 1:
                out.append((ds, dict(sorted(rng.items())), ks))
        return out

    def values(self, k, flow=False):
        """The index values site ``k`` may take, ascending, with the runs': the code's range
        (:meth:`code_ranges`; every byte where the code gives none), or with ``flow`` those
        the certified runs take at every copy of its instruction (``flow.graph.copies``),
        which the code's range only checks (:attr:`contradicted`)."""
        s = self.site[k]
        got = set(s["ix"])
        if flow:
            for q in self.copies.get(k, ()):
                got |= {x for x in self.site[q]["index"] if self._within(s, x)}
            return sorted(got)
        r = self.code.get(k[0])
        more = range(self.P.index_count) if r is None or not r.values else r.values
        return sorted(got | {x for x in more if s["base"] >= 0 or self._within(s, x)})

    @staticmethod
    def _within(s, x):
        """Whether index ``x`` of site ``s`` adds to its base without a wrap."""
        return 0 <= s["base"] + x < s["space"]

    def reach(self, k):
        """Past the last byte site ``k`` may access: its base plus the greatest index its code
        range gives or, where less, its certified runs take at any of its copies (song data,
        :meth:`values`)."""
        s = self.site[k]
        top = min(self.values(k)[-1], self.values(k, flow=True)[-1])
        return min(s["base"] + top + 1, s["space"])

    def code_ranges(self, got):
        """Take ``got``, the lift's index ranges (:func:`ranges.index_ranges`), the one code
        range of each instruction: ``code`` them, ``index`` each site's, ``contradicted`` the
        sites a run's index lies outside of (:func:`.flow.memory.check`)."""
        self.code = dict(got)
        self.index = {k: got[k[0]] for k in sorted(self.site) if k[0] in got}
        indices = {k: s["index"] for k, s in self.site.items()}
        self.contradicted = [
            {"site": label(*k), "outside": out}
            for k, r in self.index.items()
            if (out := sorted(indices[k].difference(r.values)))
        ]

    def range_counts(self):
        """``ranged``: the sites whose code limits their index; ``contradicted``: those a
        run's index lies outside of (:meth:`code_ranges`)."""
        return {
            "ranged": sum(len(r.values) < self.P.index_count for r in self.index.values()),
            "contradicted": len(self.contradicted),
        }

    def range_json(self):
        """Per site its code's index range (:class:`ranges.Range`), and the contradictions."""
        return [
            {"site": label(*k), "pc": k[0], "store": k[1], **r.json()}
            for k, r in sorted(self.index.items())
        ]
