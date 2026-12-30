"""The pointers and computed transfers whose bytes come from indexed loads (docs/extents.md,
*Pointers and address tables*, *Dispatch tables*)."""

from __future__ import annotations

import collections


def pointers(lay):
    """``[{pc, store, pointer, targets, index}]`` of each indirect access:
    the bytes its pointer is read from, the pointer values its certified runs take and
    the least and greatest index added to them (none to a pre-indexed pointer, whose fact
    pairs are its own address and value)."""
    out = []
    for (pc, store, i), pairs in sorted(lay.P.bases.items()):
        forms = lay.P.insn.get(pc)
        if not forms or forms.indirect is None or not pairs:
            continue
        if forms.indirect == "pre":
            pairs = {(p, 0) for _, p in pairs}
        slots = lay.P.slots.get(pc, [])
        held = sorted({a for j, s, at in slots if not s and j < i for a in at})
        ix = sorted({x for _, x in pairs})
        out.append(
            {
                "pc": pc,
                "store": store,
                "pointer": held,
                "targets": sorted({b for b, _ in pairs}),
                "index": [ix[0], ix[-1]],
            }
        )
    return out


def _stores_at(P):
    """``{address: [pc]}``: the stores the runs make at one address alone."""
    by = collections.defaultdict(list)
    for (pc, store), at in P.access_map.items():
        if store and len(at) == 1 and pc in P.insn:
            by[next(iter(at))].append(pc)
    return by


def address_tables(lay):
    """``[{pointer, lo, hi, entries}]``: each indirect pointer pair whose bytes stores
    take from two indexed loads of one index (split tables of low and high bytes), the
    index values the certified runs take at the low table's load."""
    P, out, by = lay.P, {}, _stores_at(lay.P)
    for p in sorted({r["pointer"][0] for r in pointers(lay) if r["pointer"]}):
        got = [_table_loads(lay, by.get(p + h, ())) for h in (0, 1)]
        for lo_k in got[0]:
            for hi_k in got[1]:
                if P.index_defs(lo_k[0]) != P.index_defs(hi_k[0]):
                    continue
                lo, hi = lay.site[lo_k]["base"], lay.site[hi_k]["base"]
                entries = sorted(lay.site[lo_k]["index"])
                out[(p, lo, hi)] = {
                    "pointer": p,
                    "lo": lo,
                    "hi": hi,
                    "entries": entries,
                }
    return list(out.values())


def dispatch(lay):
    """``[{pc, operands, loads, entries, targets}]``: each executed
    transfer whose patched operand bytes (``operands``) stores take from indexed loads of one
    index definition (``loads`` per operand byte ``(pc, base, start, end)``, its object's
    extent), the index values all of them hold within their extents and code index ranges
    (``entries``) and the targets those entries give in each start state, ascending."""
    P, out, by = lay.P, [], _stores_at(lay.P)
    for pc in sorted(P.insn):
        transfer = P.insn[pc].transfer
        if transfer is None or not P.memories:
            continue
        ops = [a for a in transfer.operands if a in P.stored]
        if not ops:
            continue
        got = _dispatch_loads(lay, ops, by)
        if got is None:
            continue
        loads, entries = got
        targets = set()
        for mem in P.memories:
            for i in entries:
                opd = [mem[a] for a in transfer.operands]
                for a, (_, base, _, _) in zip(ops, loads):
                    opd[transfer.operands.index(a)] = mem[(base + i) % P.size]
                targets.add(
                    transfer.targets[opd[0]]
                    if transfer.targets
                    else int.from_bytes(opd, transfer.byteorder)
                )
        out.append(
            {
                "pc": pc,
                "operands": ops,
                "loads": loads,
                "entries": entries,
                "targets": sorted(targets),
            }
        )
    return out


def _dispatch_loads(lay, ops, by):
    """``(loads, entries)`` of the patched operand bytes ``ops`` (:meth:`dispatch`), every
    byte stored from one indexed load of an object, all of one index definition, the
    entries those of each load's stride and phase its code index range (or its runs) allows;
    else None."""
    P, loads, entries = lay.P, [], None
    for a in ops:
        ks = _table_loads(lay, by.get(a, ()))
        if len(ks) != 1 or P.insn[ks[0][0]].modulus != P.size:
            return None
        ext = lay.extent(*ks[0])
        if ext is None:
            return None
        loads.append((ks[0][0], ext[4], ext[0], ext[1]))
        ix = min(lay.site[ks[0]]["index"])
        mine = {
            i
            for i in ((a - ext[4]) % P.size for a in range(ext[0], ext[1]))
            if (i - ix) % ext[2] == 0
        }
        if ks[0] in lay.index:
            mine &= set(lay.index[ks[0]].values) | lay.site[ks[0]]["index"]
        entries = mine if entries is None else entries & mine
    if len({P.index_defs(q) for q, _, _, _ in loads}) != 1:
        return None
    entries = sorted(i for i in entries if i < P.index_count)
    return (loads, entries) if entries else None


def _table_loads(lay, stores):
    """The indexed load sites whose values the stores at ``stores`` write."""
    P, out = lay.P, set()
    for pc in stores:
        for q in P.insn[pc].sources:
            if (q, False) in lay.site:
                out.add((q, False))
    return sorted(out)
