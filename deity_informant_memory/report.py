"""A layout as data for others: its JSON, its counts and its presentation extents
(docs/extents.md, *Presentation extents*)."""

from __future__ import annotations


from . import mapped
from .partition import BEGINS, PROOFS
from .program import label
from .records import address_sinks

#: The kinds of an overrun entry, the byte past its table a site's proven index reaches: song
#: data, unchanging code (executed, never written), a variable (play writes it), a
#: self-modified code byte (executed and written), a volatile or stack byte (a diagnostic).
ENTRIES = ("data", "code", "variable", "smc", "volatile", "unread")


def counts(lay):
    """``{proof kind: objects}`` of their ends, ``begin_<kind>`` of their starts and
    ``joined`` the tables the value flow joins to another's object, with ``overruns``,
    ``blocks`` and the index ranges'."""
    out = dict.fromkeys(PROOFS, 0) | {f"begin_{b}": 0 for b in BEGINS}
    for o in lay.objects:
        out[o["proof"]["kind"]] += 1
        if o["begin"]:
            out[f"begin_{o['begin']['kind']}"] += 1
    out["joined"] = sum(len(o["joined"]) for o in lay.objects)
    out["overruns"] = len(lay.overruns())
    out |= lay.entry_counts()
    out["blocks"] = len(lay.block)
    out["disagreements"] = len(lay.disagree)
    return out | lay.range_counts()


def entry_counts(lay):
    """``entries_<kind>``: the overrun entries of each :data:`ENTRIES` kind, and
    ``volatile_entries`` the objects some of whose entries are volatile (a diagnostic).
    """
    out = {f"entries_{k}": 0 for k in ENTRIES}
    for o in lay.objects:
        for lo, hi, k in o["entries"]:
            out[f"entries_{k}"] += hi - lo + 1
    out["volatile_entries"] = len(lay.volatile_entries())
    return out


def volatile_entries(lay):
    """The objects whose overrun entries hold a volatile or stack byte: a site's proven
    index reaching I/O is likely a wrong fact (``{"start", "end", "entries"}``)."""
    return [
        {
            "start": o["start"],
            "end": o["end"],
            "entries": [e for e in o["entries"] if e[2] == "volatile"],
        }
        for o in lay.objects
        if any(e[2] == "volatile" for e in o["entries"])
    ]


def extents(lay):
    """The objects as presentation extents, dejennings ``Extent`` fields as plain data
    (``start``, ``end``, ``stride``, ``kind``, ``high``): the :meth:`splits` a
    :meth:`dispatch` jumps through as ``split``, the rest of each object as ``bytes`` rows
    of its tables' stride where they share one, and of an object with executed code between
    its cells the bytes :func:`observed` alone."""
    if lay.mapped:
        return list(mapped.presentation(lay.mapped, lay.mapped_fetches))
    out, taken = [], set()
    jumps = {tuple(base for _, base, _, _ in d["loads"]) for d in lay.dispatch()}
    touched = observed(
        lay.P.access_map,
        lay.P.code,
        lay.P.stored | lay.P.data,
        (*lay.P.volatile, *lay.P.reserved),
    )
    for lo, hi, n in lay.splits():
        if (lo, hi) not in jumps:
            continue
        out.append({"start": lo, "end": lo + n, "stride": 1, "kind": "split", "high": hi})
        taken |= set(range(lo, lo + n)) | set(range(hi, hi + n))
    for o in lay.objects:
        if not lay.P.code.isdisjoint(range(o["start"], o["end"])):
            for e in touched:
                lo, hi = max(e["start"], o["start"]), min(e["end"], o["end"])
                if lo < hi:
                    out.append({**e, "start": lo, "end": hi})
            continue
        strides = {lay.tables[j].stride for j in o["tables"]}
        whole = not taken & set(range(o["start"], o["end"]))
        stride = strides.pop() if whole and len(strides) == 1 else 1
        a = o["start"]
        while a < o["end"]:
            if a in taken:
                a += 1
                continue
            b = a
            while b < o["end"] and b not in taken:
                b += 1
            out.append({"start": a, "end": b, "stride": stride, "kind": "bytes", "high": None})
            a = b
    return sorted(out, key=lambda e: e["start"])


def json(lay):
    """The layout as JSON-ready data: objects with their proofs, overruns and overrun
    entries, blocks."""
    objs = []
    for o in lay.objects:
        tables = [
            {
                "base": lay.tables[j].base,
                "start": lay.tables[j].start,
                "end": lay.tables[j].end,
                "stride": lay.tables[j].stride,
                "fields": lay.tables[j].fields,
                "sites": [label(*k) for k in sorted(lay.tables[j].sites)],
            }
            for j in o["tables"]
        ]
        objs.append(
            {
                "start": o["start"],
                "end": o["end"],
                "least": o["least"],
                "most": o["most"],
                "proof": o["proof"],
                "begin": o["begin"],
                "joined": o["joined"],
                "tables": tables,
                "overruns": [r.json() for r in o["overruns"]],
                "entries": o["entries"],
            }
        )
    blocks = []
    for k in sorted(lay.block):
        at = sorted(lay.site[k]["base"] + x for x in lay.site[k]["ix"])
        blocks.append({"pc": k[0], "store": k[1], "first": at[0], "last": at[-1]})
    types = [
        {
            "fields": [[f["start"], f["end"] - 1, f["tags"]] for f in t["fields"]],
            "address_sinks": address_sinks(t["fields"]),
            "records": t["records"],
            "words": t["words"],
            "unequal": t["unequal"],
        }
        for t in lay.types
    ]
    return {
        "objects": objs,
        **({"mapped": list(lay.mapped)} if lay.mapped else {}),
        "blocks": blocks,
        "types": types,
        "pointers": lay.pointers(),
        "address_tables": lay.address_tables(),
        "disagreements": lay.disagree,
        "volatile_entries": lay.volatile_entries(),
        "ranges": lay.range_json(),
        "contradicted": lay.contradicted,
        "counts": lay.counts(),
    }


def observed(accesses, code, touched, exclusions=()):
    """Presentation extents for an observation, without inferring object bounds.

    Join adjacent data bytes only where a single access site touched both. Omit
    instruction bytes, the hardware stack and caller-supplied volatile ranges.
    """
    data = set(touched).difference(code)
    for lo, hi, *_ in exclusions:
        data.difference_update(range(lo, hi))
    joins = set()
    for addresses in accesses.values():
        at = frozenset(addresses)
        joins.update(a for a in at if a and a - 1 in at)
    out = []
    for a in sorted(data):
        if a in joins and a - 1 in data:
            out[-1]["end"] = a + 1
        else:
            out.append({"start": a, "end": a + 1, "stride": 1, "kind": "bytes", "high": None})
    return out
