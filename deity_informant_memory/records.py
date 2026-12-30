"""Record types stored as structs of arrays, and the words their fields make
(docs/extents.md, *Record types*)."""

from __future__ import annotations

import collections
from .program import UnionFind


def types(lay):
    """The record types stored as structs of arrays: an index family's arrays with
    no other table between them are fields of one type, and families sharing an array one
    type (no other object starting between); ``words`` the low and high byte fields of
    one value of the same records."""
    uf, items = UnionFind(), {}
    domain, objs = {}, [o["start"] for o in lay.objects]
    for starts, _ in lay.spans:
        n = min(b - a for a, b in zip(starts, starts[1:]))
        for s0, s1 in zip(starts, starts[1:]):
            if not any(s0 < s < s1 for s in objs):
                uf.union(s0, s1)
                items.update(dict.fromkeys((s0, s1)))
                domain[s0] = min(domain.get(s0, n), n)
                domain[s1] = min(domain.get(s1, n), n)
    groups = collections.defaultdict(list)
    for s in items:
        groups[uf.find(s)].append(s)
    found = []
    for fields in sorted(sorted(g) for g in groups.values() if len(g) > 1):
        out = []
        for s, nxt in zip(fields, [*fields[1:], None]):
            o = next(o for o in lay.objects if o["start"] <= s < o["end"])
            end = o["end"] if nxt is None else min(nxt, o["end"])
            tags = _field_tags(lay, s, end)
            out.append({"start": s, "end": end, "tags": sorted(tags), "sinks": tags})
        n = min(
            min(domain[f["start"]] for f in out),
            max(f["end"] - f["start"] for f in out),
        )
        unequal = [f["start"] for f in out if f["end"] - f["start"] != n]
        found.append({"fields": out, "records": n, "words": words(out), "unequal": unequal})
    return found


def _field_tags(lay, start, end):
    """``{tag: {sink}}``: the value tags of the indexed sites' accesses in ``[start, end)``,
    each with the instructions taking the values so."""
    out = collections.defaultdict(set)
    for a in range(start, end):
        for c in lay.claims.get(a, ()):
            if c["site"] in lay.site:
                for t in c["tags"]:
                    out[t].add(c["why"].get(t))
    return out


def splits(lay):
    """``[(low start, high start, entries)]``: the low and high byte arrays of one value,
    from the record types' words and the address tables, each byte in one pair."""
    out, used = [], set()
    pairs = [(lo, hi) for t in lay.types for lo, hi in t["words"]]
    pairs += [(t["lo"], t["hi"]) for t in lay.address_tables()]
    for lo, hi in sorted(set(pairs)):
        ends = [_span_end(lay, a) for a in (lo, hi)]
        if None in ends:
            continue
        n = min(ends[0] - lo, ends[1] - hi)
        cells = set(range(lo, lo + n)) | set(range(hi, hi + n))
        if n > 0 and not cells & used:
            used |= cells
            out.append((lo, hi, n))
    return out


def _span_end(lay, a):
    """The end of the type field starting at ``a``, else of the object holding ``a``."""
    for t in lay.types:
        for f in t["fields"]:
            if f["start"] == a:
                return f["end"]
    return next((o["end"] for o in lay.objects if o["start"] <= a < o["end"]), None)


def stem(tag):
    """``(stem, half)`` of a word half's tag (``0`` low, ``1`` high), else None."""
    if tag in ("alo", "ahi"):
        return "address", int(tag == "ahi")
    for half, suffix in enumerate(("_LO", "_HI")):
        if tag.endswith(suffix):
            return tag[: -len(suffix)], half
    return None


def _halves(f):
    """``{(stem, half)}`` of field ``f``'s tags; an address half with each instruction taking
    it, so only the bytes of one pointer or operand pair."""
    out = set()
    for t in f["tags"]:
        h = stem(t)
        if h is not None and h[0] == "address":
            out |= {(("address", q), h[1]) for q in f.get("sinks", {}).get(t, {None})}
        elif h is not None:
            out.add(h)
    return out


def address_sinks(fields):
    """Keep the instruction identity needed to distinguish pointer halves in JSON."""
    return {
        str(f["start"]): {
            tag: sorted(f["sinks"][tag], key=lambda pc: -1 if pc is None else pc) for tag in tags
        }
        for f in fields
        if (tags := [tag for tag in f["tags"] if tag in ("alo", "ahi")])
    }


def _lows(halves):
    return {x for x, half in halves if not half and (x, 1) not in halves}


def word_reason(record, low, high):
    """Explain an ordered pair of field starts in one serialized layout type."""
    tags = {start: names for start, _, names in record["fields"]}
    if low == high or low not in tags or high not in tags:
        return "no-shared-record"
    if [low, high] in record["words"]:
        return "paired"
    if any(low in pair or high in pair for pair in record["words"]):
        return "different-word-pair"
    return _rejection(tags[low], tags[high], record.get("address_sinks", {}), low, high)


def _rejection(lo, hi, sinks, low, high):
    left = _halves({"tags": lo, "sinks": sinks.get(str(low), {})})
    right = _halves({"tags": hi, "sinks": sinks.get(str(high), {})})
    shared = {x for x, half in left if not half and (x, 1) in right}
    if shared:
        if not shared.intersection(_lows(left)):
            return "ambiguous-low-half"
        return "unresolved-sink-pair"
    if "alo" in lo and "ahi" in hi:
        return "different-address-sinks"
    return "no-common-half-tags"


def words(fields):
    """``[[low start, high start]]``: field pairs of a type, one taken as the low half of the
    values the other is the high half of at the same sink and never as their high half; pairs
    of fields taken as one half only first, then the nearest, each field in one pair."""
    halves = [_halves(f) for f in fields]
    cands = []
    for i, h in enumerate(halves):
        lows = _lows(h)
        for j, g in enumerate(halves):
            if j != i and any((x, 1) in g for x in lows):
                cands.append((any((x, 0) in g for x in lows), abs(j - i), i, j))
    out, used = [], set()
    for _, _, i, j in sorted(cands):
        if i not in used and j not in used:
            used |= {i, j}
            out.append([fields[i]["start"], fields[j]["start"]])
    return sorted(out)
