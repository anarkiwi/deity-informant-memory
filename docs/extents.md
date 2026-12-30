# Resolved memory layouts

## Inputs

Call `layout(source)` with a frozen `MemoryInput`. Serialize with
`msgspec.json.encode(source)` and `msgspec.json.decode(data, type=MemoryInput)`.
Resolve instruction variants before projection. Each PC identifies a single
instruction within one flat projection. Mapped rows are separate.

* `size` is the flat space size in bytes and `index_count` is the index domain size.
  Both start at zero. An `Instruction` supplies an IR site, width and slots.
  Each `Access` holds a slot number, direction, touched addresses, flow nodes
  and whether the slot carries data. Top-level `accesses` aggregates addresses
  per instruction and direction even without a slot trace.
* Supply `stored`, `code`, `fixed` (code anchors), `data` (read-only data)
  and `pointers` (additional implied pointer reads). `volatile` holds IR spans
  and `reserved` pairs each IR span with a diagnostic reason.
* `Base` holds each slot's observed pairs and node identity. Direct indexed
  sites supply a wrapping `modulus` covering the full index domain. Indirect
  sites specify `pre` for (pointer location, target) pairs or `post` for
  (target, index) pairs. `immediate` is an operand address.
* `indices` pairs PCs with ascending code-derived index sets and evidence.
  `loops` holds proven induction sites. `cyclic` identifies a self-reaching
  index definition.
* Supply start images for dispatch analysis. A `Transfer` describes operand
  addresses and byte order or a target for every possible one-byte displacement.
  Store instructions list the PCs that feed them in `sources`.

## Sites and tables

A direct indexed instruction with one observed base outside excluded regions
forms a site. All-wrapped observations use a negative displaced base. Mixed
observations keep the wrapped portion as overrun evidence.

## Dataflow

Provide integer node IDs in a common namespace for accesses, bases, `links`
(directed edges) and `tags` (node, sink name, witness PC). Tags propagate
backwards through cycles, retaining the least PC per sink. Supply disjoint groups
of equivalent PCs in `copies` and reaching definition IDs in `definitions`.

## Ends

The partitioner combines compatible views. Array starts, fixed code, writes,
reserved ranges and loop evidence constrain boundaries. Each object records
its start, exclusive end, proof and alternative bounds. Sweeps stay separate.

## Index ranges

`Layout.values(site, flow=True)` reports executed values across equivalent
accesses. `Layout.values(site)` retains observations outside a supplied code
range. Inspect `contradicted` and `disagree` for conflicting evidence.
The last observed byte alone gives no proof of an allocation boundary.

## Record types

Parallel arrays sharing index definitions can form one record. Complementary
sink tags indicate candidate word fields. Inspect `extents.word_reason`.

## Overruns

`extent(pc, store)` returns (start, end, stride, reach, base) or None. Reach
is exclusive and can exceed the end. `overruns()` reports addresses outside
each view. `json()` uses inclusive last addresses in interval summaries.

## Pointers and address tables

`pointers()` reports indirect targets. `address_tables()` pairs split low and
high byte sources with shared reaching index definitions.

## Dispatch tables

`dispatch()` reconstructs targets from unique indexed operand sources at
compatible indices across the supplied start images.

## Declared tables

`declared(source, tables)` accepts a Declaration or its JSON form. Each table
has start and exclusive end, plus optional stride, name, fields and views.
`blocks` identifies block spans and `overruns` lists expected overrunning sites.
Inspect diagnostics for unplaced or contradictory evidence.
`declaration(layout)` exports inferred bounds.

## Presentation extents

`observed(accesses, code, touched, exclusions)` groups only adjacent addresses
touched by a common site. This presentation establishes no bounds.
`Layout.extents()` projects inferred objects. Mapped rows carry bank, region,
slot, direction and index. RAM presentation excludes mapped fetches and splits
whenever the supporting sites change.

## Test fixtures

`tests/accesses.json.gz` contains labels and normalized layout inputs derived
from the synthetic regression cases in the revision identified in NOTICE.
Each sample is a separate pair keyed by its test program name. Tests operate
directly on these inputs without requiring an assembler or certificate producer.
