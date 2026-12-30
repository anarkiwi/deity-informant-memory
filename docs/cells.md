# Cell decisions

`deity_informant_memory.cells.cells(layout, candidates=None)` classifies
stored bytes by default. Supply a boolean NumPy array of the memory size to
restrict or extend that set. Volatile and reserved regions remain excluded.

Constant accesses can select scalars. Equivalent instructions reaching distinct
single addresses can identify fields of repeated records. Conflicting access
families lose eligibility together. Indexed and pointer accesses carry separate
reasons in the returned `why` array. Use `because.because(layout, cells, address)`
for witnesses.

`unread` records stores with no load. Implied pointer reads count as loads.
Mirrors identify stores that an overrunning load can see. Inspect `unmirrorable`
before relying on a mirrored representation.

`cells.synth_bounds(layout)` combines object and field addresses from all
candidate bytes, dispatch targets and indexed load tables.
