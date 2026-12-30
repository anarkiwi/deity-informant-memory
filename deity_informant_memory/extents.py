"""Table extents from certified run facts (docs/extents.md).

Each indexed absolute access with one base reads or writes a table; a table ends where the facts
prove the next object starts (an index family's next array, a contradicting use, code, a loop
bound), else at the bytes its accesses reach. An access past its table's extent overruns it.
"""

from . import mapped
from .declaration import Declaration, Declared, Span, declaration
from .layout import Layout, Overrun
from .partition import BEGINS, PROOFS, SITE_ENDS, Table, gcd_stride
from .program import KINDS, Flow, Program
from .program import kind, label
from .records import stem, word_reason, words
from .report import ENTRIES, observed

__all__ = [
    "BEGINS",
    "ENTRIES",
    "KINDS",
    "NONE",
    "PROOFS",
    "SITE_ENDS",
    "Declaration",
    "Declared",
    "Flow",
    "Layout",
    "Overrun",
    "Program",
    "Span",
    "Table",
    "declaration",
    "declared",
    "gcd_stride",
    "kind",
    "label",
    "layout",
    "observed",
    "stem",
    "word_reason",
    "words",
]

#: A lift's ``tables`` for no table detection: the lift uses no extent objects.
NONE = "none"


def layout(source):
    """Infer a layout over resolved memory facts."""
    program = Program(source)
    result = Layout(program, program.indices)
    result.mapped = tuple(mapped.indexed(source.mapped))
    result.mapped_fetches = frozenset(source.mapped_fetches)
    return result


def declared(source, tables):
    """Use declared tables, retaining contradictions and overruns."""
    decl = tables if isinstance(tables, Declaration) else Declaration.from_json(tables)
    program = Program(source)
    return Declared(program, decl, program.indices)
