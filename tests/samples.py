"""Resolved synthetic layouts. No emulator is used by the layout tests."""

import gzip
from pathlib import Path

import msgspec

from deity_informant_memory import MemoryInput, declared, layout

_SAMPLES = msgspec.json.decode(
    gzip.decompress(Path(__file__).with_name("accesses.json.gz").read_bytes()),
    type=dict[str, tuple[dict[str, int], MemoryInput]],
)


def inputs(name):
    labels, source = _SAMPLES[name]
    return source, labels


def layout_of(name):
    source, labels = inputs(name)
    return layout(source), labels


def declared_of(name, tables):
    source, labels = inputs(name)
    return declared(source, tables(labels)), labels


def object_at(lay, addr):
    """The object of ``lay`` starting at ``addr``."""
    return only([o for o in lay.objects if o["start"] == addr])


def only(xs):
    """The one item of ``xs``."""
    assert len(xs) == 1, xs
    return xs[0]
