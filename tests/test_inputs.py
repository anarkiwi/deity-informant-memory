"""Layout input domains, contradictions, mapped sites and serialization."""

import pickle

import msgspec
import pytest

from deity_informant_ir import Address, Site, Span
from samples import inputs
from deity_informant_memory import (
    Access,
    Base,
    Instruction,
    Mapped,
    MemoryInput,
    Range,
    Transfer,
    layout,
    observed,
    declared,
)
from deity_informant_memory.cells import cells
from deity_informant_memory.program import Flow


def inst(**kwargs):
    return Instruction(Site(Address("bus", 3), "flat", 0), 2, **kwargs)


def test_wrapped_site_and_contradiction():
    pc = 3
    i = inst(accesses=(Access(0, False, (0, 7)),), modulus=8)
    lay = layout(
        MemoryInput(
            32,
            4,
            (i,),
            bases=(Base(pc, False, 0, ((7, 0), (7, 1)), 1),),
            indices=((pc, Range((0,), ("guard",))),),
            stored=(0, 7),
        )
    )
    assert lay.site[pc, False]["wrapped"] == {0}
    assert lay.contradicted == [{"site": "R$0003", "outside": [1]}]
    assert lay.extent(pc, False) == (7, 8, 1, 8, 7)
    assert lay.overruns()[0].past == [0]
    assert cells(lay).mask().shape == (32,)
    assert lay.range_json()[0]["why"] == ["guard"]


def test_mapped_rows():
    rows = tuple(
        Mapped(bank, 2048, store, 0, 0xA000, space, 0xA000 + i, i)
        for bank, store, space, indices in (
            (7, False, "rom", [0, 1, 2]),
            (7, True, "ram", [0, 1, 3]),
            (6, False, "ram", [0, 2, 4]),
        )
        for i in indices
    )
    lay = layout(MemoryInput(65536, 256, (), mapped=rows, mapped_fetches=(0xA001,)))
    assert [(r["bank"], r["space"], r["stride"], r["indices"]) for r in lay.mapped] == [
        (6, "ram", 2, [0, 2, 4]),
        (7, "rom", 1, [0, 1, 2]),
        (7, "ram", 1, [0, 1]),
        (7, "ram", 1, [3]),
    ]
    assert lay.extents() == [
        {"start": 40960, "end": 40961, "stride": 1, "kind": "bytes", "high": None}
    ]


def test_observation_joins_only_one_sites_data():
    rows = observed({(0, False): (0, 1, 2, 3), (1, True): (4, 5, 6, 7)}, [2], range(8), [(5, 7)])
    assert [(r["start"], r["end"]) for r in rows] == [(0, 2), (3, 4), (4, 5), (7, 8)]


def test_roundtrip():
    source, _ = inputs("PARALLEL")
    after = layout(msgspec.json.decode(msgspec.json.encode(source), type=MemoryInput))
    assert pickle.loads(pickle.dumps(after)).json() == layout(source).json()


def test_flow_cycles_keep_minimum_witness():
    graph = Flow()
    graph.edge(1, 2)
    graph.edge(2, 1)
    graph.edge(2, 3)
    graph.types({1: {"index": 4}, 3: {"index": 2, "alo": 6}})
    assert graph.tagwhy[1] == graph.tagwhy[2] == {"index": 2, "alo": 6}


@pytest.mark.parametrize(
    "source",
    [
        MemoryInput(0, 4, ()),
        MemoryInput(32, 4, (inst(), inst())),
        MemoryInput(3, 2, (inst(),)),
        MemoryInput(32, 4, (inst(modulus=2),)),
        MemoryInput(32, 4, (inst(transfer=Transfer((4,), (0, 1))),)),
        MemoryInput(32, 4, (), bases=(Base(3, True, 0, (), 1),)),
        MemoryInput(32, 4, (inst(modulus=8),), bases=(Base(3, True, 0, ((8, 3),), 1),)),
        MemoryInput(32, 4, (), indices=((3, Range((1, 0))),)),
        MemoryInput(32, 4, (), images=(b"",)),
        MemoryInput(32, 4, (), volatile=(Span(Address("bus", 31), 2),)),
        MemoryInput(32, 4, (), stored=(-1,)),
    ],
)
def test_invalid_domain(source):
    with pytest.raises(ValueError):
        layout(source)


def test_declaration_must_fit_address_space():
    with pytest.raises(ValueError):
        declared(MemoryInput(32, 4, ()), {"tables": [{"start": 28, "end": 33}]})
