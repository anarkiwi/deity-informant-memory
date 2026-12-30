# Deity Informant Memory

Infer memory objects, record fields, overrun entries and dispatch tables from resolved
execution evidence. Python 3.12+ on Linux.

```sh
pip install deity-informant-memory
```

```python
from deity_informant_ir import Address, Site
from deity_informant_memory import Base, Instruction, MemoryInput, layout

read = Instruction(Site(Address("bus", 3), "flat", 0), length=2, modulus=32)
site = Base(3, False, 0, ((16, 0), (16, 1)), node=1)
result = layout(MemoryInput(32, 4, (read,), bases=(site,)))
print(result.extent(3, False))
```

See [layout and inputs](docs/extents.md) and [cell decisions](docs/cells.md).
