[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# I/O, external transfers and IMEM

Three kinds of address occur in this chapter. `I[…]` is an engine I/O
address. A transfer uses an external port and address paired with a local
address. An instruction fetch on a paged core uses a virtual PC. Keep
these separate when annotating register values in IDA.

## I/O instructions

I/O operations move a 32-bit word. In the effective address the base is
a byte address and the index counts dwords. The low two address bits
should be zero. No arithmetic flags are updated in the model.

| Encoding | Bytes | Assembly | Profiles |
| --- | ---: | --- | --- |
| `ce` | 3 | `iords L, I[H + u8*4]` | All |
| `cf` | 3 | `iord L, I[H + u8*4]` | All |
| `ff.2=e` | 3 | `iords T, I[H + L*4]` | All |
| `ff.2=f` | 3 | `iord T, I[H + L*4]` | All |
| `d0` | 3 | `iowr I[H + u8*4], L` | Legacy |
| `d1` | 3 | `iowrs I[H + u8*4], L` | v3, v4 |
| `f6` | 3 | `iowr I[H + u8*4], L` | Modern |
| `f7` | 3 | `iowrs I[H + u8*4], L` | Modern |
| `fa.2=0` | 3 | `iowr I[H], L` | All |
| `fa.2=1` | 3 | `iowrs I[H], L` | v3+ |

The [I/O reference](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/io.rst)
describes `iowr` as a queued write and `iowrs` as waiting for the write
to complete before the next instruction. Both read forms write a dword to
the destination GPR. The precise ordering distinction between `iord` and
`iords` remains unresolved. Register-specific side effects also require
the engine register map.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v0` | `0x0` | `cf 12 20` | `iord r2, I[r1+0x80]` |
| `v3` | `0x0` | `ff 12 3e` | `iords r3, I[r1+r2*0x4]` |
| `v4` | `0x0` | `d1 12 04` | `iowrs I[r1+0x10], r2` |
| `v5` | `0x0` | `f7 12 04` | `iowrs I[r1+0x10], r2` |

### Falcon I/O versus host MMIO

An engine's host BAR offset and its Falcon I/O address can follow different
layouts. In the older indexed layout the engine-relative host offset `X`
maps to `(X << 6) + (HOST_IO_INDEX << 2)` for the shared window.
Some registers ignore the index. Other engines use a direct mapping.
For instance, with index zero, host offset `0x110` maps to `I[0x4400]`
under the indexed convention. Confirm the engine layout before importing
host register names.

The module keeps Falcon byte addresses in [`IO` segments](../../getting-started/firmware.md#map-dmem-and-io).
It applies no BAR base, index alias folding or implicit DMEM alignment
to an I/O reference.

## External transfers

The [transfer controller](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/xfer.rst)
queues requests. A submit reads both GPRs. The register holding the local
address is a request parameter, even on a load. An instruction following
the submit can execute before the destination is ready.

| Encoding | Bytes | Assembly | Direction | Base | Port in `xtargets` |
| --- | ---: | --- | --- | --- | --- |
| `fa.2=4` | 3 | `xcld H, L` | External → physical IMEM | `xcbase` | Bits 2…0 |
| `fa.2=5` | 3 | `xdld H, L` | External → DMEM | `xdbase` | Bits 10…8 |
| `fa.2=6` | 3 | `xdst H, L` | DMEM → external | `xdbase` | Bits 14…12 |

For the ordinary transfer model on all profiles, unpack the source
registers as follows. Evaluate the shifted base at sufficient precision
to retain the upper bits.

```text
external_offset  = H
external_address = (base << 8) + external_offset
local_address    = L & 0xffff
size_code        = (L >> 16) & 7
```

- A data request transfers `4 << size_code` bytes for size codes 0 through
  6. The external offset and local address must be aligned to the transfer
  size. Code 7 has no size assigned here.
- A code load transfers one `0x100`-byte page. The size field is ignored.
  On paged cores, the external offset also supplies the virtual code
  address and the low half of `L` gives the physical destination. The
  mapping may be busy before completion.
- The port determines the external address space. The formula gives an
  address in that space. The module cannot infer a host physical address,
  backing file offset or a role for the v6 secondary bases from it alone.

For example, `xdld r1, r2` with `xdbase = 0x1234`, `r1 = 0x80` and
`r2 = 0x00040200` requests 64 bytes at external address `0x123480` into
`D[0x200…0x23f]` on the data-load port. Both offsets satisfy the alignment
requirement.

| Encoding | Bytes | Assembly | Interpretation |
| --- | ---: | --- | --- |
| `f8.1=3` | 2 | `xdwait` | Wait for outstanding data loads and stores |
| `f8.1=6` | 2 | `xdfence` | Recognized fence. Exact ordering and completion guarantees are unresolved. |
| `f8.1=7` | 2 | `xcwait` | Wait for outstanding code loads |

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v5` | `0x40` | `fa 12 05` | `xdld r1, r2` |
| `v5` | `0x43` | `f8 03` | `xdwait` |
| `v5` | `0x45` | `fa 34 04` | `xcld r3, r4` |
| `v5` | `0x48` | `f8 07` | `xcwait` |

IDA records implicit reads of the selected base and `xtargets`. It does
not materialize DMA writes, track the queue, recover overlays or create
a data reference from a request parameter.

## IMEM translation

On v3+ the [documented page model](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/vm.rst)
associates a virtual page tag and state with each physical IMEM page.
A page covers 256 bytes. For a virtual byte address `V` the tag is
`V >> 8` within the implemented virtual width. The byte offset is
`V & 0xff`. Any nonzero page state participates in tag matching. A busy
page can therefore have a mapping before it is ready for execution.

| Encoding | Bytes | Assembly | Input in `H` | Result |
| --- | ---: | --- | --- | --- |
| `fe.2=2` | 3 | `ptlb L, H` | Physical **page index** | Virtual tag and state in `L` |
| `fe.2=3` | 3 | `vtlb L, H` | Virtual **byte address** | Physical index, state and match status in `L` |
| `f9.1=8` | 2 | `itlb H` | Physical **page index** | Invalidate the selected entry where permitted |

The referenced model uses 24-bit query parameters. `itlb` has no GPR
destination. The documented invalidation excludes pages marked secret.

| Result bits | `ptlb` | `vtlb` |
| --- | --- | --- |
| 7…0 | Zero | Physical page index, meaningful on a unique match |
| 23…8 | Virtual page index | Zero |
| 24 | Usable | Usable on any matching entry |
| 25 | Busy | Busy on any matching entry |
| 26 | Secret | Secret on any matching entry |
| 30 | Zero | More than one match |
| 31 | Zero | No match |

A lookup reports match status. Instruction fetch with no unique mapping
can instead cause a [trap](exceptions.md#trap-entry). Test status before
using an index. The index zero is a valid physical page.

For example, `vtlb` of `0x1234` returning `0x01000005` indicates a unique
usable physical page 5. Byte offset `0x34` gives physical address `0x534`.
The reverse query `ptlb` with input `5` would report `0x01001200` in
the same mapping. A flat IDB built from the physical bytes must still put
that instruction at logical `0x1234` if absolute branches are to resolve.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v3` | `0x0` | `fe 12 03` | `vtlb r2, r1` |
| `v3` | `0x0` | `fe 12 02` | `ptlb r2, r1` |
| `v3` | `0x0` | `f9 18` | `itlb r1` |
