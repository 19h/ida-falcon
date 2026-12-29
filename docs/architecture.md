[← Documentation home](../README.md) · [Firmware guide](getting-started/firmware.md) · [Falcon ISA](specifications/falcon/README.md)

# Analysis in IDA

Use this page to interpret a listing, diagnose missing references or consume
the processor module from an SDK client. The [instruction reference](specifications/falcon/README.md#instruction-index)
describes the encoded machine operations. This page describes what the IDB
can establish from the loaded bytes, mappings and existing cross-references.

## Reading the listing

```asm
mov         r1, 0x10
ld.b32      r2, D[r1+4]
st.b16      D[sp+r3*2], r4
bra         ne, loc_120
call        sub_140
mpopret     r3
```

- A suffix selects the operand width. The immediate in a memory expression
  is already in bytes. An index register carries an explicit scale when it
  exceeds one.
- `D[…]` denotes DMEM, including the stack. `I[…]` denotes Falcon I/O.
  An IDA data reference can exist even when the operand prints as an expression.
- `bra ne, loc_120` has one explicit operand. The condition precedes the
  target in the text. A fused branch adds two explicit comparison operands.
- IDA resolves code names and formats ordinary numbers, offsets, forced
  operands and stack variables. By default `extr` and `ins` ranges use
  decimal, inclusive endpoints. The examples in the ISA reference use the
  standalone formatter's hexadecimal spelling.

## Initial analysis

On `ev_newfile`, the [entry selection logic](../src/ida/entry.cpp) runs only
for raw binary inputs with automatic analysis enabled. It checks the
[mapped entry](getting-started/firmware.md#automatic-analysis) for loaded,
decodable bytes outside defined data and item tails. For an inferred start
it records the linear EA and instruction pointer, then calls
`auto_make_proc` to queue code and function creation. The normal IDA
analysis queues handle subsequent instructions and calls.

## Function discovery

Startup code often installs a handler or dispatches through a register.
A walk from the reset PC then misses entire call trees. For raw images,
the [discovery pass](../src/analysis/discovery.cpp) proposes additional
starts to `auto_make_proc`. IDA retains responsibility for instruction
creation, cross-references, function bounds and stack analysis.

The pass requires flow tracing and function creation at calls. It reads
only the fully initialized segment containing the start EA, up to 16 MiB
per image. It uses the active ISA profile and the same logical origin as
the [reference calculation](#code-references).

1. Index instructions at their decoded lengths. Restart at the known
   entry so a misaligned prefix cannot consume it. Defined data, rejected
   encodings and runs of at least eight `00` or `ff` bytes break the layout.
2. Consider the first instruction of a region and instructions following
   a transfer without fallthrough. Exclude direct branch destinations so
   an early return or unconditional jump does not split a routine at a
   local label. A candidate must end without fallthrough, and each direct
   transfer must land on an indexed instruction in the segment.
3. Use a direct call between distinct candidates as evidence for both
   starts. A constant written to `iv0`, `iv1` or `tv` can identify a
   handler. Constant tracking stops at transfers and branch targets.
4. Between supported starts in an uninterrupted run, include multi-instruction
   sequences ending in a return. The image entry can serve as one of those
   starts. An isolated unreferenced return supplies insufficient evidence.

These are heuristics for packed IMEM. Check inferred boundaries near inline
tables, shared epilogues and overlay calls. A transfer outside the segment
can suppress a candidate. Normal flow analysis from known entries remains
available. [Manual discovery](getting-started/firmware.md#rescan-an-existing-database)
uses the same rules and skips addresses already owned by a function. It
does not undefine items or persist an option to rescan on open.

## Code references

The adapter reads at most six bytes without crossing the current segment.
An unsuccessful decode returns zero to IDA. A speculative sanity check
also rejects a leading `00 00` pair to limit analysis of padding. Explicit
decoding can still succeed, for example on a v5 `mov r0, 0`.

```text
origin = get_imagebase()   when insn.cs == 0
       = to_ea(insn.cs, 0) otherwise

logical_pc = (insn.ea - origin) mod 2^32
target_ea  = origin + logical_target
```

The decoder resolves [relative branches](specifications/falcon/control-flow.md#relative-branches)
in the logical address space. IDA applies the origin once. A rebase changes
the displayed EA while preserving the displacement and logical target.

| Transfer | Target reference | Continuation |
| --- | --- | --- |
| Conditional branch | `fl_JN` | `fl_F` |
| Unconditional branch | `fl_JN` | None |
| Call | `fl_CN` | `fl_F` unless the resolved callee is known to be non-returning |
| Return, interrupt return, combined pop and return, `exit` | None | None |
| `trap`, `sleep`, ordinary instruction | No automatic vector edge | `fl_F` |

A jump or call target must be loaded, outside existing data and outside
item tails. Register-indirect transfers require a known value or a recognized
[switch](#switch-recognition). Flow never continues past the current segment.
An unresolved unconditional jump still ends the block. The ordinary flow
edge at `trap` represents the possible continuation after a handler returns.

## Data references

For a known base and, where applicable, a known index, form the byte address
in 32-bit arithmetic. Round DMEM addresses down to the access width. Keep
I/O addresses as computed. Use the [segment names](getting-started/firmware.md#map-dmem-and-io)
to translate the resulting logical address.

```text
offset = logical_address - segment_logical_origin
EA     = segment.start_ea + offset
```

Require a nonnegative offset and complete coverage through `offset + width`
in exactly one segment of the right space. A successful lookup gives `dr_R`
or `dr_W` and can create a typed item at an unknown address. Initialized
contents are unnecessary for an ordinary reference.

A forced operand suppresses the automatic data reference. Explicit offset
settings use IDA's offset handling first. SP-based operands use the frame
path below. For an unexplained missing reference, inspect those three cases
before following register definitions.

### Constant propagation

The [predecessor walk](../src/ida/emulation.cpp) uses existing code references.
It collects up to 32 nodes including the query, with at most four incoming
edges per node. A node at a function entry contributes no incoming state.
Only earlier fallthrough and near-jump predecessors are admitted. A back
edge, another edge kind or an exceeded budget discards the predecessor set
at that node. The traversal can still recover local definitions after it.

The [transfer functions](../src/analysis/constants.cpp) track one known
32-bit value or unknown per GPR. They replay the collected instructions
toward the query. A value survives a join only if all incoming paths agree.

| Effect | Operations |
| --- | --- |
| Set or copy | `clear`, `mov`, `movf`, `sethi` |
| Compute when sources are known | `neg`, `not`, `add`, `sub`, `and`, `or`, `xor`, `shl`, `shr` |
| Invalidate a destination | Loads and other unevaluated writes, all restored registers in multi-pop forms |
| Discard all GPR constants | Calls and software traps |

A narrow result requires known preserved bits in the old destination. The
walk does not read arbitrary memory, simulate predicates or carry values,
or retain a cache across IDB edits. Reanalysis can discover new references
as the graph fills in.

## Stack and frames

IDA uses a four-byte return-address size. A call has zero net stack delta at
its returning continuation. At the callee, the return PC occupies the top
word of the [descending stack](specifications/falcon/memory.md#stack-operations).
A known nonzero delta is recorded at the next instruction when IDA traces
SP in a function. A register-based SP adjustment or assignment has unknown
delta even if the source appears simple in the listing.

Frame discovery reads up to 16 instructions at function entry. It counts
consecutive `push` and `mpush` saves and accepts one following negative
immediate `add sp` as local allocation. For example, `mpush r3` followed by
`add sp, -0x20` accounts for 16 saved bytes and 32 local bytes. A different
instruction ends the scan. Verify split prologues and dynamic allocation
manually. There is no global argument or callee-save register convention.

A fixed `D[sp+disp]` can become a stack variable inside a function when
automatic stack variables are enabled and the operand has no user override.
An indexed `D[sp+rN*k]` stays an expression. Inspect the SP change at each
join before relying on the recovered frame.

## Switch recognition

The [recognizer](../src/ida/switch.cpp) accepts a zero-based, unsigned,
upper-bound check followed by a load of an absolute code address. This
example places the table at `D[0x20]`. The base definition may be earlier.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v5` | `0x20` | `01 20` | `mov r1, 0x20` |
| `v5` | `0x22` | `b0 24 01` | `cmpu.b32 r2, 0x1` |
| `v5` | `0x25` | `f4 0c 0b` | `bra a, 0x30` |
| `v5` | `0x28` | `bc 12 38` | `ld.b32 r3, D[r1+r2*0x4]` |
| `v5` | `0x2b` | `f9 34` | `bra r3` |

With `32 00 00 00 34 00 00 00` at `D[0x20]`, cases 0 and 1 target logical
PCs `0x32` and `0x34`. The branch at `0x25` selects `0x30` for every other
index. All three destinations must contain decodable instructions.

1. The compare, branch, load and indirect jump are contiguous. Each step
   after the compare has a unique fallthrough predecessor. Another incoming
   edge could bypass the bound.
2. The comparison uses the load index and an immediate last case from 1
   through 4095. The base register differs from the index. The load writes
   the jump register.
3. The base is a known dword-aligned value at the compare. One DMEM segment
   covers all `last + 1` little-endian dwords. Every table byte is loaded
   and outside code.
4. The default and each translated target are loaded, decodable, outside
   data and outside item tails. IDA receives the index, table, count, code
   origin and default in `switch_info_t`.

For relative entries, sparse keys or an alternative guard, verify the table
format before defining a switch manually.

## Inspect an instruction with IDAPython

After automatic analysis completes, pass the linear address of an instruction
head to this read-only query. It separates branch and call destinations
from ordinary flow and shows the register numbers reported by the processor.

```python
import ida_idp
import ida_ua
import idautils


def inspect_falcon(ea):
    insn = ida_ua.insn_t()

    if ida_ua.decode_insn(insn, ea) <= 0:
        raise ValueError(f"No instruction at {ea:#x}")

    print("Targets", [hex(dst) for dst in idautils.CodeRefsFrom(ea, False)])
    print("With flow", [hex(dst) for dst in idautils.CodeRefsFrom(ea, True)])
    print("Data", [hex(dst) for dst in idautils.DataRefsFrom(ea)])

    accesses = ida_idp.reg_accesses_t()
    if ida_idp.ph_get_reg_accesses(accesses, insn, 0) == 1:
        print("Registers", sorted({item.regnum for item in accesses}))
```

In the switch example, `inspect_falcon(0x25)` shows one explicit target,
`0x30`. Including flow adds `0x28`. For the [GT 640 PMU entry](getting-started/firmware.md#why-a-long-call-is-insufficient),
`inspect_falcon(0xa)` shows a call to `0x9e`.

The [integration test](../tests/ida/smoke.py) also checks that `mpush r3`
reports register numbers `0, 1, 2, 3, 20`.
GPRs occupy numbers 0 through 15. Add 16 to a [special-register slot](specifications/falcon/registers.md#special-registers)
to obtain its IDA register number. `sp` is slot 4.

## SDK representation

The [IDA adapter](../src/ida/analysis.cpp) assigns an `itype` to each
instruction **form**. This distinguishes a read/write `add` destination from
a write-only one. Form numbers are build-local. Use the
[description](../include/falcon/decoder.hpp) to recover the operation and
access modes. The canonical feature flags describe explicit operands.

| Field | Meaning |
| --- | --- |
| `insn_t::size` | Encoded byte count |
| `auxpref` | Operand width in bytes, zero for unsized forms |
| `insnpref` | Condition code, `0x0e` for unconditional forms |
| `o_reg` | GPR, special register or command register. Use the width above for sized operations. |
| `o_near` | Code operand. Resolve with `to_ea(insn.cs, op.addr)`. |
| `o_displ` | Base in `reg`, byte displacement in `addr`, transfer width in `dtype` |
| `o_imm` | Immediate value, flag number or packed bitfield in `value` |
| `offb` | Byte offset of the encoded operand field where recorded |
| `specflag1…4` | Operand kind, index register, scale and space, respectively |
| `specval` | Signed display for ordinary immediates |

Use `ev_get_reg_accesses` for bit ranges and implicit reads and writes,
including carry, predicates, PC, SP and transfer registers. The
[effect model](../src/analysis/effects.cpp) reports sized explicit registers
at the operation width. Address registers are full-width reads. Explicit
flag selectors narrow the range to one bit. A dynamic selector can require
a whole-register access. See the [evidence limits](specifications/falcon/sources.md)
for partial writes and unmodeled hardware state.
