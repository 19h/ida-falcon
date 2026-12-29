[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# Interrupts, traps and sleep

Use the vector registers to identify handler entry points. An asynchronous
interrupt uses `iv0` or `iv1`. A synchronous trap uses `tv`. Their saved PC
and flag behavior determine which instruction can resume after the handler.

| Encoding | Bytes | Assembly | Availability |
| --- | ---: | --- | --- |
| `f8.1=1` | 2 | `iret` | All |
| `f8.1=8/9/a/b` | 2 | `trap 0/1/2/3` | Decoded on all, documented on v3+ |
| `f4.q=28` | 3 | `sleep F` | All, subject to [flag validity](registers.md#flags) |

The sequence below follows the [interrupt and trap reference](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/intr.rst).
Engine interrupt controllers, routing, priority and event acknowledgement
require the engine register map.

## Interrupt entry

An eligible interrupt routed to vector `i` requires the corresponding
`ie` bit. For the two documented vectors, the handler sees the following
state transition.

1. Save the interrupted PC on the descending stack as a dword.
2. Copy `ie0` and `ie1` to `is0` and `is1`. Clear both enables.
3. Transfer control to `iv0` or `iv1` according to the selected vector.

The v4+ model also saves and clears bit 18 using bit 22 as its saved copy.
Other v4+ state is incompletely documented. Saved enables are fields of
`flags`, separate from the stack word. A nested handler can overwrite
them. Inspect explicit changes to `flags` when reconstructing nesting.

## Trap entry

Software `trap` encodes a two-bit **reason**, `b1 & 3`. All four reasons
enter through the same `tv`. The software instruction advances the PC by
two before entering the trap mechanism. A faulting instruction generally
supplies its own PC. This distinction matters when reconstructing a retry
or resumption path.

The published model stops the engine on a second trap while `ta` is set.
Otherwise it sets `ta`, records status where present, pushes the trap PC
and enters `tv`. On v4+ the model also saves and disables the interrupt
enables before the push. Evidence for the same behavior on earlier trap
entry is incomplete.

On v3+, `tstatus[19:0]` holds the trap PC within the implemented address
width. `tstatus[23:20]` holds the reason. Keep the two fields separate
when recovering a handler's dispatch.

| Reason, hex | Meaning |
| --- | --- |
| `0–3` | Software trap argument |
| `8` | Invalid opcode |
| `a` | No matching virtual IMEM page |
| `b` | Multiple matching virtual IMEM pages |
| `f` | Breakpoint |

Unlisted reasons are unspecified here. A decoder error alone provides no
evidence of an executed invalid-opcode trap.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v4` | `0x120` | `f8 0a` | `trap 0x2` |
| `v4` | `0x220` | `f8 01` | `iret` |

For the first row, the software continuation is `0x122` and the reason
is 2. In the described layout the low 24 status bits are `0x200122`.
The handler address comes from `tv`, independently of the reason.

## Interrupt return

`iret` consumes the top dword as the PC, increases `sp` by four and
restores the enable bits from their saved copies. The v4+ access model
includes the bit 22 to bit 18 transfer. There is no modeled automatic
restore of arbitrary GPRs, arithmetic flags or predicates. Check the
handler's explicit treatment of `ta` before inferring how it leaves trap
state. A plain `ret` has no interrupt-enable restore.

## Sleep

`sleep F` tests the selected flag. When clear, execution continues at the
next instruction. When set, the processor waits for an eligible interrupt.
The [sleep description](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/proc.rst)
places the interrupted PC at the **sleep instruction**, so returning
can immediately sleep again if the flag remains set.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v3` | `0x80` | `f4 28 02` | `sleep p2` |
| `v4` | `0x80` | `f4 28 12` | `sleep ie2` |

For the first example, inspect writes to `p2` in the handler and any whole
`flags` restores. A control-flow graph showing a successor at `0x83` says
nothing about when the wait completes.

## Analysis in IDA

IDA keeps the possible continuation at a software trap or sleep. It does
not infer asynchronous vector edges. For v3+ `trap`, the
[register-access model](../../../src/analysis/effects.cpp) reports PC, SP,
`tv`, `tstatus` and `ta`, plus the enable and save fields on v4+. It
discards propagated GPR constants across a trap. The v0 decoder accepts
the software encoding for compatibility with the reference disassembler,
with no v3 trap effects assigned.

When a vector is installed by `mov iv0, rN`, `mov iv1, rN` or `mov tv, rN`,
recover the logical value at that write and translate it with the active
[code origin](../../architecture.md#code-references). Confirm the handler
belongs to the same resident image before defining a function.
