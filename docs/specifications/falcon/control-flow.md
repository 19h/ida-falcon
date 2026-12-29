[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# Control flow

Let `P` be the logical address of the **first byte** and `next = P + length`.
The module computes both continuations and relative targets with 32-bit
address arithmetic. An engine can implement fewer PC bits. Translate the
logical result to an [IDA address](../../architecture.md#code-references)
after the PC calculation.

## Relative branches

| Encoding | Bytes | Displacement | Taken | Fallthrough |
| --- | ---: | --- | --- | --- |
| `f4.q=cc` | 3 | `s8` | `P + s8` | `P + 3` |
| `f5.q=cc` | 4 | `s16` | `P + s16` | `P + 4` |

`cc` occupies the low six bits of `b1`. In this group it lies between `00`
and `1f`. The signed displacement is a byte count and includes no adjustment
for instruction length. A displacement of zero branches to the instruction
itself when taken.

| `cc` | Listing | Taken when | Profiles |
| --- | --- | --- | --- |
| `00–07` | `p0`…`p7` | Corresponding predicate is set | All |
| `08` | `b` | `C` | All |
| `09` | `o` | `O` | All |
| `0a` | `s` | `S` | All |
| `0b` | `e` | `Z` | All |
| `0c` | `a` | Both `C` and `Z` are clear | All |
| `0d` | `be` | `C` or `Z` | All |
| `0e` | Omitted | Always, no fallthrough | All |
| `0f` | — | No form | — |
| `10–17` | `!p0`…`!p7` | Corresponding predicate is clear | All |
| `18` | `ae` | `!C` | All |
| `19` | `no` | `!O` | All |
| `1a` | `ns` | `!S` | All |
| `1b` | `ne` | `!Z` | All |
| `1c` | `g` | `S == O` and `!Z` | v3+ |
| `1d` | `le` | `S != O` or `Z` | v3+ |
| `1e` | `l` | `S != O` | v3+ |
| `1f` | `ge` | `S == O` | v3+ |

The [older branch description](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/branch.rst)
also calls `b`, `ae`, `e`, `ne` and `be` by their flag-oriented names
`c`, `nc`, `z`, `nz` and `na`. A branch reads the selected flags without
changing them. Check the [flag producer](alu.md#comparisons) before
interpreting the condition as a signed or unsigned relation.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v0` | `0x100` | `f4 1b fc` | `bra ne, 0xfc` |
| `v3` | `0x100` | `f5 1e f0 ff` | `bra l, 0xf0` |
| `v5` | `0x100` | `f4 13 0c` | `bra !p3, 0x10c` |
| `v5` | `0x100` | `f4 0e 00` | `bra 0x100` |
| `v5` | `0x2` | `f4 0b fc` | `bra e, 0xfffffffe` |

In the first row `0xfc` encodes `−4`. The taken edge reaches `0xfc` and
the other edge reaches `0x103`. The last row illustrates decoder wraparound.
Whether an engine can fetch that target depends on its code map.

## Fused compare and branch

Modern `S33.1=n` displays `bra.bW H, immediate, condition, target`. It
compares the sized register value directly with the encoded unsigned
immediate. Treat `e` and `ne` as local equality tests. IDA records neither a
read of incoming `Z` nor an arithmetic flag definition for this operation.

| `n` for `e` | `n` for `ne` | Immediate | Displacement | Bytes |
| --- | --- | --- | --- | ---: |
| `0` | `4` | `u8` | `s8@3` | 4 |
| `9` | `d` | `u8` | `s16@3` | 5 |
| `a` | `e` | `u16` | `s8@4` | 5 |
| `b` | `f` | `u16` | `s16@4` | 6 |

The displacement comes immediately after the comparison constant. Add it
to `P` for all four layouts. Only the listed selectors are recognized.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v5` | `0x100` | `33 20 7f 10` | `bra.b8 r2, 0x7f, e, 0x110` |
| `v5` | `0x100` | `73 29 7f 10 01` | `bra.b16 r2, 0x7f, e, 0x210` |
| `v5` | `0x100` | `b3 1e 34 12 fe` | `bra.b32 r1, 0x1234, ne, 0xfe` |
| `v6` | `0x100` | `b3 1f 34 12 fe ff` | `bra.b32 r1, 0x1234, ne, 0xfe` |

The [reference decoder](https://github.com/envytools/envytools/blob/f102b823/envydis/falcon.c)
marks this family as unverified. The [SLEIGH implementation](https://github.com/aleph-void/AV-Ghidra-SLEIGH-NVIDIA-Falcon/blob/bbe4fa4/data/languages/sized_include.sinc)
models direct comparison. The encoding and displayed values are testable
independently of the exact silicon flag effects or handling of an immediate
wider than the selected operand.

## Absolute and indirect transfers

The absolute fields are unsigned logical byte addresses. They replace the
PC without preserving any high bits of `P`. Register forms take the address
from the full GPR. IDA prints both absolute and relative jumps as `bra`
when no long-form mnemonic is present. Inspect the bytes to distinguish them.

| Encoding | Bytes | Assembly | Profiles |
| --- | ---: | --- | --- |
| `f4.q=20` | 3 | `bra u8` | All |
| `f5.q=20` | 4 | `bra u16` | All |
| `f9.1=4` | 2 | `bra H` | All |
| `3e` | 4 | `lbra u24@1` | v4+ |
| `f4.q=21` | 3 | `call u8` | All |
| `f5.q=21` | 4 | `call u16` | Legacy |
| `f3` | 3 | `call u16@1` | Modern |
| `f9.1=5` | 2 | `call H` | All |
| `7e` | 4 | `lcall u24@1` | v4+ |

A branch replaces `pc`. A call first saves `next` as a dword on the
[DMEM stack](memory.md#stack-operations), then transfers to its target.
For a four-byte `lcall` at `0x120`, the saved return address is `0x124`.
Long transfers extend the encoded address field. The stack slot stays
four bytes wide.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v3` | `0x120` | `f5 21 34 12` | `call 0x1234` |
| `v5` | `0x120` | `f3 34 12` | `call 0x1234` |
| `v4` | `0x120` | `7e 56 34 12` | `lcall 0x123456` |
| `v6` | `0x120` | `f9 a4` | `bra r10` |

## Returns and exit

| Encoding | Bytes | Assembly | Effect |
| --- | ---: | --- | --- |
| `f8.1=0` | 2 | `ret` | Pop the dword at `D[sp]` into `pc` and increment `sp` by four |
| `f8.1=1` | 2 | `iret` | Pop the return PC and [restore interrupt enables](exceptions.md#interrupt-return) |
| `f8.1=2` | 2 | `exit` | Stop execution and signal the engine's exit event |

All three end the current block. The [modern pop-and-return forms](memory.md#multiple-register-forms)
also terminate the block. `exit` leaves no caller continuation through a
stack pop. For the distinction between stopping and waiting for an interrupt,
see [sleep](exceptions.md#sleep) and the [processor state model](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/proc.rst).
