[← Documentation home](../../../README.md) · [Firmware guide](../../getting-started/firmware.md) · [IDA analysis](../../architecture.md)

# Falcon instruction set architecture

This specification covers the instruction streams recognized by the Falcon
processor module for IDA Pro. Use the [opcode maps](encoding.md#opcode-maps)
to start from bytes, the index below to start from a listing, and the
[register map](registers.md) to trace implicit state.

The encoding tables specify the module's acceptance rules. The operation
descriptions reconstruct the machine model from the [published references
and implementation evidence](sources.md). Where that evidence stops, the
individual entries identify the limits of static analysis.

## Instruction index

| Family | Mnemonics |
| --- | --- |
| [Carry and borrow](alu.md#addition-and-subtraction) | `add`, `adc`, `sub`, `sbb` |
| [Shifts](alu.md#shifts) | `shl`, `shr`, `sar`, `shlc`, `shrc` |
| [Comparisons](alu.md#comparisons) | `cmpu`, `cmps`, `cmp` |
| [Unary operations](alu.md#unary-operations) | `not`, `neg`, `movf`, `mov`, `hswap`, `clear`, `setf` |
| [Immediate moves](alu.md#immediate-moves) · [Special-register moves](registers.md#special-register-moves) | `mov`, `sethi` |
| [Products and division](integer.md#products-and-division) | `mulu`, `muls`, `div`, `mod` |
| [Boolean operations](integer.md#boolean-operations) | `and`, `or`, `xor` |
| [Extension and bitfields](integer.md#extension-and-bitfields) | `sext`, `extr`, `extrs`, `ins` |
| [Individual bits and predicates](integer.md#individual-bits-and-predicates) | `xbit`, `bset`, `bclr`, `btgl`, `setp` |
| [Data addressing](memory.md#loads-and-stores) | `ld`, `st` |
| [Stack operations](memory.md#stack-operations) | `push`, `pop`, `add sp`, `mpush`, `mpop`, `mpopret`, `mpopadd`, `mpopaddret` |
| [Conditions](control-flow.md#relative-branches) · [Fused comparisons](control-flow.md#fused-compare-and-branch) | `bra`, `bra.b8`, `bra.b16`, `bra.b32` |
| [Jumps, calls and returns](control-flow.md#absolute-and-indirect-transfers) | `bra`, `lbra`, `call`, `lcall`, `ret`, `exit` |
| [Interrupts, traps and sleep](exceptions.md) | `iret`, `trap`, `sleep` |
| [I/O](system.md#io-instructions) | `iord`, `iords`, `iowr`, `iowrs` |
| [External transfers](system.md#external-transfers) | `xcld`, `xdld`, `xdst`, `xcwait`, `xdwait`, `xdfence` |
| [IMEM translation](system.md#imem-translation) | `itlb`, `ptlb`, `vtlb` |
| [Command selector table](coprocessor.md#command-selectors) | `cxset` and all direct and indirect command mnemonics |

## Revision conventions

**All** means the five profiles in this table. **Legacy** means v0, v3 and
v4. **Modern** means v5 and v6. A minimum such as **v3+** includes all later
profiles in the table. The revisions describe decoder choices. An engine
may implement only a subset of the facilities named by a profile.

| Profile | IDA name | Inventory | Differences relevant to decoding |
| --- | --- | --- | --- |
| v0 | `falcon0` | `fuc0` | Early flag rules, `movf`, no `cmp` or signed relational branch group |
| v3 | `falcon3` | `fuc3` | `setf`, `cmp`, signed branches, division, bitfields, TLB queries and synchronous I/O stores |
| v4 | `falcon4` | `fuc4` | Adds long transfers and two named flag selectors to the legacy layout |
| v5 | `falcon` | `fuc5` | Reassigns primary bytes, shortens register operations and adds fused branch and stack forms |
| v6 | `falcon6` | `fuc6` | Extends the named special-register set. Unknown v6 selectors remain undecoded. |

Optional command recognition is independently selectable. The [firmware guide](../../getting-started/firmware.md#choose-a-profile)
shows how to test a revision against a real entry sequence.

## Reading an entry

In the form tables, an operand list follows assembly order. A destination
normally comes first. Stores put the memory destination first. The family
text specifies read/modify/write operands, tests and implicit effects.

For example, `98 12 01` on v5 selects `S18`, a load. The size field is
`10₂`, so the transfer is four bytes. Byte one supplies base `r1` and
destination `r2`. Byte two specifies one element. The listing therefore
reads `ld.b32 r2, D[r1+4]`.

The example tables give a **logical PC**, instruction bytes in increasing
address order and the [standalone disassembly](../../../src/formatting/assembly.cpp).
IDA can substitute labels and uses decimal for scales and bit ranges.
Each row can be decoded independently. No assembler is required.
