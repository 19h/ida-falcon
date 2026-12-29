[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# Optional command unit

This chapter specifies instruction recognition and operand presentation.
Enable the [processor option](../../getting-started/firmware.md#optional-command-unit)
when the engine provides the unit. The core library requires a
`Profile` with `coprocessor = true`. Recognition is available independently
of the revision. The module does not execute commands or infer their
internal state transitions.

## Prefixes

Let `W = b0 + (b1 << 8) + (b2 << 16) + (b3 << 24)` for the four-byte
form. Bit positions below refer to that little-endian word. The
[reference decoder](https://github.com/envytools/envytools/blob/f102b823/envydis/falcon.c)
and [module catalogue](../../../src/decoder/unsized.inc) separate direct
commands, indirect commands and stream selectors.

| Encoding | Bytes | Additional test | Decoded form |
| --- | ---: | --- | --- |
| `f4.q=3c` | 3 | — | `cxset u8` |
| `f5.q=3c` | 4 | `W[31] = 0` | `cxset u8`, argument in `b2` alone |
| `f5.q=3c` | 4 | `W[31] = 1` | Direct command, selector `W[30:26]` |
| `f2.1=c` | 3 | — | Indirect command, selector `b2 & 31`, operand `H` |

A four-byte `cxset` consumes all four bytes even though only `b2` prints.
In the indirect form, `H` is the only explicit operand and is read as a
GPR. A direct command uses the following overlapping fields according
to its selector.

| Symbol | Selector | Operand |
| --- | --- | --- |
| `A` | `W[18:16]` | Command register `c0`…`c7` |
| `B` | `W[22:20]` | Command register `c0`…`c7` |
| `K` | `W[25:20]` | Unsigned six-bit immediate |

## Command selectors

The selector is hexadecimal. The operand column applies to the direct
form. The access column describes IDA's treatment of the **first direct
operand**. Every second operand is read. A dash denotes an absent operand.
Unlisted selectors have no decoded command.

| Selector | Direct | Operands | First access | Indirect with `H` |
| --- | --- | --- | --- | --- |
| `01` | `cmov` | `A, B` | Write | `cimov` |
| `02` | `cxsin` | `A` | Write | `cixsin` |
| `03` | `cxsout` | `A` | Read | `cixsout` |
| `04` | `crnd` | `A` | Write | `cirnd` |
| `05` | `cs0begin` | `K` | Read | `cis0begin` |
| `06` | `cs0exec` | `K` | Read | `cis0exec` |
| `07` | `cs1begin` | `K` | Read | `cis1begin` |
| `08` | `cs1exec` | `K` | Read | `cis1exec` |
| `0a` | `cchmod` | `A, K` | Read/write | `cichmod` |
| `0b` | `cxor` | `A, B` | Read/write | `cixor` |
| `0c` | `cadd` | `A, K` | Read/write | `ciadd` |
| `0d` | `cand` | `A, B` | Read/write | `ciand` |
| `0e` | `crev` | `A, B` | Write | `cirev` |
| `0f` | `cgfmul` | `A, B` | Write | `cigfmul` |
| `10` | `csecret` | `A, K` | Write | `cisecret` |
| `11` | `ckeyreg` | `A` | Read | `cikeyreg` |
| `12` | `ckexp` | `A, B` | Write | `cikexp` |
| `13` | `ckrexp` | `A, B` | Write | `cikrexp` |
| `14` | `cenc` | `A, B` | Write | `cienc` |
| `15` | `cdec` | `A, B` | Write | `cidec` |
| `16` | `csigcmp` | `A, B` | Read | `cisigcmp` |
| `17` | `csigenc` | `A, B` | Write | `cisigenc` |
| `18` | `csigclr` | — | — | `cisigclr` |

## Listing examples

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v5` | `0x0` | `f4 3c 02` | `cxset 0x2` |
| `v5` | `0x0` | `f5 3c 02 00` | `cxset 0x2` |
| `v5` | `0x0` | `f5 3c 21 84` | `cmov c1, c2` |
| `v5` | `0x0` | `f2 3c 01` | `cimov r3` |

The [register access callback](../../architecture.md#sdk-representation)
reports 128-bit command registers and 32-bit GPRs. All recognized commands
have ordinary sequential flow. The operand metadata describes visible
dependencies only.
