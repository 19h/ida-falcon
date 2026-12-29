[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# Machine state and address spaces

The execution model has sixteen 32-bit general registers, a separate
special-register namespace and a byte-addressed program counter. Optional
command registers have their own selectors. IDA's virtual `cs` and `ds`
serve address translation and have no corresponding Falcon register encoding.

## General registers

`r0` through `r15` are ordinary GPRs. The register numbers in an instruction
are four-bit indices. `r0` can hold a nonzero value. A register's position
in a calling convention must be inferred from the firmware.

For a sized ALU operation let `M = 2^w − 1`. Read the low `w` bits of each
data source before modifying any destination. Write a narrow result by
merging it with the original **destination**.

```text
new_dst = (old_dst & ~M) | (result & M)
```

For example, `mov.b8 r2, r1` with `r2 = 0x12345678` and `r1 = 0xabcdef01`
leaves `r2 = 0x12345601`. A sized calculation uses the narrow result for
its arithmetic flags. Memory base and index registers supply addresses at
full register width. See the [arithmetic model](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/arith.rst)
and [data addressing](memory.md).

## Special registers

Slot numbers here are hexadecimal. The generic names `srN` use **decimal**
indices. A special-register move accepts the four-bit slot even when the
profile has no name for it. A displayed name alone establishes neither the
presence nor the writability of a resource on a particular engine.

| Slot | Listing | Named on | Role |
| --- | --- | --- | --- |
| `0`, `1` | `iv0`, `iv1` | All | [Interrupt handler PCs](exceptions.md#interrupt-entry) |
| `2` | `sr2` | All | Unassigned in this model |
| `3` | `tv` | All | Common trap vector |
| `4` | `sp` | All | Aligned top of the [DMEM stack](memory.md#stack-operations) |
| `5` | `pc` | All | Read-only address of the current instruction |
| `6`, `7` | `xcbase`, `xdbase` | All | External code and data [transfer bases](system.md#external-transfers) |
| `8` | `flags` | All | Predicates, arithmetic and exception state |
| `9`, `a` | `cx`, `cauth` | Unit enabled | Optional unit state |
| `b` | `xtargets` | All | Transfer port selectors |
| `c` | `tstatus` | v3+ | [Trap PC and reason](exceptions.md#trap-entry) |
| `d` | `cauth1` | v6 with unit enabled | Additional unit slot |
| `e`, `f` | `xcbase1`, `xdbase1` | v6 | Additional transfer-base slots |

The [register description](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/isa.rst)
covers the older slots. The [reference decoder](https://github.com/envytools/envytools/blob/f102b823/envydis/falcon.c)
supplies the later names. The processor module does not combine the v6
additional slots into an assumed wider address.

## Special-register moves

| Encoding | Bytes | Assembly | Data flow |
| --- | ---: | --- | --- |
| `fe.2=0` | 3 | `mov SR(L), H` | Write the slot from a GPR |
| `fe.2=1` | 3 | `mov L, SR(H)` | Read the slot into a GPR |

There is no implicit arithmetic flag update. Writing `flags` explicitly
can of course change them. Account for the target slot's behavior, such
as SP alignment. Decoding a write with the PC slot does not imply a viable
indirect branch. The [control-flow reference](control-flow.md) lists the
forms IDA classifies as branches and calls.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v5` | `0x120` | `fe 53 01` | `mov r3, pc` |
| `v5` | `0x123` | `fe 34 00` | `mov sp, r3` |
| `v5` | `0x126` | `fe e2 01` | `mov r2, sr14` |
| `v6` | `0x126` | `fe e2 01` | `mov r2, xcbase1` |

## Flags

Bit numbers below are decimal. Uppercase `C`, `O`, `S` and `Z` in formulas
refer to the corresponding lowercase names in the listing.

| Bit | Name | Interpretation |
| --- | --- | --- |
| 0–7 | `p0`…`p7` | General predicates. Written explicitly and testable by branch or sleep. |
| 8 | `c` | Carry on addition, **borrow** on subtraction, shifted-out bit or comparison result |
| 9 | `o` | Signed overflow |
| 10 | `s` | Sign of the active-width result, with operation-specific exceptions |
| 11 | `z` | Zero result or equality |
| 16, 17 | `ie0`, `ie1` | Interrupt enables |
| 18 | `ie2` | Additional selector accepted from v4 |
| 20, 21 | `is0`, `is1` | Saved interrupt enables |
| 22 | `is2` | Additional saved selector accepted from v4 |
| 24 | `ta` | Trap handler active |

For an encoded flag operand `F`, retain only the low five bits of `b2`.
Reject a bit absent from this table. Earlier profiles also reject bits
18 and 22. Register-selected bit operations have no such decode-time
check. The names `ie2` and `is2` follow the disassembler. The older
[interrupt description](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/intr.rst)
documents two vectors. Inferring a third vector solely from those names
would be unwarranted.

### Flag dependencies

Use the last writer of **each bit** feeding a branch. In particular,
`cmps` and `cmpu` leave `S` and `O` live from an earlier instruction.

| Family | Input | Arithmetic flags written |
| --- | --- | --- |
| `add`, `sub`, `cmp` | — | `COSZ` |
| `adc`, `sbb` | `C` | `COSZ` |
| `cmpu`, `cmps` | — | `CZ` |
| Shifts | `C` for `shlc` and `shrc` | v0 `C`, v3+ `COSZ` |
| `not`, `neg`, `movf`, `hswap`, `setf` | — | `OSZ` |
| `and`, `or`, `xor` | — | v0 none, v3+ `COSZ` |
| `sext`, `extr`, `extrs` | — | `SZ` |
| `xbit` | Selected bit when reading `flags` | v0 none, v3+ `SZ` |
| `mov`, `clear`, `sethi`, `add sp`, `ins`, multiply and divide group | — | None implicitly |

The [ALU](alu.md) and [integer](integer.md) chapters specify forced zeros
and differences between signed and unsigned comparisons. Explicit bit
operations and moves to `flags` affect their selected destination directly.

## Address spaces

| Space | Address unit | Access |
| --- | --- | --- |
| IMEM | Byte PC | Instruction fetch, branches and calls. v3+ can translate virtual pages. |
| DMEM | Byte | `D[…]` loads, stores, stack, call and exception records |
| I/O | Byte | `I[…]` dword operations. Register maps are engine-specific. |
| External memory | Transfer address and port | Queued code and data transfers via special registers |

Equal numeric addresses in these spaces can denote unrelated objects.
For example, `D[0x100]` and the instruction at PC `0x100` have independent
contents. See [mapping in IDA](../../getting-started/firmware.md#map-dmem-and-io).
