[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# Sized arithmetic, comparisons and moves

For sized operations, use the [low-width write rule](registers.md#general-registers).
Let `x` and `y` be the source values truncated to `w` bits, `R` the low
`w` result bits and `sign(R)` bit `w−1`. When calculated normally,
`S = sign(R)` and `Z = (R == 0)`. Unmentioned flags are preserved.
The [arithmetic reference](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/arith.rst)
describes the older machine semantics. The forms below include the
[modern encodings](../../../src/decoder/sized.inc).

## Binary forms

For a three-operand instruction, `op dst, x, y` writes `dst`. For two
operands, `op dst, y` uses the old `dst` as `x`. An immediate in this
group is unsigned before truncation to the operation width.

| Encoding | Bytes | Operands | Selectors | Profiles |
| --- | ---: | --- | --- | --- |
| `S10+n` | 3 | `L, H, u8` | All below | All |
| `S36.1=n` | 3 | `H, u8` | All below | All |
| `S3b.2=n` | 3 | `H, L` | All below | All |
| `S3c.2=n` | 3 | `T, H, L` | All below | All |
| `S37.1=n` | 4 | `H, u16` | `0–3` | All |
| `S20+n` | 4 | `L, H, u16` | `0–3` | Legacy |
| `S38.4=n` | 5 | `L, H, u16` | `0–3` | Modern |

In the last form, `b2` and `b3` are both immediate bytes. The low nibble
of `b4` selects the operation. The upper nibble does not extend the value.

### Addition and subtraction

| `n` | Operation | Mathematical result before truncation | `C` |
| --- | --- | --- | --- |
| `0` | `add` | `x + y` | Sum ≥ `2^w` |
| `1` | `adc` | `x + y + C_in` | Sum ≥ `2^w` |
| `2` | `sub` | `x − y` | `x < y` |
| `3` | `sbb` | `x − y − C_in` | `x < y + C_in` |

Use unsigned operands for the carry or borrow test. Compute `y + C_in`
at extra precision for `sbb`. For `O`, interpret both original operands
as signed and test whether the mathematical result, including the input
carry or borrow, fits the signed `w`-bit range. All four operations set
`S` and `Z` from `R`. The [SP addition](memory.md#stack-operations) is a
separate unsized operation.

For `sub.b8 r2, r1, 1` with `r1 = 0` and `r2 = 0x12340000`, the low
result is `0xff`. The resulting register is `0x123400ff` and `C=1`,
`O=0`, `S=1`, `Z=0`. A subsequent `sbb` consumes that borrow.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v0` | `0x0` | `12 12 01` | `sub.b8 r2, r1, 0x1` |
| `v4` | `0x0` | `a1 12 34 12` | `adc.b32 r2, r1, 0x1234` |
| `v5` | `0x0` | `b8 12 34 12 01` | `adc.b32 r2, r1, 0x1234` |
| `v5` | `0x0` | `bb 21 03` | `sbb.b32 r2, r1` |

### Shifts

Let `d = y & (w − 1)`. For `d = 0`, the result is `x` and `C = 0`,
including the carry-input forms. For nonzero `d` use the following table.

| `n` | Operation | Result construction | New `C` |
| --- | --- | --- | --- |
| `4` | `shl` | Shift left by `d`, filling with zeros | `x[w−d]` |
| `5` | `shr` | Shift right by `d`, filling with zeros | `x[d−1]` |
| `7` | `sar` | Shift right by `d`, replicating `x[w−1]` | `x[d−1]` |
| `c` | `shlc` | As `shl`, with bit `d−1` set to `C_in` | `x[w−d]` |
| `d` | `shrc` | As `shr`, with bit `w−d` set to `C_in` | `x[d−1]` |

Only one incoming bit comes from carry. With `x = 0x81`, `w = 8`,
`d = 2` and `C_in = 1`, `shlc` gives `0x06` and `C = 0`. On v0 the
remaining flags are preserved. On v3+ all shifts additionally clear `O`
and update `S` and `Z`, even when the masked count is zero.

The selector for `sar` is `7` in the [reference decoder](https://github.com/envytools/envytools/blob/f102b823/envydis/falcon.c).
The older prose table gives `6`. The module rejects `6` in these families.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v3` | `0x0` | `97 12 1f` | `sar.b32 r2, r1, 0x1f` |
| `v5` | `0x0` | `36 1c 02` | `shlc.b8 r1, 0x2` |
| `v5` | `0x0` | `7c 12 3d` | `shrc.b16 r3, r1, r2` |

## Comparisons

Comparisons update flags without storing a GPR result. Form the immediate
as specified, then compare at `w` bits. For all three, `Z = (x == y)`.

| `n` | Operation | Immediate | `C` | `S` and `O` | Profiles |
| --- | --- | --- | --- | --- | --- |
| `4` | `cmpu` | Zero-extend | Unsigned `x < y` | Preserved | All |
| `5` | `cmps` | Sign-extend | Signed `x < y` | Preserved | All |
| `6` | `cmp` | Sign-extend | Unsigned `x < y` | As `sub` | v3+ |

| Encoding | Bytes | Operands | Profiles |
| --- | ---: | --- | --- |
| `S30.1=n` | 3 | `H, imm8` | All, subject to selector |
| `S31.1=n` | 4 | `H, imm16` | All, subject to selector |
| `S38.2=n` | 3 | `H, L` | Legacy, subject to selector |
| `S20+n` | 2 | `H, L` | Modern |

**Read the comparison before naming the branch.** After `cmps`, `bra b`
means signed less than. After `cmpu` it means unsigned less than. After
`cmp`, use `b` for unsigned less than and `l` for signed less than.
Using `l` after `cmps` would test stale `S` and `O`. See the
[condition table](control-flow.md#relative-branches).

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v3` | `0x0` | `b0 14 ff` | `cmpu.b32 r1, 0xff` |
| `v3` | `0x0` | `b0 15 ff` | `cmps.b32 r1, -0x1` |
| `v5` | `0x0` | `a6 12` | `cmp.b32 r1, r2` |

## Unary operations

`S39.2=n` occupies three bytes and uses `L, H`. `S3d.1=n` occupies two
bytes and uses `H` as both destination and source for selectors `0–3`.
The selector table gives the exceptions. Every form preserves carry.

| `n` | Operation | Result | Other flags | Availability |
| --- | --- | --- | --- | --- |
| `0` | `not` | Complement all `w` bits | `O=0`, update `SZ` | Both forms, all |
| `1` | `neg` | `−x` modulo `2^w` | `O=1` only for the signed minimum, update `SZ` | Both forms, all |
| `2` | `movf` | Copy source | `O=0`, update `SZ` | Both forms, v0 |
| `2` | `mov` | Copy source | Preserved | `S39` on v3/v4, `S3d` on v3+ |
| `3` | `hswap` | Exchange upper and lower halves of the active width | `O=0`, update `SZ` | Both forms, all |
| `4` | `clear` | Write zero | Preserved | `S3d` only, all |
| `5` | `setf` | Read `H` without writing it | `O=0`, update `SZ` from source | `S3d` only, v3+ |

Modern `S32` is the two-byte `mov L, H`. It leaves flags unchanged.
`hswap.b8` swaps nibbles, `hswap.b16` swaps bytes and `hswap.b32` swaps
halfwords. A single-operand `movf` can test a value on v0. The later
single-operand `mov` leaves the value and arithmetic flags unchanged.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v0` | `0x0` | `79 12 02` | `movf.b16 r2, r1` |
| `v4` | `0x0` | `79 12 02` | `mov.b16 r2, r1` |
| `v5` | `0x0` | `72 12` | `mov.b16 r2, r1` |
| `v6` | `0x0` | `bd 15` | `setf.b32 r1` |

## Immediate moves

These are unsized. `mov` writes the entire register. `sethi` preserves
the low half and replaces the high half. Neither changes arithmetic flags.

| Encoding | Bytes | Assembly | Profiles |
| --- | ---: | --- | --- |
| `f0.1=7` | 3 | `mov H, s8` | Legacy |
| `f1.1=7` | 4 | `mov H, s16` | Legacy |
| `0N` | 2 | `mov N, s8@1` | Modern |
| `4N` | 3 | `mov N, s16@1` | Modern |
| `8N` | 4 | `mov N, s24@1` | Modern |
| `dN` | 5 | `mov N, u32@1` | Modern |
| `f0.1=3` | 3 | `sethi H, (u8 << 16)` | All |
| `f1.1=3` | 4 | `sethi H, (u16 << 16)` | All |

`sethi` displays the **shifted** value. The short form clears the high
byte. In this example the first two instructions construct `0x1234ffff`
despite the sign extension of the first immediate.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v4` | `0x0` | `f0 17 ff` | `mov r1, -0x1` |
| `v4` | `0x3` | `f1 13 34 12` | `sethi r1, 0x12340000` |
| `v5` | `0x0` | `81 00 00 80` | `mov r1, -0x800000` |
| `v5` | `0x0` | `d1 ff ff 34 12` | `mov r1, 0x1234ffff` |

See also [special-register moves](registers.md#special-register-moves).
