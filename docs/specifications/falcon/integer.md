[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# Integer and bit operations

These are unsized operations. Inputs and outputs are 32-bit GPRs unless an
entry specifies a field, narrower multiplicand or explicit `flags` operand.
Use the [selector map](#binary-forms) for the general forms and the
[bit-operation table](#individual-bits-and-predicates) for the special cases.

## Binary forms

For `op dst, x, y`, the second operand provides `x`. For `op dst, y`, read
`x` from the original destination. `ins` also reads its destination in the
three-operand form. A register in place of an immediate supplies the value
of `y`, including the packed descriptor for register-controlled extracts.

| `n` | Operation | Interpretation of `y` | Profiles |
| --- | --- | --- | --- |
| `0` | `mulu` | Unsigned multiplier | All |
| `1` | `muls` | Signed multiplier | All |
| `2` | `sext` | Index of the new sign bit | All |
| `3` | `extrs` | Signed extraction descriptor | v3+ |
| `4`, `5`, `6` | `and`, `or`, `xor` | Bit mask | All |
| `7` | `extr` | Unsigned extraction descriptor | v3+ |
| `8` | `xbit` | Bit index | All |
| `b` | `ins` | Insertion descriptor | v3+ |
| `c`, `d` | `div`, `mod` | Unsigned divisor | v3+ |

| Encoding | Bytes | Operands | Permitted `n` from this table |
| --- | ---: | --- | --- |
| `c0+n` | 3 | `L, H, imm8` | All listed |
| `e0+n` | 4 | `L, H, imm16` | All except `2` and `8` |
| `ff.2=n` | 3 | `T, H, L` | All except `b` |
| `fd.2=n` | 3 | `H, L` | `0, 1, 2, 4, 5, 6` |
| `f0.1=n` | 3 | `H, imm8` | `0, 1, 2, 4, 5, 6` |
| `f1.1=n` | 4 | `H, imm16` | `0, 1, 4, 5, 6` |

Only `muls` sign-extends an immediate in this table. The other fields are
unsigned or packed. Selector meanings above apply only in the listed
combinations. For instance, `f0.1=3` is [`sethi`](alu.md#immediate-moves)
and `fd.2=b` is `btgl`.

## Products and division

`mulu` multiplies the low 16 bits of each input as unsigned values.
`muls` interprets both low halves as signed two's-complement values.
Both write the full 32-bit product. With `x = 0x0000ffff` and `y = 2`,
`mulu` gives `0x0001fffe` and `muls` gives `0xfffffffe`.

`div` and `mod` consume unsigned 32-bit operands. For a nonzero divisor
let `q = floor(x / y)`. The quotient is `q` and the remainder is `x − q*y`.
The [arithmetic reference](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/arith.rst)
gives `0xffffffff` for a zero-divisor quotient and the original dividend
for the remainder. These four instructions preserve the arithmetic flags.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v0` | `0x0` | `c1 12 fe` | `muls r2, r1, -0x2` |
| `v3` | `0x0` | `ff 12 3c` | `div r3, r1, r2` |
| `v5` | `0x0` | `ed 12 00 01` | `mod r2, r1, 0x100` |

## Boolean operations

`and`, `or` and `xor` compute the bitwise conjunction, inclusive disjunction
and exclusive disjunction. An immediate mask has zeros above its encoded
width. In particular, `and r1, 0xff` clears the upper 24 bits. On v0 these
operations preserve flags. On v3+ they clear `C` and `O` and set `S` and
`Z` from the full result.

## Extension and bitfields

`sext` takes a **bit index**, so `sext r2, r1, 7` sign-extends the low
byte. With `i = y & 31`, retain bits 0 through `i` and replicate bit `i`
above them. Set `S` and `Z` from the result. Index 31 leaves the value
unchanged and still updates those flags.

`extr`, `extrs` and `ins` share a descriptor. An eight-bit descriptor
can encode widths 1 through 8. A 16-bit immediate or register contributes
only its low ten bits and can encode widths 1 through 32.

```text
lo    = descriptor & 31
width = ((descriptor >> 5) & 31) + 1
hi    = lo + width - 1
mask  = 2^width - 1
field = (x >> lo) & mask
```

IDA displays `lo:hi`, **low bit first, inclusive**. The descriptor
`0xe4` selects bits 4 through 11. In a register-controlled form the
listing retains the descriptor register.

| Operation | Result for `hi < 32` | Flags |
| --- | --- | --- |
| `extr` | Zero-extend `field` | `S=0`, `Z` tests result |
| `extrs` | Sign-extend `field` from `width` bits | `S=x[hi]`, `Z` tests result |
| `ins` | Replace `dst[hi:lo]` with the low `width` bits of `x`, preserving other destination bits | Unchanged |

For `x = 0x00000ab0` and descriptor `0xe4`, `extr` returns `0xab`
and `extrs` returns `0xffffffab`. Inserting `0x12` into that same range
of `0xfffffff0` yields `0xfffff120`. A descriptor can name an endpoint
above 31. The decoder retains the range. Hardware behavior there is
insufficiently established for a portable interpretation.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v0` | `0x0` | `c2 12 07` | `sext r2, r1, 0x7` |
| `v3` | `0x0` | `c7 12 e4` | `extr r2, r1, 0x4:0xb` |
| `v4` | `0x0` | `ff 12 33` | `extrs r3, r1, r2` |
| `v5` | `0x0` | `eb 12 e0 03` | `ins r2, r1, 0x0:0x1f` |

## Individual bits and predicates

A dynamic bit number uses the low five bits of the source. Literal GPR bit
indices are printed as encoded. Immediate flag selectors `F` use the
[profile's named bits](registers.md#flags). All forms below are available
on all profiles, subject to that validation.

| Encoding | Bytes | Assembly | Operation |
| --- | ---: | --- | --- |
| `c8` | 3 | `xbit L, H, u8` | Extract from `H` |
| `ff.2=8` | 3 | `xbit T, H, L` | Extract from `H` at index `L` |
| `f0.1=c` | 3 | `xbit H, flags, F` | Extract a named flag |
| `fe.2=c` | 3 | `xbit L, flags, H` | Extract the flag selected by `H` |
| `f0.1=9/a/b` | 3 | `op H, u8` | Modify a bit of `H` |
| `fd.2=9/a/b` | 3 | `op H, L` | Modify a bit of `H` selected by `L` |
| `f9.1=9/a/b` | 2 | `op flags, H` | Modify the flag selected by `H` |
| `f4.q=31/32/33` | 3 | `op flags, F` | Modify a named flag |
| `f2.1=8` | 3 | `setp F, H` | `flags[F] ← H[0]` |
| `fa.2=8` | 3 | `setp L, H` | `flags[H & 31] ← L[0]` |

For the four `op` rows, the alternatives in order are `bset` (write one),
`bclr` (write zero) and `btgl` (invert). The selected bit is the only
one changed. `setp` copies one low bit. Its register-register spelling
puts the **value** before the **index**. Both GPRs are read.

On v0, `xbit` replaces only bit zero of the destination and leaves flags
alone. On v3+ it writes a full zero or one, clears `S` and sets `Z` if
the extracted bit is zero. When extracting from `flags`, take the input
before updating `S` and `Z`. The [IDA access report](../../architecture.md#sdk-representation)
describes the v0 destination as a full write, so account for the surviving
upper bits separately.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v0` | `0x0` | `f0 1c 0b` | `xbit r1, flags, z` |
| `v3` | `0x0` | `f4 31 03` | `bset flags, p3` |
| `v4` | `0x0` | `f2 18 03` | `setp p3, r1` |
| `v5` | `0x0` | `fa 12 08` | `setp r2, r1` |
