[← Falcon ISA](README.md) · [Opcode maps](#opcode-maps) · [Machine-readable forms](#machine-readable-forms)

# Instruction encoding

Falcon instructions occupy two through six consecutive bytes. The PC
advances in bytes. Instructions may begin at odd addresses and cross a
dword boundary. Decode a known instruction start under a known
[revision](README.md#revision-conventions) before using its length to find
the next one.

## Field notation

Opcode and selector constants are hexadecimal. Widths, bit positions,
byte indices and lengths are decimal. `b0` is the first byte. Bit zero
is the least significant bit. Multi-byte fields are little-endian.
In formulas, `value[hi:lo]` includes both endpoints. The [assembly syntax
for bitfields](integer.md#extension-and-bitfields) prints the low bit first.

```text
                      7        4 3        0
b0                    [    opcode / size   ]
b1                    [    H    ][    L    ]
b2  (register form)   [    T    ][selector ]
b2  (immediate form)  [   immediate low    ]
```

| Notation | Definition |
| --- | --- |
| `Sxx` | Sized primary. `b0 = (size << 6) + opcode` where `xx` is the six-bit opcode written in hex. |
| `xx` | Exact first byte. No size field is implied. |
| `H`, `L`, `T` | GPRs selected by `b1[7:4]`, `b1[3:0]` and `b2[7:4]`. Inventory names `reg1`, `reg2` and `reg3`. |
| `N` | GPR selected by `b0[3:0]` in a compact move, inventory `reg0`. |
| `SR(H)`, `SR(L)` | Special-register slots with the corresponding nibble number, `sr1` and `sr2` in the inventory. |
| `.1=n`, `.2=n`, `.4=n` | Low four bits of the indicated byte equal selector `n`. |
| `.q=n` | `(b1 & 0x3f) == n`, used with `f4` and `f5`. |
| `.m=n` | `(b1 & 7) == n`, used with `fb`. Bit 3 is ignored. |
| `u8`, `s16`, etc. | Unsigned or signed two's-complement field of the indicated bit width starting at `b2`. |
| `u16@1` | Explicit start at `b1`. In general `@j` overrides the default byte. |
| `F` | Named flag selected by `b2 & 31`, subject to [validation](registers.md#flags). |
| `w`, `k` | Operation width in bits and bytes, respectively. |

An expression such as `S10+n` adds the selector to the primary before
applying the size field. `S3c.2=8` requires the low nibble of `b2` to be
eight. The high nibble is available as `T`. A slash in a table separates
alternatives in matching order.

| `b0[7:6]` on a sized form | Suffix | `w` | `k` | Example `S18` |
| --- | --- | ---: | ---: | --- |
| `00` | `.b8` | 8 | 1 | `18` |
| `01` | `.b16` | 16 | 2 | `58` |
| `10` | `.b32` | 32 | 4 | `98` |

`11` selects the high opcode space. Several **exact** primaries below
`c0` also have no size field. In particular, `3e` and `7e` are distinct
long transfers. Compact moves encode immediate length in the high nibble.

## Opcode maps

Use these maps to locate the family table. They classify primary bytes.
The linked entries constrain the selectors, lengths and operands. A dash
means the profile has no form there.

### Sized space and low exact primaries

| Primary | Legacy | Modern |
| --- | --- | --- |
| `00–0f`, `40–4f`, `80–8f` | Only `S00`, [store](memory.md#loads-and-stores) | [Compact move](alu.md#immediate-moves) |
| `S10–15`, `S17`, `S1c–1d` | [Immediate ALU](alu.md#binary-forms) | Same |
| `S18` | [Load](memory.md#loads-and-stores) | Same |
| `S20–23` | [Wide immediate ALU](alu.md#binary-forms) | `S20–21` [store](memory.md#loads-and-stores), `S22–23` unused |
| `S24–26` | — | [Register comparison](alu.md#comparisons) |
| `S30` | [Stack store](memory.md#loads-and-stores) or [comparison](alu.md#comparisons) | Same |
| `S31` | [Comparison](alu.md#comparisons) | Same |
| `S32` | — | [Register move](alu.md#unary-operations) |
| `S33` | — | [Fused branch](control-flow.md#fused-compare-and-branch) |
| `S34` | [Stack load](memory.md#loads-and-stores) | Same |
| `S35` | — | [Store](memory.md#loads-and-stores) |
| `S36–37` | [In-place ALU](alu.md#binary-forms) | Same |
| `S38` | [Store](memory.md#loads-and-stores) or [comparison](alu.md#comparisons), selector in `b2` | [Wide immediate ALU](alu.md#binary-forms), selector in `b4` |
| `S39` | [Unary](alu.md#unary-operations) | Unary except register move |
| `S3a` | [Indexed stack load](memory.md#loads-and-stores) | Same |
| `S3b` | [Register ALU](alu.md#binary-forms) | Same |
| `S3c` | [Register ALU](alu.md#binary-forms) or [indexed load](memory.md#loads-and-stores) | Adds indexed store |
| `S3d` | [Unary](alu.md#unary-operations) | Same selector family |
| `3e`, `7e` | [Long transfer](control-flow.md#absolute-and-indirect-transfers) on v4 | Long transfer |
| `S3f` | — | [Base-only load](memory.md#loads-and-stores) |

### High exact primaries

| First byte | Family |
| --- | --- |
| `c0–cd`, `e0–ed` | [Integer and bit operations](integer.md#binary-forms), subject to selector exclusions |
| `ce–cf` | [I/O reads](system.md#io-instructions) |
| `d0–df` | Legacy [I/O writes](system.md#io-instructions) at `d0` and `d1`, modern [compact moves](alu.md#immediate-moves) throughout |
| `f0–f1` | [Integer ALU and bit operations](integer.md), [immediate moves](alu.md#immediate-moves) |
| `f2` | [Flag assignment](integer.md#individual-bits-and-predicates) or [indirect command](coprocessor.md) |
| `f3` | Modern [call](control-flow.md#absolute-and-indirect-transfers) |
| `f4–f5` | [Branch or call](control-flow.md), [SP adjustment](memory.md#stack-operations), [flag changes](integer.md#individual-bits-and-predicates), [sleep](exceptions.md), [command](coprocessor.md) |
| `f6–f7` | Modern [I/O writes](system.md#io-instructions) |
| `f8` | [Return or exit](control-flow.md#returns-and-exit), [interrupt return or trap](exceptions.md), [transfer synchronization](system.md#external-transfers) |
| `f9` | [Stack](memory.md#stack-operations), [register transfer of control](control-flow.md#absolute-and-indirect-transfers), [TLB invalidation](system.md#imem-translation), [flag changes](integer.md#individual-bits-and-predicates) |
| `fa` | [I/O writes and transfers](system.md), [flag assignment](integer.md#individual-bits-and-predicates) |
| `fb`, `fc` | [Multi-pop and pop](memory.md#stack-operations) |
| `fd` | [In-place integer and bit operations](integer.md) |
| `fe` | [Special-register moves](registers.md#special-register-moves), [TLB queries](system.md#imem-translation), [flag extraction](integer.md#individual-bits-and-predicates) |
| `ff` | [Three-register integer operations](integer.md#binary-forms) and [indexed I/O reads](system.md#io-instructions) |

### A change of instruction boundaries

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v4` | `0x0` | `d0 12 03` | `iowr I[r1+0xc], r2` |
| `v5` | `0x0` | `d0 12 03 f8 00` | `mov r0, 0xf80312` |
| `v4` | `0x0` | `b8 12 04` | `cmpu.b32 r1, r2` |
| `v5` | `0x0` | `b8 12 04 00 02` | `sub.b32 r2, r1, 0x4` |

In the first pair, the legacy stream continues at `f8 00`, a return.
On v5 both bytes belong to the immediate. In the second pair, the legacy
selector is the low nibble of `04`. On v5 that byte begins the immediate.

## Acceptance and failure

The [decoder](../../../src/decoder/decoder.cpp) selects a profile table,
then a primary and a masked secondary field. The [command prefixes](coprocessor.md#prefixes)
have separate dispatch spaces. Only bits covered by the mask constrain
dispatch. Unused bits can produce several encodings with identical text.
Preserve the original bytes when comparing binaries.

| Core result | Interpretation |
| --- | --- |
| Success | Complete form and valid operands. Exactly `length` bytes are retained. |
| `truncated` | Insufficient bytes for the minimum prefix, required selector or selected form |
| `unsupported` | Unavailable revision, form recognized on another profile, disabled unit or revision-specific flag |
| `reserved` | No matching selector in the catalogue or an unnamed immediate flag bit |

These describe this decoder's decisions. No architectural exception can be
inferred from a failure alone. A malformed prefix may fail before the full
length of another revision's instruction is available.

## Machine-readable forms

Run `make inventory` or invoke `build/default/falcon_inventory` directly for
CSV. Each row describes a revision, form ID, mask, value, byte length,
mnemonic, condition, unit, control flow, first-operand access and operand
fields. A byte string packed with `b0` at bits 7…0 must satisfy
`(word & mask) == value`. Also check the revision, complete byte count,
unit availability and flag selectors. Form IDs can change between builds.

The [sized](../../../src/decoder/sized.inc) and [unsized](../../../src/decoder/unsized.inc)
catalogues are expanded at compile time. The [builder](../../../src/decoder/catalogue.hpp)
checks field bounds and dispatch collisions. The inventory includes separate
widths even when they share an IDA instruction form.

### Reading an inventory row

For `b8 12 34 12 01` on `fuc5`, `word = 0x01123412b8`. The mask
`0x0f000000ff` selects the low nibble of `b4` and all of `b0`. The value
`0x01000000b8` matches `S38.4=1`. The row supplies `reg2, reg1, imm`,
which gives `adc.b32 r2, r1, 0x1234`. The `write` field applies to `r2`.
Carry is an [implicit input](registers.md#flag-dependencies).

The [CSV fields](../../../tools/inventory.cpp) describe explicit operands
in listing order. `modify` means read and write. Later operands are inputs.
A dash marks an unused operand slot or the absence of a first operand.

| Operand field | Interpretation |
| --- | --- |
| `reg0`, `reg1`, `reg2`, `reg3` | `N`, `H`, `L`, `T` |
| `sr1`, `sr2` | `SR(H)`, `SR(L)` |
| `sp`, `flags` | Fixed special register |
| `flag`, `trap_number` | Named flag `F`, software reason `b1 & 3` |
| `imm`, `signed_imm` | Zero- or sign-extended immediate starting at `b2` |
| `high`, `compact` | Shifted `sethi` operand, compact `mov` literal at `b1` |
| `bits`, `compare` | Packed range descriptor, fused branch comparison constant |
| `absolute`, `long_address` | Absolute code address starting at `b2` or `b1` respectively |
| `relative` | Signed displacement from the current instruction start |
| `data_base`, `data_offset` | `D[H]`, `D[H + u8*k]` |
| `data_index`, `data_alt` | `D[H + L*k]`, `D[H + T*k]` |
| `stack_offset`, `stack_index` | `D[sp + u8*k]`, `D[sp + L*k]` |
| `io_base`, `io_offset`, `io_index` | `I[H]`, `I[H + u8*4]`, `I[H + L*4]` |
| `crypto_a`, `crypto_b` | [Command registers](coprocessor.md#prefixes) `A` and `B` |
| `crypto_immediate`, `stream` | Command immediate `K`, `cxset` argument |
