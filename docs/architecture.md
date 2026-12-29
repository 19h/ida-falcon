# Architecture and analysis model

## Instruction identity

The decoder accepts a byte span, a 32-bit logical PC and a profile. Its result
is either an instruction or one of `truncated`, `reserved` and `unsupported`.
The IDA adapter returns zero on every decode failure. IDA consequently retains
the undecoded bytes. The core retains up to six original bytes on success.

Each form has a unique IDA instruction number within this build. Different forms
of one mnemonic can have different operand access modes and control flow.
For example, the destination of a two-operand addition is read and written.
A three-operand addition writes its destination. Both display as `add`.
Use the operation enum for semantics and the form for operand layout.
Form numbers are internal and may change between builds.

The compile-time builder produces a primary table per revision. Each primary
entry holds the start of a compact secondary table and the shift and mask of
the selector. Values outside the encoding mask are ignored as in envydis.
The command prefixes select two additional dispatch groups. Table construction
checks for collisions, capacity overflow, invalid profiles, operand gaps and
out-of-bounds fields. Operand decoding checks feature-specific flag numbers.

Run `make inventory` to inspect the expanded CSV inventory. Run the
`falcon_inventory` executable directly for a clean CSV stream. The mask and
value use little-endian bit numbering. With byte zero at bits 0–7, a candidate
matches when `(word & mask) == value`. Also enforce the listed length, unit,
revision and flag validation.

## Operand representation

| Inventory term | Meaning |
| --- | --- |
| reg0 | Bits 0–3 of compact immediate moves |
| reg1, reg2 | High and low nibbles of byte one |
| reg3 | High nibble of byte two |
| sr1, sr2 | Corresponding special-register selectors |
| imm, signed_imm | Zero- or sign-extended immediate beginning at byte two |
| compact | Signed 8/16/24-bit or unsigned 32-bit immediate beginning at byte one |
| high | Immediate shifted left by 16 for `sethi` |
| bits | Bitfield start and inclusive end |
| compare | Immediate in a fused compare-and-branch |
| absolute, long_address | Absolute code address beginning at byte two or one |
| relative | Signed displacement from the address of the current instruction |
| flag | Low five bits of byte two, checked against the selected revision |
| data_base, data_offset | DMEM base with zero or scaled immediate displacement |
| data_index, data_alt | DMEM base with scaled reg2 or reg3 index |
| stack_offset, stack_index | Data addressing relative to SP |
| io_base, io_offset, io_index | I/O addresses with a four-byte unit |
| crypto_a, crypto_b | Optional unit register selectors |
| crypto_immediate, stream | Optional command argument and stream selector |

Sized instructions use `.b8`, `.b16` or `.b32`. The top two bits of the first
byte specify the width for those forms only. The compact immediate moves use
the same bits for immediate length. The fifth byte selects the ALU operation
in the modern five-byte `38` family. Fused branches use four to six bytes.

```asm
mov         r1, 0x10
ld.b32      r2, D[r1+4]
st.b16      D[sp+r3*2], r4
bra         ne, loc_120
call        sub_140
mpopret     r3
```

The renderer uses IDA names for near operands and delegates ordinary numbers,
offsets, stack variables and forced operand text to the kernel. Conditions are
shown immediately before the destination. The displayed `!pN` means a negated
predicate. IDA's operand array contains the actual operands, with the branch
condition stored as instruction metadata.

## Registers and effects

The register file contains r0–r15, sixteen special-register slots, eight
optional command registers and two virtual IDA segment registers. Unsupported
special-register names fall back to their numbered slots. Predicates p0–p7
are bits 0–7 of flags. Carry, overflow, sign and zero occupy bits 8–11.
The register access callback reports bit ranges including partial-width writes,
carry inputs, predicate reads, memory address registers and implicit SP effects.
Software traps on v3+ report accesses to the trap vector, trap status, PC, SP
and trap-active bit. The v4+ model also accounts for the interrupt enables and
their saved copies. An interrupt return restores the documented enable bits.

Stack analysis models four-byte entries and a descending stack. The low two SP
bits are cleared. `mpush rN` and the multi-pop forms cover r0 through rN,
inclusive. This convention agrees with the community model and the observed
compiler idioms. Exact hardware save ordering remains unconfirmed. Stack
adjustments through unknown registers have an unknown delta. A returning call
has zero net change at the caller continuation. IDA receives a separate
four-byte return-address size.

The frame recognizer considers an initial register-save sequence followed by
an optional immediate allocation. It stops at other instructions. It makes no
global argument-register or callee-save ABI assumption.

## Code and data references

The adapter translates logical code offsets into IDA addresses using the
flat image base or the current code selector. Relative targets are computed
before translation. A database rebase therefore preserves encoded targets.
Only loaded, non-tail code destinations outside existing data items receive
automatic code references. Calls to known non-returning functions suppress
fallthrough. Returns and unconditional jumps terminate the block.

Data and I/O segments are independent. Segment suffixes are hexadecimal
logical origins. Their linear start addresses are arbitrary. A full reference
must fit within exactly one matching segment. Ambiguous or unmapped references
remain expressions. DMEM references use the aligned hardware access unit.
Only the address of an unaligned store is modeled, without trying to compute
the resulting data.

The processor gathers at most 32 predecessor nodes with at most four incoming
code edges each. It interprets that bounded graph in reverse worklist order.
The abstract state holds an optional 32-bit constant per general register.
Only identical known values survive a join. Back edges, unknown predecessors,
function entries and exhausted budgets prevent propagation across the boundary.
Calls invalidate the register state. No process-wide address cache survives edits.

Switch recognition checks a contiguous unsigned upper-bound comparison,
an above-condition default branch, a scaled dword data load and a jump through
the loaded register. It verifies the register dependencies, unique fallthrough,
table mapping, full entry bytes and decodability of every target. The maximum
table size is 4096 entries. Other indirect transfers remain unresolved unless
a register value is independently known.

## Evidence boundaries

The encoding baseline is envytools `f102b823`. The older ISA tables omit
some modern forms. The optional Ghidra-Rare test driver and independent
Faucon lookup tables help check naming and field layout. Several Ghidra
forks share the same parent and are treated as one line of evidence.

Two v6 selectors, `fa/7` and `fe/5`, have unknown behavior in the reference
decoder. They remain undecoded. The old ISA guide lists software traps on
v3+, while the reference disassembler recognizes the trap encoding on v0 too.
This implementation follows the disassembler for recognition. It does not
assert that a v0 core implements the trap. Hardware exception handling,
DMA completion, external command-unit effects and firmware-specific memory
overlays are outside the static model.
