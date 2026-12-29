[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# Data memory and stack

DMEM holds little-endian data and the call stack. Addresses are byte offsets
within the engine's data space. A sized load or store transfers `k` bytes
where `k` is 1, 2 or 4. [I/O](system.md#io-instructions) uses a separate
space even when a register contains the same numeric offset.

## Loads and stores

In each expression below, `H`, `L` and `T` are register values. All encoded
immediate displacements are unsigned **element counts**. Scale the index
or immediate by `k` exactly once. An address register supplies its full
value even for a byte operation.

| Encoding | Bytes | Assembly | Profiles |
| --- | ---: | --- | --- |
| `S18` | 3 | `ld L, D[H + u8*k]` | All |
| `S34.1=0` | 3 | `ld H, D[sp + u8*k]` | All |
| `S3a.2=0` | 3 | `ld H, D[sp + L*k]` | All |
| `S3c.2=8` | 3 | `ld T, D[H + L*k]` | All |
| `S3f` | 2 | `ld L, D[H]` | Modern |
| `S30.1=1` | 3 | `st D[sp + u8*k], H` | All |
| `S00` | 3 | `st D[H + u8*k], L` | Legacy |
| `S35` | 3 | `st D[H + u8*k], L` | Modern |
| `S38.2=0` | 3 | `st D[H], L` | Legacy |
| `S20` | 2 | `st D[H], L` | Modern |
| `S38.2=1` | 3 | `st D[sp + L*k], H` | Legacy |
| `S21` | 2 | `st D[sp + L*k], H` | Modern |
| `S3c.2=9` | 3 | `st D[H + T*k], L` | Modern |

An aligned `ld` reads the selected unit into the low `w` bits of the
destination. The module models a partial register write for narrow loads,
consistent with the [SLEIGH load model](https://github.com/aleph-void/AV-Ghidra-SLEIGH-NVIDIA-Falcon/blob/bbe4fa4/data/languages/macro.sinc).
An aligned `st` writes the low `w` bits of the source. Neither updates
arithmetic flags or adjusts the base. In the last form `T` is the index
and `L` the stored value. The indexed load reverses these roles.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v4` | `0x0` | `40 12 03` | `st.b16 D[r1+0x6], r2` |
| `v5` | `0x0` | `75 12 03` | `st.b16 D[r1+0x6], r2` |
| `v5` | `0x0` | `bc 12 38` | `ld.b32 r3, D[r1+r2*0x4]` |
| `v5` | `0x0` | `bc 12 39` | `st.b32 D[r1+r3*0x4], r2` |
| `v5` | `0x0` | `61 43` | `st.b16 D[sp+r3*0x2], r4` |

### Alignment

The [data-space description](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/data.rst)
places a misaligned access in the aligned unit containing the requested
address. In the module the reference address is `A & ~(k−1)`. For example,
a dword load with `A = 0x17` references bytes `0x14…0x17`.

A misaligned store can corrupt the payload. The older model gives
the following values for a store of `V`. Use these as a diagnostic for
that model only. IDA emits the reference without computing a stored value.

| Width | Offset inside unit | Value written to aligned unit |
| --- | ---: | --- |
| Halfword | 1 | `(V & 0xff) << 8` |
| Dword | 1 | `(V & 0xff) << 8` |
| Dword | 2 | `(V & 0xffff) << 16` |
| Dword | 3 | `(V & 0xff) << 24` |

## Stack operations

The stack grows toward lower DMEM addresses. `sp` points to the most
recently pushed dword. Its low two bits are zero. The implemented DMEM
size can further limit the address bits. No arithmetic flags are updated.

| Encoding | Bytes | Assembly | Effect |
| --- | ---: | --- | --- |
| `f9.1=0` | 2 | `push H` | Decrement `sp` by 4, then write `H` at `D[sp]` |
| `fc.1=0` | 2 | `pop H` | Read `D[sp]` into `H`, then increment `sp` by 4 |
| `f9.1=1` | 2 | `add sp, H` | Add the register value to `sp` |
| `f4.q=30` | 3 | `add sp, s8` | Add a signed byte count |
| `f5.q=30` | 4 | `add sp, s16` | Add a signed byte count |

These are available on all profiles. SP adjustments are **byte counts**.
The low two bits are cleared after addition. Starting from an aligned SP,
adding `−1` therefore yields a delta of `−4`. The processor module reports an
unknown delta for register-based additions and direct assignments to SP.

### Multiple-register forms

On modern profiles the register operand denotes the inclusive range
`r0…rN`, where `N` is the number of the GPR selected by `H`. Let
`B = 4*(N+1)` and `A` be the signed immediate with its two low bits
cleared. The table gives the adjustment **before** any return-address pop.

| Encoding | Bytes | Assembly | SP change | Then return |
| --- | ---: | --- | --- | --- |
| `f9.1=2` | 2 | `mpush H` | `−B` | No |
| `fb.m=0` | 2 | `mpop H` | `+B` | No |
| `fb.m=1` | 2 | `mpopret H` | `+B` | Yes |
| `fb.m=2` | 4 | `mpopadd H, s16` | `+B+A` | No |
| `fb.m=3` | 4 | `mpopaddret H, s16` | `+B+A` | Yes |
| `fb.m=4` | 3 | `mpopadd H, s8` | `+B+A` | No |
| `fb.m=5` | 3 | `mpopaddret H, s8` | `+B+A` | Yes |

`mpush` reads the range. Each pop writes the range. The
[community model](https://github.com/aleph-void/AV-Ghidra-SLEIGH-NVIDIA-Falcon/blob/bbe4fa4/data/languages/envydis.sinc)
restores registers before adding the immediate and finally performing
[`ret`](control-flow.md#returns-and-exit) where specified. The register
set and net delta are useful for frame recovery. The precise hardware
order of individual saved words remains unconfirmed.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v3` | `0x0` | `f9 50` | `push r5` |
| `v3` | `0x2` | `fc 50` | `pop r5` |
| `v5` | `0x0` | `f9 32` | `mpush r3` |
| `v5` | `0x2` | `f4 30 e0` | `add sp, -0x20` |
| `v5` | `0x5` | `f4 30 20` | `add sp, 0x20` |
| `v5` | `0x8` | `fb 31` | `mpopret r3` |

For the v5 sequence, let the callee enter with `sp = 0x400`. Saving four
registers produces `0x3f0`. Local allocation brings it to `0x3d0`.
The explicit deallocation restores `0x3f0`. The final instruction restores
the registers, then consumes the return address at `0x400`. Execution
resumes with `sp = 0x404`. See [IDA's frame model](../../architecture.md#stack-and-frames)
for how that differs from the caller's net delta.
