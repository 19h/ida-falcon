[← Falcon ISA](README.md) · [Field notation](encoding.md#field-notation) · [IDA analysis](../../architecture.md)

# Sources and limitations

This is a reverse-engineered ISA reference for the IDA processor module.
The strongest evidence varies by question. Byte-level agreement establishes
how a disassembler interprets an instruction. Semantics such as condition
codes, queue ordering or partial writes require separate evidence.

## How to verify a claim

| Question | Primary material | Check |
| --- | --- | --- |
| Which bytes decode under a profile? | [Sized forms](../../../src/decoder/sized.inc), [unsized forms](../../../src/decoder/unsized.inc), [field extraction](../../../src/decoder/decoder.cpp) | Expand the [inventory](encoding.md#machine-readable-forms) and decode the exact bytes at their logical PC. |
| How does another disassembler interpret those bytes? | [envydis Falcon tables](https://github.com/envytools/envytools/blob/f102b823/envydis/falcon.c) at `f102b823` | Compare length, operands, condition, width and target after normalizing syntax. |
| Which state changes are documented? | [Falcon hardware notes](https://github.com/envytools/envytools/tree/f102b823/docs/hw/falcon) | Check the pseudocode, revision qualifiers and unresolved items in the relevant chapter. |
| How are later forms interpreted? | [Ghidra-Rare language definitions](https://github.com/aleph-void/AV-Ghidra-SLEIGH-NVIDIA-Falcon/tree/bbe4fa4/data/languages) at `bbe4fa4` and [Faucon lookup](https://github.com/vbe0201/faucon/blob/e7297b91/src/isa/lookup.rs) at `e7297b91` | Compare field positions and operand order. Register field names and mnemonic aliases differ. |
| What does IDA actually use? | [Effects](../../../src/analysis/effects.cpp), [constant propagation](../../../src/analysis/constants.cpp), [native adapter](../../../src/ida/processor.cpp) | Inspect [analysis rules](../../architecture.md) and the [integration tests](../../../tests/ida/smoke.py). |

The Ghidra definitions share ancestry with other Falcon modules and use
envydis as an encoding reference. Agreement across those forks carries
less weight than a separate hardware observation. The differential test
uses the Ghidra-Rare driver to run envydis. It compares disassembly,
without executing SLEIGH semantics.

## Discrepancies that affect a listing

| Topic | Evidence and decision |
| --- | --- |
| Instruction length | The [early overview](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/isa.rst) describes two to four bytes. Modern compact moves and wide ALU operations can take five, fused branches up to six. |
| `sar` | The [arithmetic table](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/arith.rst) gives selector `6`. Both envydis and Faucon use `7`. The module uses `7` in all four shift forms. |
| `ld` and `pop` | The [data tables](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/data.rst) give `10` for the base-plus-immediate load and `f2` for pop. The module follows envydis at `S18` and `fc.1=0`. |
| Absolute jump | Early descriptions use `jmp`. The module uses `bra` for both relative and absolute short transfers. Inspect the encoding to recover the addressing mode. |
| Long transfers | `3e` and `7e` already occur in the v4 profile. The [entry sequence](../../getting-started/firmware.md#why-a-long-call-is-insufficient) shows why the latter alone cannot identify v5. |
| `trap` on v0 | The [interrupt notes](https://github.com/envytools/envytools/blob/f102b823/docs/hw/falcon/intr.rst) place the software instruction on v3+. The module recognizes its encoding on v0 as envydis does. No v0 software-trap semantics are implied. |
| v6 unknowns | envydis has unnamed entries for `fa.2=7` and `fe.2=5`. The module leaves them undefined. The additional named special registers are decoded independently. |

## Where to retain uncertainty

- **Partial writes.** Follow the [v0 `xbit` rule](integer.md#individual-bits-and-predicates)
  when upper bits feed later uses. IDA currently reports a whole destination
  write there. Narrow load widths follow the community model.
- **Later instructions.** Fused branch field boundaries, displayed targets
  and register-save ranges are useful independently of exact flag effects
  or physical save ordering. Treat those details as model assumptions.
- **System behavior.** Engine-specific interrupt state, I/O ordering,
  `xdfence` completion, secondary transfer bases and the optional command
  unit require further evidence. A successful decode provides no timing
  or privilege guarantee.
- **Firmware coverage.** The [verification record](../../verification.md#firmware-accounting)
  measures visits from known entry points. A traversal can miss indirect
  destinations and overlays. A clean decode cannot identify the silicon
  revision or prove that all mapped bytes are executable.

## Reproduce an example

After [building the tests](../../../CONTRIBUTING.md#build-boundaries), use
the standalone probe on an extracted binary. Supply the inventory profile
name, file, logical base and logical entry, in that order. To reproduce
the [GT 640 PMU example](../../getting-started/firmware.md#why-a-long-call-is-insufficient)
on Linux, point `FALCON_CORPUS` at the extracted image collection.

```sh
image="$FALCON_CORPUS/NVIDIA.GT640.1024.120307/pmu/imem.bin"
build/core/tests/falcon_probe fuc4 "$image" 0 0 --list
```

Output consists of the hexadecimal logical PC, length and assembly.
Expect `a 4 lcall 0x9e` at the first call. The probe follows direct targets
and continuations in worklist order. The line after the call can be its
callee. Look up PC `e` to check the continuation. The probe enables optional
commands and has no IDB mappings or register-derived edges.

For a single instruction, use the example's PC as both base and entry.
In Bash, pass the bytes directly to the probe.

```bash
printf '\xf4\x1b\xfc' |
    build/core/tests/falcon_probe fuc5 /dev/stdin 0x100 0x100 --list
```

For `f4 1b fc` at PC `0x100`, expect `100 3 bra ne, 0xfc`.

For external reference setup, see [verification targets](../../../CONTRIBUTING.md#verification-targets).
For attribution and source distribution details, see [third-party notices](../../../THIRD_PARTY_NOTICES.md).
