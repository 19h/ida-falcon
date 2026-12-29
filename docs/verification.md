[← Documentation home](../README.md) · [ISA evidence](specifications/falcon/sources.md) · [Run the tests](../CONTRIBUTING.md#verification-targets)

# Verification record

Use the host table to check which combinations were exercised. The decoder
tests measure agreement with the reference at specific byte addresses.
The firmware runs measure reachability under the selected profiles.

## Build and host coverage

| Configuration | Evidence |
| --- | --- |
| IDA SDK 9.3, Linux x86-64, Clang 23 | Release compile and link, exported LPH, execution in IDA 9.3 |
| IDA SDK 9.4, Linux x86-64, GCC 15.3 | Release compile and link, exported LPH, standalone tests and an integration run in IDA 9.6 |
| GCC 15.3, Linux x86-64 | AddressSanitizer and UndefinedBehaviorSanitizer on standalone and corpus tests |
| Clang 21, Linux x86-64 | One million libFuzzer runs with both sanitizers, seed 20261230, maximum length 96 |
| Windows x64, MSVC | CMake and installation paths implemented. Build and runtime unverified |

An IDA 9.4 runtime was unavailable. The separate 9.6 run exercised the
9.4 SDK build on that host. The [integration test](../tests/ida/run.py)
checks the kernel version and processor identity in text-mode IDA. It
creates and reopens a database, checks all five profiles, and verifies
formatted instructions, call and return classification, stack deltas,
register accesses, switch metadata and cross-references across a rebase.

The [IDA assertions](../tests/ida/smoke.py) run after autoanalysis. They
check the GT 640 PMU startup call on v4 and the Quadro RTX 3000 XUSB entry
branch on v5. Synthetic inputs cover disconnected code, a branch across a
jump, rescanning around defined data, nonzero load addresses, stale metadata,
unmapped entries, truncated instructions and disabled autoanalysis.

On `NVIDIA.RTX4090.24576.220830/app01_pmu/imem.bin` loaded at zero, both
`falcon` and `falcon6` produced 299 functions in IDA 9.3 and 9.6. Walking
the decoded layout independently of IDA's defined items identified 250
distinct direct-call targets. Each had a function at the target and a
reference from every observed call site. The test also checks the handlers
at `0x18`, `0x9812` and `0x9905`, and verifies that the branch to `0xf27`
stays inside the routine at `0xf0f`.

In the v5 comparison on IDA 9.6, entry-only analysis found nine functions.
Discovery classified 39,526 of 39,564 bytes as instructions. Converting
the remaining unknown bytes to code yielded no additional functions.
These counts describe one image. They do not establish ground truth for
unreferenced routine boundaries.

The installation test used a staged user directory containing spaces and
verified that cleaning the build left the installed file intact.

## Documentation checks

The [ISA tables](specifications/falcon/encoding.md) were checked against
the CSV inventories from both SDK builds. Expanding the documented families
by profile and width gave matching masks, values, lengths, mnemonics and
conditions. Each worked disassembly was also decoded from its listed bytes
at its stated PC with both standalone probes.

The [PMU entry sequences](getting-started/firmware.md#why-a-long-call-is-insufficient)
match the extracted IMEM files. The [IDAPython example](architecture.md#inspect-an-instruction-with-idapython)
was exercised in IDA 9.3 on the GT 640 image and the disposable switch
fixture. See [reproducing an example](specifications/falcon/sources.md#reproduce-an-example)
to check an individual instruction.

## ISA coverage

The standalone test visits 65,536 two-byte prefixes with 32 tails on each
of five revisions, for 10,485,760 trials. This exercises all 388 internal
forms. The tests include known byte sequences and negative examples
independent of the dispatch builder.

| Profile | Expanded dispatch patterns | External synthetic comparisons |
| --- | ---: | ---: |
| v0 | 392 | 73,792 |
| v3 | 431 | 73,792 |
| v4 | 433 | 73,792 |
| v5 | 532 | 73,792 |
| v6 | 532 | 73,792 |

Pattern totals include operand sizes and optional unit forms. The
synthetic comparisons cover every first-two-byte combination with a
seeded tail, a selector sweep, and direct and indirect optional-unit
forms. Coverage of longer instructions is sampled.

The reference is the supplied unmodified envytools checkout at `f102b823`
with the Ghidra-Rare `slotdis` driver. The test compares validity, byte
length, mnemonic, width, conditions, registers, memory expressions,
immediate values, bit ranges and targets. Normalization removes assembly
punctuation, register sigils, zero displacements, display-only branch tags
and differences in the spelling of negated predicates and unnamed special
registers. A 64-bit sign-extended PC is reduced to the Falcon 32-bit value.

All 368,960 synthetic comparisons matched. The reference's `-U` mode allows
unconsumed bits outside an encoding mask. Unknown instructions still fail.

## Firmware accounting

The external collection contains 1,628 index records. Counts here describe
the supplied snapshot. The test validates SHA-256 and size for each extracted
IMEM file before classifying it.

| Category | Records |
| --- | ---: |
| Duplicate entries within a ROM | 508 |
| RISC-V | 122 |
| Unknown core | 30 |
| Falcon with a nonzero encrypted fraction | 389 |
| Repeated eligible image and mapping | 401 |
| Entry outside the flat extracted range | 2 |
| Distinct eligible images traversed | 176 |
| **Total** | **1,628** |

Two XUSB v2 records for Quadro RTX 4000 and RTX 2080 Super have entry 0xe000
but an extracted range of 0 through 0xb3bf. The harness excludes these
from direct traversal because their overlay layout is unknown.

The index labels 32 distinct images modern based on a `7e` call but their
entry instructions use the legacy `f1 / 7` immediate move. The harness tests
these as v4 candidates. Nine broad legacy images run with both v3 and v4.
The remaining 135 run with v5 and v6. There is no positively identified v0
image in the verified subset.

The 320 image/profile runs yielded 1,316,660 reachable instruction visits,
zero unknown instructions, zero overlapping bytes and zero out-of-range direct
edges. The separate differential test compared one candidate profile per
image against envydis at 659,608 instruction addresses with zero differences.
The address list comes from the new decoder's traversal. This establishes
agreement at visited addresses only. It cannot establish that all code was
reached, that opaque bytes are code, or that a profile matches actual hardware.

## Performance

`make benchmark` compares a sequential scan of the expanded v5 encoding masks
against the indexed decoder on 65,536 deterministic random slots. It checks
that both select the same form before timing. The scan classifies forms
only. The indexed decoder also extracts operands. The firmware measurement
uses accepted slots from a linear pass over the supplied RTX 4090 app01 PMU
image. This differs from the direct-flow coverage measurement above.

A local Clang Release run gave median batch costs of 113.8 ns for linear
classification, 21.5 ns for full random-slot decoding and 23.0 ns for
firmware-slot decoding across nine batches. These measurements exclude IDA
database operations, text formatting and file I/O. System load and toolchain
choices affect the results. The benchmark is a comparison tool, with no
machine-specific pass threshold.
