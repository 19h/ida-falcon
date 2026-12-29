[← Documentation home](../../README.md) · [Installation](building.md) · [IDA analysis](../architecture.md)

# Load and validate a Falcon image

Start with the instruction bytes, their **logical IMEM origin**, and the
**logical entry PC**. Keep file offsets, Falcon addresses and IDA linear
addresses separate. An address in the ROM container need not appear anywhere
in the final database.

## Establish the code map

1. Confirm that the selected firmware stage contains Falcon code. An engine
   name alone can also identify images built for a different processor.
   Keep the extraction metadata with each IMEM and DMEM range.
2. Check `imem_base ≤ entry < imem_base + file_size` for a contiguous image.
   If this fails, obtain the resident page map or the correct stage before
   choosing a start address. A physical page dump may require reconstruction
   in [virtual PC order](../specifications/falcon/system.md#imem-translation).
3. In IDA, open `imem.bin` as a **Binary file**. Choose the [processor](#choose-a-profile),
   set a 32-bit segment, loading paragraph `0` and loading offset `imem_base`.
   For an already extracted image, start at file offset zero.
4. IDA starts analysis at the [selected entry](#automatic-analysis). Follow
   the first direct transfer and confirm its target lands at an instruction
   boundary in the expected stage.

For example, with `imem_base = 0x800` and `entry = 0x834`, the first executed
byte is file offset `0x34`. In a flat database with image base zero, it is
at EA `0x834`. After rebasing the image to `0x400000` it is at EA `0x400834`.
The code origin is still distinct from the first loaded offset. A long call
to `0x900` now resolves to EA `0x400900`.

## Automatic analysis

When opening a **new binary database** with autoanalysis enabled, the
[processor module](../../src/ida/entry.cpp) keeps loader-supplied entry points.
Otherwise it selects a starting address as follows.

1. For `imem.bin`, look for `info.json` in the same directory. The fields
   `imem_base` and `entry` accept unsigned 32-bit integers or decimal or
   `0x`-prefixed strings. If present, `imem_sha256` must match IDA's input
   file hash.
2. With matching metadata, translate file offset `entry - imem_base` through
   IDA's file mapping. For example, the Quadro RTX 3000 XUSB image begins at
   zero and enters at `0xe000`. If the recorded entry lies outside the
   mapped bytes, IDA reports the missing entry and skips function creation.
3. For other binaries or missing, malformed or mismatched metadata, try the
   first loaded address. A complete instruction must decode at that address.

IDA follows control flow from the selected entry. A second source of
[function starts](../architecture.md#function-discovery) covers routines
outside that path, including interrupt handlers and disconnected callers.
Leave flow tracing and function creation at call targets enabled. Check
the processor profile and load address if absolute calls miss their targets.

### Rescan an existing database

Restart IDA after upgrading the module. Reopen the database, open the
Falcon processor options, select **Discover additional IMEM functions now**
and confirm. The checkbox applies once. Reopening the database alone leaves
your analysis intact. The equivalent IDAPython command is

```python
import ida_auto
import ida_idp

ida_idp.process_config_directive("FALCON_DISCOVER = YES")
ida_auto.auto_wait()
```

Discovery uses the segment containing IDA's recorded start address. It
skips defined data and existing functions. If the database predates
automatic entry selection and has no start address, reopen the raw image
in a new database to run both passes.

To analyze a single routine in place, go to its known entry and press
`C`, then `P`. Alternatively, in IDAPython use the entry's **linear EA**.
For the image loaded at `0x800` with entry `0x834`, run this before rebasing.

```python
import ida_auto

ida_auto.auto_make_proc(0x834)
ida_auto.auto_wait()
```

## Choose a profile

Use the engine's documented revision where available. To test a candidate,
decode from a known entry through a direct call and its continuation. Check
the instruction lengths, register initialization and branch destinations
together. A valid instruction at an arbitrary byte is weak evidence.

| Short name | Useful discriminant |
| --- | --- |
| `falcon0` | `movf` sets flags, and shifts update only carry. Check how a following branch uses those flags. |
| `falcon3` | Legacy immediate moves with `cmp`, bitfield operations or IMEM translation. Check v4 separately if long transfers occur. |
| `falcon4` | Legacy encodings plus `3e` or `7e` long transfers. |
| `falcon` | v5. Compact immediate moves, `f3` calls, fused branches or multiple-register saves. |
| `falcon6` | Same recognized primary encodings as v5. Confirm the extended special-register assignments independently. |

Pass the short name with IDA's [processor switch](https://docs.hex-rays.com/core/user-interface/concepts/command-line-switches),
for example `-pfalcon4`. The v5 name is `falcon`. Selection applies to the
database. If the choice affects early instruction lengths, repeat the
comparison in fresh databases to avoid inheriting incorrect item boundaries.

### Why a long call is insufficient

The GT 640 PMU entry in the [verification corpus](../verification.md#firmware-accounting)
uses a legacy move before a long call. In isolation, the call also looks
valid on v5 and v6. The move and the use of `r0` to initialize `sp` make
v4 a better fit.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v4` | `0x0` | `f1 07 00 58` | `mov r0, 0x5800` |
| `v4` | `0x4` | `f0 03 00` | `sethi r0, 0x0` |
| `v4` | `0x7` | `fe 04 00` | `mov sp, r0` |
| `v4` | `0xa` | `7e 9e 00 00` | `lcall 0x9e` |
| `v4` | `0xe` | `f8 02` | `exit` |

On v5, `f1 07` has no legacy move form. Compare the RTX 4090 app01 PMU
entry, where a single compact move prepares the stack pointer. Both images
have `imem_base = entry = 0` in `info.json`. Their ROM offsets play no
part in this calculation.

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v6` | `0x0` | `d0 00 00 01 00` | `mov r0, 0x10000` |
| `v6` | `0x5` | `fe 04 00` | `mov sp, r0` |
| `v6` | `0x8` | `7e 52 96 00` | `lcall 0x9652` |
| `v6` | `0xc` | `f8 02` | `exit` |

These are the two images exercised by the [IDA integration test](../../tests/ida/run.py).
The second sequence decodes identically on v5 and v6. Its first five bytes
distinguish the modern layout from the legacy one. They cannot establish
which modern revision is present.

## Map DMEM and I/O

Load initialized data into a free, nonoverlapping linear range. Create a
separate data segment for each logical range. Use these case-sensitive
prefixes and an optional hexadecimal origin without `0x`. The name specifies
the address of the **first byte** in Falcon space.

| Segment | Example linear start | First logical byte | Example translation |
| --- | --- | --- | --- |
| `DMEM` | `0x10000` | `D[0]` | `D[0x14] → 0x10014` |
| `DMEM_F800` | `0x20000` | `D[0xf800]` | `D[0xf810] → 0x20010` |
| `IO` | `0x30000` | `I[0]` | `I[0x80] → 0x30080` |
| `IO_7000` | `0x40000` | `I[0x7000]` | `I[0x7100] → 0x40100` |

Choose sizes so exactly one segment covers each complete access. An empty
I/O segment is useful for register names. Switch tables require actual bytes.
Reanalyze affected code after loading, renaming or resizing segments.

### Check a data reference

| Profile | PC | Bytes | Disassembly |
| --- | --- | --- | --- |
| `v5` | `0x0` | `01 10` | `mov r1, 0x10` |
| `v5` | `0x2` | `98 12 01` | `ld.b32 r2, D[r1+0x4]` |

The displacement is one **element**. At dword width, the load reads the
four bytes at `D[0x14]`. With the example `DMEM` mapping, expect a read
cross-reference to `0x10014`. The operand can remain register-relative in
the listing. Inspect the reference before substituting a name.

## Diagnose unexpected output

| Symptom | Check first |
| --- | --- |
| Only startup routines appear | Check the start EA, flow tracing and call analysis. [Rescan an older database](#rescan-an-existing-database) after upgrading. |
| Relative branches look plausible, absolute targets miss by a constant | Check the image base, selector and logical IMEM origin. |
| Decoding diverges after `d0` or `d1` | Compare a legacy I/O store with a five-byte compact move. |
| Code stops at the last bytes of a segment | Check the instruction's [required length](../specifications/falcon/encoding.md) and whether all bytes are loaded in that segment. |
| An apparent command stays undefined | Check the [unit option](#optional-command-unit), selector and profile. |
| A data operand has no reference | Check segment spelling, range overlap, known base and index, and any forced operand text. |
| A jump table stays indirect | Check the [guard, table bytes and destinations](../architecture.md#switch-recognition). |

## Optional command unit

Use the processor options dialog to enable or disable command recognition.
The default is enabled on v5 and v6 and disabled on earlier profiles. IDA
stores the selection in the database. Native clients use the option key
`FALCON_COPROCESSOR` with type `IDPOPT_BIT`. A change in an open database
schedules reanalysis. The option enables [command decoding](../specifications/falcon/coprocessor.md)
and register names. Presence of the unit is an engine property.
