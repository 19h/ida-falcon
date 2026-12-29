<h1 align="center">NVIDIA Falcon for IDA Pro</h1>

<p align="center">
  A native C++23 processor module for analyzing NVIDIA Falcon firmware in
  Hex-Rays IDA Pro 9.3 and 9.4. It disassembles Falcon v0, v3, v4, v5 and v6
  code, recovers stack frames and jump tables, and resolves references to
  data memory and I/O registers.
</p>

## Analyze an image

Build with CMake 3.25+, a C++23 toolchain and the [IDA SDK](https://github.com/HexRaysSA/ida-sdk)
matching your IDA installation. On Linux x86-64, run the following from the checkout.

```sh
make build IDA_SDK_DIR="$HOME/ida-sdk"
make test
make install
```

Restart IDA and open the extracted `imem.bin` as a **Binary file**. Select the
processor below, use a 32-bit segment with loading paragraph zero, and set
the loading offset to the image's logical `imem_base`. Keep `info.json` beside
the image for nonzero entry points. IDA follows startup code and
[discovers additional IMEM functions](docs/getting-started/firmware.md#automatic-analysis)
automatically. In an existing database, select **Discover additional IMEM
functions now** in the Falcon processor options.

See [Installation](docs/getting-started/building.md) for Windows x64, custom
user directories and side-by-side SDK builds. The [firmware guide](docs/getting-started/firmware.md)
walks through profile selection, address translation and a first data reference.

## Processor selection

| IDA processor | ISA | What to look for |
| --- | --- | --- |
| `falcon0` | v0 | [`movf` and early flag behavior](docs/specifications/falcon/alu.md#unary-operations) |
| `falcon3` | v3 | [Full flag comparisons](docs/specifications/falcon/alu.md#comparisons), bitfields and IMEM translation |
| `falcon4` | v4 | Legacy immediate moves alongside [long branches and calls](docs/specifications/falcon/control-flow.md#absolute-and-indirect-transfers) |
| `falcon` | v5 | Default. [Compact moves](docs/specifications/falcon/alu.md#immediate-moves), fused branches and register saves |
| `falcon6` | v6 | v5 instruction forms with [additional special registers](docs/specifications/falcon/registers.md#special-registers) |

## Documentation

- [Using IDA](docs/architecture.md) covers operand representation, register effects,
  cross-references, stack tracking and switch recognition.
  - [Check a data reference](docs/getting-started/firmware.md#check-a-data-reference) · [Inspect an instruction with IDAPython](docs/architecture.md#inspect-an-instruction-with-idapython)
- [Falcon ISA specification](docs/specifications/falcon/README.md)
  - [Machine state](docs/specifications/falcon/registers.md) · [Byte encoding](docs/specifications/falcon/encoding.md)
  - [Arithmetic and moves](docs/specifications/falcon/alu.md) · [Integer and bit operations](docs/specifications/falcon/integer.md)
  - [Data and stack](docs/specifications/falcon/memory.md) · [Control flow](docs/specifications/falcon/control-flow.md)
  - [Interrupts and traps](docs/specifications/falcon/exceptions.md) · [I/O, transfers and IMEM](docs/specifications/falcon/system.md)
  - [Optional command unit](docs/specifications/falcon/coprocessor.md) · [Sources and limitations](docs/specifications/falcon/sources.md)
- [Verification record](docs/verification.md) · [Development guide](CONTRIBUTING.md)

The module analyzes mapped Falcon code. Container extraction, execution and
decompilation are outside its scope.

## License

The processor module and documentation are licensed under the [MIT License](LICENSE).
See [Third-party notices](THIRD_PARTY_NOTICES.md) for attribution and applicable terms.
