# ida-falcon

Native C++23 processor module for the NVIDIA Falcon microcontroller in IDA Pro
9.3 and 9.4. The module decodes little-endian v0, v3, v4, v5 and v6 instructions,
renders Falcon assembly, and supplies code, memory, register, stack and switch
analysis to IDA. Its only runtime dependency beyond the C++ toolchain is IDA.

## Build and install

Use CMake 3.25 or newer, a C++23 standard library with `std::expected`, and the
[IDA SDK](https://github.com/HexRaysSA/ida-sdk) for your IDA version. The build
accepts the SDK checkout or its `src` directory. Linux defaults to `$HOME/ida-sdk`.

```sh
make build IDA_SDK_DIR="$HOME/ida-sdk"
make test
make install
```

The Makefile uses GNU Make. It defaults to a Release build in `build/default`.
Set `JOBS`, `CONFIG`, `BUILD_DIR` and `CMAKE_ARGS` to customize the build.
`make clean` removes CMake build products in the selected directory and retains
the CMake cache and installed processor.

| Platform | Toolchain | Installed file |
| --- | --- | --- |
| Linux x86-64 | GCC or Clang | `$HOME/.idapro/procs/falcon.so` |
| Windows x64 | Visual Studio 2022 with C++23 support | `%APPDATA%\Hex-Rays\IDA Pro\procs\falcon.dll` |

On Windows, run the following in a Visual Studio developer shell. GNU Make is
optional when using CMake directly.

```powershell
cmake -S . -B build/win -G "Visual Studio 17 2022" -A x64 -DIDA_SDK_DIR=C:/dev/ida-sdk
cmake --build build/win --config Release --parallel
ctest --test-dir build/win -C Release -L standalone --output-on-failure
cmake --install build/win --config Release
```

On first configuration the first entry in `IDAUSR` overrides the platform
default. Set `PREFIX` in Make or `CMAKE_INSTALL_PREFIX` in CMake to override it.
Supply the parent of `procs`. For a one-time destination use
`cmake --install build/default --prefix /path/to/ida-user`.

Build different SDK versions in separate directories. Both modules export
the same processor identity and install under the same filename. Keep their
user directories separate when using the two runtimes concurrently.

```sh
make build BUILD_DIR=build/93 IDA_SDK_DIR=/opt/ida-sdk-9.3
make build BUILD_DIR=build/94 IDA_SDK_DIR=/opt/ida-sdk-9.4
```

## Load an extracted image

1. Restart IDA after installation. Open the extracted `imem.bin` as a binary file.
2. Select the matching NVIDIA Falcon processor from the table below. Set a
   32-bit segment, loading paragraph zero and loading offset equal to the
   logical `imem_base` from the extraction metadata.
3. Start code and create a function at `entry` if IDA has no entry point. Check
   that the entry falls within the mapped image.
4. For data references, load each DMEM region at a free, nonoverlapping IDA
   address. Name the segment `DMEM` for logical address zero or `DMEM_F800`
   for logical address 0xf800. Use `IO` or `IO_<hex>` for I/O registers.
   Reanalyze the code after adding or changing mappings.

| IDA short name | ISA | Distinguishing behavior |
| --- | --- | --- |
| `falcon0` | v0 | Original ALU and flag rules, including `movf` |
| `falcon3` | v3 | Extended comparisons, bitfields, division and TLB forms |
| `falcon4` | v4 | Legacy encoding with 24-bit long branches and calls |
| `falcon` | v5 | Default. Compact moves, revised ALU, stack and memory forms |
| `falcon6` | v6 | v5 encoding with additional named special registers |

IDA also accepts the short names on its command line, for example `-pfalcon4`.
Select the revision per database. A `7e` long call alone cannot distinguish
v4 from v5. The supplied GT 640 PMU image is a useful v4 example.

The processor options dialog controls optional coprocessor instruction
recognition. It defaults on for v5/v6 and off for older profiles. The setting
is stored in the database. The native options key is `FALCON_COPROCESSOR`
with type `IDPOPT_BIT`.

## Verification and further reading

- [ISA and analysis model](docs/architecture.md) covers field layout, operand
  syntax, register effects, mapping rules, and conservative analysis boundaries.
- [Verification record](docs/verification.md) describes the tested configurations,
  firmware corpus, external oracle and performance measurements.
- [Development guide](CONTRIBUTING.md) explains the decoder, test targets and
  extension workflow.
- [Research and notices](THIRD_PARTY_NOTICES.md) records the reference sources.

The module is for static analysis of mapped Falcon code. It does not unpack
firmware containers, execute the instructions or provide a decompiler backend.
