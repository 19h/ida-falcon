[← Documentation home](README.md) · [ISA specification](docs/specifications/falcon/README.md) · [Verification record](docs/verification.md)

# Development guide

## Build boundaries

The C++23 core depends on the standard library. The IDA target is a separate
CMake module with hidden symbol visibility and an exported `LPH`. Its SDK link
library is used at build time. No SDK search path is embedded in the binary.

The IDA 9.4 SDK uses address-based frame events and segment snapshots. The 9.3
adapter uses the corresponding pointer-based APIs. Keep SDK conditionals within
the adapter and build against each version independently.

To run the architecture tests without an SDK, use a separate build directory.

```sh
cmake -S . -B build/core -DFALCON_IDA=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build build/core --parallel
ctest --test-dir build/core --output-on-failure
```

## Verification targets

| Target | Requirements |
| --- | --- |
| `make test` | C++23 toolchain, standalone tests enabled |
| `make inventory` | Standalone tests enabled |
| `make test-corpus` | Python 3.10+ and `FALCON_CORPUS` |
| `make test-differential` | Linux, Python 3.10+, C compiler, Flex, Bison and `FALCON_REF` |
| `make test-ida` | Python 3.10+, matching licensed `IDA_RUNTIME` with working IDAPython |
| `make check` | Runs all suites configured in this build |
| `make benchmark` | Release build recommended |

The Makefile points to the supplied local collection by default. Override
`FIRMWARE_ROOT` to use another directory containing `falcon_images` and `ref`.
CMake accepts `FALCON_CORPUS` and `FALCON_REF` independently. Neither is required
to build the module. CTest registers optional tests only when the corresponding
inputs are configured. An explicitly requested empty suite fails.

```sh
make check BUILD_DIR=build/93 \
    IDA_SDK_DIR=/opt/ida-sdk-9.3 \
    IDA_RUNTIME=/opt/ida-9.3 \
    FIRMWARE_ROOT=/data/nvidia-firmware
```

The differential suite builds the local envytools checkout and Ghidra-Rare's
`test/slotdis.c` in the CMake build directory. It does not patch their sources.
Use trusted reference checkouts. The integration runner prepends a temporary
user directory to IDA's search path, installs to that directory, and creates
disposable databases. Existing user directories remain on the search path for
IDA configuration, licensing and IDAPython. Installed user plugins can also load.

### Sanitizers and fuzzing

```sh
cmake -S . -B build/sanitized -DFALCON_IDA=OFF \
    -DFALCON_SANITIZE=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build/sanitized --parallel
ctest --test-dir build/sanitized --output-on-failure

cmake -S . -B build/fuzz -DFALCON_IDA=OFF \
    -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DFALCON_SANITIZE=ON -DFALCON_FUZZ=ON
cmake --build build/fuzz --target falcon_fuzz --parallel
build/fuzz/falcon_fuzz -runs=1000000 -max_len=96 -seed=20261230
```

Use a Clang installation with matching compiler-rt and libFuzzer libraries.
The first input byte selects the revision and optional unit. The harness
checks bounded reads, shortest successful decode, encoding preservation,
rendering, abstract values and register effects. It verifies that discovered
function offsets are ordered, unique, decodable and exclude the supplied entry.

## Adding an instruction

1. Record the evidence for the mask, field positions, length, revision and
   semantics. Describe disagreements with existing implementations.
2. Add the operation and its mnemonic to the architecture header. Review
   contiguous operation groups used for stack and shift classification.
3. Define an encoding in the appropriate catalogue family. Reuse an existing
   field when its bit layout and interpretation match. Add a field extractor,
   minimum size check and inventory name for a new layout.
4. Specify the first operand's access. All subsequent operands are read.
   Update implicit effects, stack behavior, constant propagation and native
   analysis where the new instruction requires them.
5. Add manually derived positive and negative examples. Test at least one
   incompatible revision and every truncated prefix. Check disassembly and
   IDA references for new control-flow or memory forms.
6. Update the [instruction index](docs/specifications/falcon/README.md#instruction-index),
   opcode map and family entry. Include a byte example at a logical PC and
   identify any limits on the proposed semantics.
7. Review the expanded inventory and differential failures before changing
   the corpus baseline. Every baseline row records an IMEM hash, revision,
   IMEM base, entry, instruction count and a SHA-256 fingerprint of the full
   traversal summary. An intentional change requires a documented reason.

## Code review

Use the repository's ClangFormat configuration. Keep validation, operand
extraction, analysis and presentation separate. Prefer small typed functions
and demonstrably bounded data structures. Keep storage allocation out of the
decoder. Avoid instructions whose meaning is inferred only from unused
encoding space.

```sh
clang-format --dry-run --Werror src/ida/*.cpp src/analysis/*.cpp
cmake -S . -B build/default -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
clang-tidy -p build/default src/decoder/decoder.cpp src/analysis/*.cpp src/ida/*.cpp
```
