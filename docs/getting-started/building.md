[← Documentation home](../../README.md) · [Load firmware →](firmware.md)

# Build and install the processor module

Build one module for each IDA SDK version you use. All Falcon revisions ship
in the same module. The SDK and reference firmware are unnecessary at run time.

| Host | Compiler | Default installation |
| --- | --- | --- |
| Linux x86-64 | GCC or Clang | `$HOME/.idapro/procs/falcon.so` |
| Windows x64 | MSVC, Visual Studio 2022 | `%APPDATA%\Hex-Rays\IDA Pro\procs\falcon.dll` |

Use CMake 3.25 or later and a C++23 standard library with `std::expected` and
`std::byteswap`. Point `IDA_SDK_DIR` at the [IDA SDK](https://github.com/HexRaysSA/ida-sdk)
checkout or its `src` directory. The configuration checks `IDA_SDK_VERSION` in
`include/pro.h` for `930` or `940` and links the host library from the same SDK.

## Linux

GNU Make wraps CMake and CTest. The default SDK location is `$HOME/ida-sdk`.

```sh
make build IDA_SDK_DIR=/opt/ida-sdk-9.3
make test
make install
```

`make test` runs the standalone tests. Both `test` and `install` build first.
`make clean` removes build products in `BUILD_DIR` and retains the CMake cache
and installed processor. Use a fresh directory to change compilers.

| Make variable | Default | Purpose |
| --- | --- | --- |
| `BUILD_DIR` | `build/default` | CMake binary directory and cache |
| `CONFIG` | `Release` | Build and installation configuration |
| `JOBS` | `4` | Parallel build jobs |
| `CMAKE_ARGS` | Empty | Extra configure options |
| `PREFIX` | IDA user directory | Parent of `procs` |

## Windows

From a Visual Studio developer PowerShell, select the x64 toolchain explicitly.

```powershell
cmake -S . -B build/win -G "Visual Studio 17 2022" -A x64 -DIDA_SDK_DIR=C:/dev/ida-sdk
cmake --build build/win --config Release --parallel
ctest --test-dir build/win -C Release -L standalone --output-on-failure
cmake --install build/win --config Release
```

Close any IDA process using the DLL before replacing it. The
[verification record](../verification.md#build-and-host-coverage) distinguishes
configured targets from builds exercised in IDA.

## Separate IDA installations

The two SDK builds export the same processor identity and install with the
same filename. Use separate build directories **and** separate IDA user
directories to keep both available.

```sh
make install BUILD_DIR=build/93 IDA_SDK_DIR=/opt/ida-sdk-9.3 PREFIX="$HOME/.ida93"
make install BUILD_DIR=build/94 IDA_SDK_DIR=/opt/ida-sdk-9.4 PREFIX="$HOME/.ida94"
```

Launch each IDA instance with `IDAUSR` pointing to the matching directory.
With no explicit prefix, CMake selects the first entry of `IDAUSR` at initial
configuration, falling back to the platform default. Later environment
changes leave that cached value in place. Override it with `PREFIX` or
`-DCMAKE_INSTALL_PREFIX=…`. To stage a single install without changing the cache,
use `cmake --install build/93 --prefix /path/to/ida-user`.

## Verify the installation

Restart IDA, open a raw binary and check the processor list for NVIDIA Falcon.
If the module is absent, check the exact destination in the build directory's
`install_manifest.txt` and the SDK version in the configure output. A prefix
ending in `procs` installs one directory too deep.

For link failures, check for `lib/x64_linux_64/libida.so` or
`lib/x64_win_64/ida.lib` below the SDK source directory. For an SDK-free
decoder build or a licensed IDA integration run, see the
[development guide](../../CONTRIBUTING.md).
