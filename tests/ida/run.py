"""Test a staged processor module in disposable IDA databases."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def synthetic_images(work):
    # Present real instructions to the binary loader before ev_newfile fires.
    code = bytes.fromhex(
        "f9 32 "        # mpush r3
        "01 10 "        # mov r1, 0x10
        "98 12 01 "     # ld.b32 r2, D[r1+4]
        "f4 1b 06 "     # bra ne, 13
        "f3 10 00 "     # call 16
        "fb 31 "        # mpopret r3
        "00 "
        "f8 00"         # ret
    )
    fixture = work / "fixture.bin"
    fixture.write_bytes(code.ljust(0x60, b"\0"))

    legacy = work / "legacy.bin"
    legacy.write_bytes(bytes.fromhex("b9 12 02 f8 00"))

    truncated = work / "truncated.bin"
    truncated.write_bytes(bytes.fromhex("7e 00 01"))

    disconnected = work / "disconnected.bin"
    disconnected.write_bytes(bytes.fromhex(
        "f8 02 "         # exit
        "f4 0b 07 "      # bra e, 9
        "3e 0c 00 00 "   # lbra 12
        "f3 0e 00 "      # call 14
        "f8 00 "         # ret
        "f8 00"          # ret
    ).ljust(0x40, b"\0"))

    images = {
        "create": ("falcon", fixture),
        "disconnected": ("falcon", disconnected),
        "disabled": ("falcon", fixture),
        "v0": ("falcon0", legacy),
        "v3": ("falcon3", legacy),
        "truncated": ("falcon", truncated),
    }

    # Both offsets decode. Only the matching metadata should select offset four.
    image = bytes.fromhex("f8 02 f8 02 01 10 f8 00")
    digest = hashlib.sha256(image).hexdigest()
    for phase, entry, checksum in (
        ("offset", 0x804, digest),
        ("stale", "0x804", "0" * 64),
        ("overlay", "0x808", digest),
    ):
        folder = work / phase
        folder.mkdir()
        binary = folder / "imem.bin"
        binary.write_bytes(image)
        metadata = {"imem_base": "0x800", "entry": entry, "imem_sha256": checksum}
        (folder / "info.json").write_text(json.dumps(metadata), encoding="utf-8")
        images[phase] = ("falcon", binary)

    return images


def main(runtime, module, version, corpus):
    script = Path(__file__).with_name("smoke.py").resolve()
    idat = runtime / ("idat.exe" if os.name == "nt" else "idat")
    major = version[0] + "." + version[1]

    with tempfile.TemporaryDirectory(prefix="falcon-ida-") as directory:
        work = Path(directory)
        user = work / "user"
        defaults = (Path(os.environ["APPDATA"]) / "Hex-Rays/IDA Pro"
                    if os.name == "nt" else Path.home() / ".idapro")
        search = os.pathsep.join([str(user), os.getenv("IDAUSR", str(defaults))])
        env = dict(os.environ, IDAUSR=search, IDADIR=str(runtime),
                   FALCON_VERSION=major, LD_LIBRARY_PATH=str(runtime))

        build = module.parent
        install = ["cmake", "--install", build, "--prefix", user]
        if not (build / "cmake_install.cmake").exists():
            install = ["cmake", "--install", build.parent, "--config", build.name,
                       "--prefix", user]
        subprocess.run(install, check=True)

        samples = synthetic_images(work)
        pmu = corpus / "NVIDIA.RTX4090.24576.220830/app01_pmu/imem.bin"
        samples.update(
            legacy=("falcon4", corpus / "NVIDIA.GT640.1024.120307/pmu/imem.bin"),
            ada_v5=("falcon", pmu),
            ada_v6=("falcon6", pmu),
            xusb=("falcon", corpus / "NVIDIA.QuadroRTX3000.6144.200331/xusb/imem.bin"),
        )
        phases = [phase for phase, (_, path) in samples.items() if path.is_file()]
        reopen = {"reopen": "create", "rescan": "disconnected"}
        phases.extend(reopen)

        for phase in phases:
            log = work / f"{phase}.log"
            args = [idat, "-A", f"-L{log}", f'-S"{script}"']
            if phase == "disabled":
                args.append("-a")
            elif phase == "offset":
                args.append("-b80")

            if phase in reopen:
                args.append(work / f"{reopen[phase]}.i64")
            else:
                processor, path = samples[phase]
                database = work / f"{phase}.i64"
                args.extend(["-c", f"-p{processor}", "-TBinary file", f"-o{database}", path])

            env["FALCON_PHASE"] = phase
            try:
                result = subprocess.run(args, cwd=work, env=env, timeout=90)
            finally:
                report = log.read_text(errors="replace") if log.exists() else ""
                print(report[-3000:])

            if result.returncode or f"FALCON_OK {phase}" not in report:
                raise RuntimeError(f"IDA {major} {phase} failed with {result.returncode}")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3], Path(sys.argv[4]))
