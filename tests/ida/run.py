"""Test a staged processor module in disposable IDA databases."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main(runtime, module, version, corpus):
    script = Path(__file__).with_name("smoke.py").resolve()
    fixture = script.with_name("fixture.txt")
    idat = runtime / ("idat.exe" if os.name == "nt" else "idat")
    major = version[0] + "." + version[1]

    with tempfile.TemporaryDirectory(prefix="falcon-ida-") as directory:
        work = Path(directory)
        user = work / "user"
        database = work / "test.i64"
        log = work / "test.log"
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

        samples = {
            "v0": ("falcon0", fixture),
            "v3": ("falcon3", fixture),
            "legacy": ("falcon4", corpus / "NVIDIA.GT640.1024.120307/pmu/imem.bin"),
            "ada": ("falcon6", corpus / "NVIDIA.RTX4090.24576.220830/app01_pmu/imem.bin"),
        }
        phases = ["create", "reopen"]
        phases.extend(phase for phase, (_, path) in samples.items() if path.is_file())

        for phase in phases:
            args = [idat, "-A", f"-L{log}", f'-S"{script}"']
            if phase == "create":
                args.extend(["-c", "-pfalcon", "-TBinary file", f"-o{database}", fixture])
            elif phase in samples:
                processor, path = samples[phase]
                args.extend(["-c", f"-p{processor}", "-TBinary file",
                             f"-o{work / (phase + '.i64')}", path])
            else:
                args.append(database)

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
