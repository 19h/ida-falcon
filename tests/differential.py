"""Compare first-instruction decoding against the pinned, external envydis oracle."""

import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile

import corpus


def build_oracle(root, build):
    source = root / "disassemblers/envytools__envytools"
    driver = root / "ghidra/aleph-void__AV-Ghidra-SLEIGH-NVIDIA-Falcon/test/slotdis.c"

    subprocess.run(["cmake", "-S", source, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
                    "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"], check=True)
    subprocess.run(["cmake", "--build", build, "--target", "envydis", "-j4"], check=True)
    exe = build / "slotdis"
    subprocess.run(["cc", "-O2", driver, "-I", source / "include", "-o", exe,
                    "-Wl,--start-group", build / "envydis/libenvy.a", build / "easm/libeasm.a",
                    build / "util/libenvyutil.a", "-Wl,--end-group"], check=True)
    return exe


def samples():
    randomizer = random.Random(1024)
    for prefix in range(65536):
        yield prefix.to_bytes(2, "little") + randomizer.randbytes(6)
    for selector in range(32):
        for opcode in range(256):
            yield bytes([opcode, 0x57, selector, 0x82, selector, 7, 0, 0])
        yield bytes([0xf2, 0x4c, selector, 0, 0, 0, 0, 0])
        yield bytes([0xf5, 0x3c, 0x12, 0x80 | (selector << 2), 0, 0, 0, 0])


def canonical(line):
    if line.startswith("0 "):
        return "0"
    line = re.sub(r"^([2-6]) [BC] ", r"\1 ", line)
    line = re.sub(r"\$s(\d+)", r"sr\1", line)
    line = line.replace("$", "").replace(",", "").replace(".b", " b")
    line = line.replace("not p", "!p").replace("+0x0]", "]")
    line = re.sub(r"0xffffffff([0-9a-f]{8})", r"0x\1", line)
    return " ".join(line.split())


def compare(probe, oracle, profile, data, fd):
    path = f"/proc/self/fd/{fd}"

    def output(args):
        return subprocess.check_output(args, pass_fds=(fd,), text=True).splitlines()

    expected = output([oracle, profile, "8", path, "-F", "crypt", "-U"])
    actual = output([probe, profile, path])
    mismatches = 0

    for index, (reference, result) in enumerate(zip(expected, actual, strict=True)):
        reference = reference.split(" ", 1)[1]
        if canonical(reference) != canonical(result):
            if mismatches < 10:
                print(profile, data[index * 8:index * 8 + 6].hex(), reference, "!=", result)
            mismatches += 1

    if len(actual) != len(data) // 8:
        raise ValueError(f"{profile} produced an incomplete slot stream")
    print(profile, len(actual), "slots,", mismatches, "differences")
    return mismatches


def verify_image(oracle, probe, profile, code, base, entry):
    args = [probe, profile, code, str(base), str(entry), "--list"]
    actual = subprocess.check_output(args, text=True).splitlines()
    addresses = "".join(line.split()[0] + "\n" for line in actual).encode()
    with tempfile.TemporaryFile() as buffer:
        fd = buffer.fileno()
        if os.write(fd, addresses) != len(addresses):
            raise OSError("short address buffer")
        args = [oracle, profile, "8", code, "-F", "crypt", "-U",
                "-l", f"/proc/self/fd/{fd}", "-b", hex(base)]
        expected = subprocess.check_output(args, pass_fds=(fd,), text=True).splitlines()

    for lhs, rhs in zip(actual, expected, strict=True):
        pc, decoded = lhs.split(" ", 1)
        ref_pc, reference = rhs.split(" ", 1)
        if int(pc, 16) != int(ref_pc, 16) or canonical(decoded) != canonical(reference):
            raise ValueError(f"{code}: {lhs} != {rhs}")

    return len(actual)


def main():
    probe, root, build = map(Path, sys.argv[1:4])
    oracle = build_oracle(root, build)
    data = b"".join(samples())
    with tempfile.TemporaryFile() as buffer:
        fd = buffer.fileno()
        if os.write(fd, data) != len(data):
            raise OSError("short sample buffer")
        differences = sum(compare(probe, oracle, name, data, fd)
                          for name in ("fuc0", "fuc3", "fuc4", "fuc5", "fuc6"))

    if len(sys.argv) > 4 and (Path(sys.argv[4]) / "index.csv").is_file():
        counts = []

        def verify(*args):
            counts.append(verify_image(oracle, *args))

        corpus.main(probe, Path(sys.argv[4]), verify)
        print("Matched", sum(counts), "reachable instructions across", len(counts), "images")

    return int(differences != 0)


if __name__ == "__main__":
    sys.exit(main())
