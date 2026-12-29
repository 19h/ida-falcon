"""Validate the local image collection and trace direct control flow from each entry."""

from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def main(probe, root, verify=None):
    baseline = {}
    for line in Path(__file__).with_suffix(".baseline").read_text().splitlines():
        digest, profile, base, entry, count, signature = line.split()
        baseline[digest, profile, int(base, 0), int(entry, 0)] = count, signature

    with (root / "index.csv").open(newline="") as stream:
        records = list(csv.DictReader(stream))

    totals = Counter()
    seen = set()
    for row in records:
        if row["duplicate_in_rom"]:
            totals["duplicate"] += 1
            continue

        folder = root / Path(row["rom"]).stem / row["image"]
        code = folder / "imem.bin"
        info = json.loads((folder / "info.json").read_text())
        data = code.read_bytes()
        digest = hashlib.sha256(data).hexdigest()

        if digest != row["imem_sha256"] or digest != info["imem_sha256"]:
            raise ValueError(f"IMEM hash mismatch in {folder}")
        if len(data) != int(row["imem_size"], 0):
            raise ValueError(f"IMEM size mismatch in {folder}")

        if row["core"] != "falcon":
            totals[row["core"]] += 1
            continue
        if float(row["encrypted_fraction"]):
            totals["opaque"] += 1
            continue

        base = int(row["imem_base"], 0)
        entry = int(row["entry"], 0)
        modern = row["isa"].startswith("fuc5+")
        # A long call (7e) also exists on v4. A legacy mov at the declared
        # entry distinguishes those PMU images from the redesigned v5 ISA.
        if not base <= entry < base + len(data):
            totals["outside"] += 1
            continue

        offset = entry - base
        legacy_mov = (offset + 4 <= len(data) and data[offset] == 0xf1
                      and (data[offset + 1] & 15) == 7)
        if modern and legacy_mov:
            profiles = ("fuc4",)
        elif modern:
            profiles = ("fuc5", "fuc6")
        else:
            profiles = ("fuc3", "fuc4")
        identity = digest, base, entry, profiles
        if identity in seen:
            totals["shared"] += 1
            continue
        seen.add(identity)

        if modern and legacy_mov:
            totals["v4_candidate"] += 1

        for profile in profiles:
            args = [probe, profile, code, str(base), str(entry)]
            result = subprocess.check_output(args, text=True).split()
            decoded, invalid, external, overlap = map(int, result[:4])
            expected = baseline.get((digest, profile, base, entry))
            if expected:
                fingerprint = hashlib.sha256(" ".join(result).encode()).hexdigest()
                if expected != (result[0], fingerprint):
                    raise ValueError(f"{folder} {profile} changed from {expected} to {result}")
                totals["baseline"] += 1

            totals[profile] += 1
            totals["decoded"] += decoded
            totals["invalid"] += invalid
            totals["external"] += external
            totals["overlap"] += overlap
            print(digest, profile, hex(base), hex(entry), row["device"], row["image"], *result)
        if verify:
            verify(probe, profiles[0], code, base, entry)

    print(len(records), "records,", len(seen), "distinct eligible mappings", dict(totals))
    if not totals["decoded"] or totals["invalid"] or totals["overlap"]:
        raise ValueError("empty traversal, unknown instruction or overlapping instructions")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
