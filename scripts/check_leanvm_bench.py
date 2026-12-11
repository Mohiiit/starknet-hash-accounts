#!/usr/bin/env python3
"""Run one Avail leanVM guest and check every fixture's cycle count against its pinned reference."""
import argparse
from pathlib import Path
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
GUESTS = {
    "grandpa": ("vectorx_justification_cost", "leanvm-lean-xmss-vectorx.md"),
    "babe": ("babe_header_range_cost", "leanvm-lean-xmss-babe.md"),
}


def cycles(table):
    """Map each numeric results row's first three fixture fields to its executed cycles."""
    values = {}
    for line in table.splitlines():
        columns = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(columns) == 8 and columns[0].isdigit():
            case = tuple(columns[:3])
            if case in values:
                raise ValueError(f"duplicate fixture {case}")
            values[case] = int(columns[3])
    if not values:
        raise ValueError("no benchmark cases found")
    return values


def main():
    """Run the pinned release bench with native CPU features and validate deterministic work."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guest", choices=GUESTS)
    guest = parser.parse_args().guest
    executable, report = GUESTS[guest]
    source = ROOT / "benchmarks" / "avail"
    reference = source / "bench" / report
    if not reference.is_file():
        parser.error("initialize the benchmark with git submodule update --init benchmarks/avail")
    expected = cycles(reference.read_text())
    command = ["cargo", "bench", "--locked", "-p", "lean-xmss-leanvm-host",
               "--features", "experimental-prover", "--bench", executable]
    result = subprocess.run(command, cwd=source, env={**os.environ, "RUSTFLAGS": "-C target-cpu=native"},
                            stdout=subprocess.PIPE, text=True)
    print(result.stdout, end="", flush=True)
    if result.returncode:
        return result.returncode
    actual = cycles(result.stdout)
    if expected != actual:
        for case in sorted(expected.keys() | actual.keys()):
            if expected.get(case) != actual.get(case):
                print(f"{case}: reference {expected.get(case)}, measured {actual.get(case)}", file=sys.stderr)
        return 1
    print(f"Verified {len(expected)} {guest.upper()} fixture cycle counts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
