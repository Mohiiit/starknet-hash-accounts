#!/usr/bin/env python3
"""Lower bound on the validate cost of one LMS signature for every NIST SP 800-208 n = 24
LM-OTS set, with SHAKE256/192 and with SHA-256/192, at LMS height 5 (the smallest).

A verifier runs chain steps (one 47-byte hash each), the one-time public-key hash
(22 + 24 p bytes), the message hash (the ratchet's 80-byte message: 126 bytes), the leaf
(46 bytes) and h interior nodes (70 bytes each). The script counts compression-function
calls (136-byte Keccak-f[1600] blocks for SHAKE256, 64-byte blocks for SHA-256) for the
fewest chain steps any signature can need, the mean over random Q, and the most. It
multiplies them by the measured marginal cost of one block (pqbench_lms component
benchmarks `bench_shake192_36block` and `bench_sha256_2block`), so every figure is a lower
bound: it leaves out all Cairo work around the hash calls.

With `--target GAS` it also prints, for each SHAKE256/192 option, the floor under the keccak
syscall's own price (a fixed cost per call plus a cost per block, `--per-call` and
`--per-block`, with no Cairo work at all), and the share of random signatures that could
come in under GAS even at that floor. XMSS with SHAKE256/192 (SP 800-208 Section 5.4, w = 16,
len = 51) is included: each WOTS+ chain step there is three hash calls (PRF for the key, PRF
for the bitmask, F).

Usage: lms_cost_model.py [--target GAS] [--per-call GAS] [--per-block GAS]
"""
import argparse
import json
import os
import random
import sys
from math import comb

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hss_ref import OtsParams, blocks, digits  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_E = json.load(open(os.path.join(ROOT, "efficiency_baseline.json")))["entries"]
# Measured marginal L2 gas per block (see the docstring).
GAS_PER_BLOCK = {
    "shake256": (_E["shake192_36block"]["l2_gas"] - _E["shake192_1block"]["l2_gas"]) / 35,
    "sha256": _E["sha256_2block"]["l2_gas"] - _E["sha256_1block"]["l2_gas"],
}
FALCON_SHAKE = _E["falcon_512_shake_validate"]["l2_gas"]
H = 5
MSG = 80


def checksum_steps(ots, compl):
    c = (compl << ots.ls) & 0xFFFF
    b = c.to_bytes(2, "big")
    top = 2**ots.w - 1
    return sum(top - ((b[(i * ots.w) // 8] >> (8 - (ots.w * (i % (8 // ots.w)) + ots.w))) & top) for i in range(ots.v))


def steps_range(ots):
    top = 2**ots.w - 1
    vals = [compl + checksum_steps(ots, compl) for compl in range(ots.u * top + 1)]
    rng = random.Random(1)
    mean = sum(
        sum(top - a for a in digits(rng.randbytes(24), ots)) for _ in range(20000)
    ) / 20000
    return min(vals), mean, max(vals)


def fixed_blocks(backend, ots):
    return (
        blocks(backend, 22 + 24 * ots.p)
        + blocks(backend, 22 + 24 + MSG)
        + blocks(backend, 46)
        + H * blocks(backend, 70)
    )


def floor_section(target, per_call, per_block):
    """Syscall-only floor for each SHAKE256/192 option and the share of signatures under
    `target` at that floor."""
    print(f"\nSyscall-only floor ({per_call:,} per call + {per_block:,} per block), target {target:,}:")
    for w in (1, 2, 4):
        ots = OtsParams(24, w)
        top = 2**w - 1
        fixed_calls = 1 + 1 + 1 + H  # message, public-key hash, leaf, path
        fixed_blocks = fixed_blocks_of(ots)
        lo, mean, hi = steps_range(ots)
        cost = lambda st: (fixed_calls + st) * per_call + (fixed_blocks + st) * per_block
        # Largest step count under the target, and the share of random Q at or below it.
        smax = int((target - fixed_calls * per_call - fixed_blocks * per_block) // (per_call + per_block))
        share = share_at_most(ots, smax)
        print(f"  LMS_SHAKE_M24_H5 + LMOTS_SHAKE_N24_W{w}: mean {cost(mean)/1e6:.1f}M, best {cost(lo)/1e6:.1f}M, worst {cost(hi)/1e6:.1f}M;"
              f" under target needs <= {smax} chain steps: {share:.2e} of signatures")
    # XMSS-SHAKE256_10_192: 51 chains of w = 16, three one-block calls per chain step, an
    # L-tree of 50 nodes (4 calls each: key, two bitmasks, H), h = 10 tree nodes (4 calls).
    ots = OtsParams(24, 4)
    lo, mean, hi = steps_range(ots)
    calls = lambda st: 3 * st + 4 * 50 + 4 * 10 + 1
    print(f"  XMSS-SHAKE256_10_192: mean {calls(mean) * (per_call + per_block)/1e6:.0f}M, best {calls(lo) * (per_call + per_block)/1e6:.0f}M")


def share_at_most(ots, smax):
    """Share of random Q whose LM-OTS signature needs at most `smax` chain steps (exact for
    w = 1; sampled otherwise)."""
    if ots.w == 1:
        tot = sum(comb(ots.u, z) for z in range(ots.u + 1) if z + checksum_steps(ots, z) <= smax)
        return tot / 2**ots.u
    rng = random.Random(2)
    top = 2**ots.w - 1
    hits = sum(sum(top - a for a in digits(rng.randbytes(24), ots)) <= smax for _ in range(20000))
    return hits / 20000


def fixed_blocks_of(ots):
    return fixed_blocks("shake256", ots)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", type=int)
    ap.add_argument("--per-call", type=int, default=32_380)
    ap.add_argument("--per-block", type=int, default=171_707)
    args = ap.parse_args()
    print(f"{'set':28s} {'p':>4s} {'steps min/mean/max':>22s} {'blocks min/mean/max':>22s} {'L2 gas lower bound min/mean/max':>40s}")
    for backend, name in (("shake256", "SHAKE_N24"), ("sha256", "SHA256_N24")):
        for w in (1, 2, 4, 8):
            ots = OtsParams(24, w)
            lo, mean, hi = steps_range(ots)
            fb = fixed_blocks(backend, ots)
            g = GAS_PER_BLOCK[backend]
            b = (lo + fb, mean + fb, hi + fb)
            gas = tuple(x * g for x in b)
            flag = "  all above Falcon-512 SHAKE" if gas[0] > FALCON_SHAKE else ""
            print(
                f"LMOTS_{name}_W{w:<8d} {ots.p:>4d} {lo:>6d} /{mean:>7.1f} /{hi:>5d}  "
                f"{b[0]:>6d} /{b[1]:>7.1f} /{b[2]:>5d}  {gas[0]/1e6:>10.1f}M /{gas[1]/1e6:>7.1f}M /{gas[2]/1e6:>7.1f}M{flag}"
            )
    print(f"per-block L2 gas: SHAKE256 {GAS_PER_BLOCK['shake256']:,.0f}, SHA-256 {GAS_PER_BLOCK['sha256']:,.0f}; Falcon-512 SHAKE validate {FALCON_SHAKE:,}")
    if args.target:
        floor_section(args.target, args.per_call, args.per_block)


if __name__ == "__main__":
    main()
