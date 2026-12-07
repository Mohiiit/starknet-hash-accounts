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

Usage: lms_cost_model.py
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hss_ref import OtsParams, blocks, digits  # noqa: E402

# Measured marginal L2 gas per block (see the docstring).
GAS_PER_BLOCK = {"shake256": (6_221_202 - 216_417) / 35, "sha256": 1_705_790 - 850_475}
FALCON_SHAKE = 51_733_728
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


def main():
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


if __name__ == "__main__":
    main()
