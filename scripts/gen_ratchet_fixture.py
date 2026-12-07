#!/usr/bin/env python3
"""Generates the ratchet-account fixture (crates/hss/src/fixtures/ratchet.cairo).

The ratchet: the account stores the root of the current slot, a Merkle tree of 8 WOTS+C
one-time keys. A transaction is signed by one key of the slot, and the signed message is
`tx_hash || next_root`, the root of the next slot. The account verifies the signature
against the stored root and then stores `next_root`.

Slot n is the n-th height-3 subtree of a virtual LMS tree of height 31 under one identifier
I, so every hash in every slot has a unique tweak: one-time key q = 8 n + j, leaf node
r = 2^31 + q, slot root node 2^28 + n. All hash inputs are RFC 8554 byte strings with
BLAKE2s truncated to 16 bytes (NON-STANDARD), WOTS+C with 4-bit digits and digit sum 292.

Key derivation (a wallet rule; the account checks only the epoch order): for epoch e,
the identifier and the RFC 8554 Appendix A SEED come from the wallet's master secret, the
chain id and the account address through keyed BLAKE2s:

  I    = u32le(e) || BLAKE2s(key = master, "I" || chain_id || address || u32(e))[0:12]
  SEED = BLAKE2s(key = master, "S" || chain_id || address || u32(e))

chain_id and address are 32-byte big-endian. The first four bytes of I hold the epoch as
the little-endian word BLAKE2s reads, which is the top 32 bits of I's felt encoding: the
value the account compares on rotation. The fixture uses epoch 1 and placeholder chain id
and address values.

The script also prints, per signature, how many of the 32 chains the verifier completes
with an odd number of steps: validate gas depends on the signature only through that count.
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_hss_fixture import det, felt, msg_bytes  # noqa: E402
from hss_ref import Hss, OtsParams, coef, u16, u32  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "crates", "hss", "src", "fixtures", "ratchet.cairo")
D_LEAF, D_INTR = 0x8282, 0x8383
VH = 31  # virtual tree height
SLOT_H = 3

OTS = OtsParams(16, 4, kind="wotsc", s=292, z=0, typecode=0xB2521004)
hss = Hss("blake2s", 16)
MASTER = bytes(range(100, 132))
CHAIN_ID = int.from_bytes(b"SN_SEPOLIA", "big")
ADDRESS = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDE
EPOCH = 1


def derive(master, chain_id, address, epoch):
    """The (I, SEED) of one epoch, from the wallet secret, chain id and account address."""
    ctx = chain_id.to_bytes(32, "big") + address.to_bytes(32, "big") + u32(epoch)
    tail = hashlib.blake2s(b"I" + ctx, key=master).digest()[:12]
    ident = struct.pack("<I", epoch) + tail
    seed = hashlib.blake2s(b"S" + ctx, key=master).digest()
    return ident, seed


I, SEED = derive(MASTER, CHAIN_ID, ADDRESS, EPOCH)
assert felt(I) >> 96 == EPOCH


def slot_tree(n):
    """Nodes of slot n keyed by node number."""
    T = {}
    for j in range(8):
        q = 8 * n + j
        K = hss.ots_pub(OTS, I, q, SEED)
        r = 2**VH + q
        T[r] = hss.H(I + u32(r) + u16(D_LEAF) + K)
    level = [2**VH + 8 * n + j for j in range(8)]
    while len(level) > 1:
        nxt = []
        for a in range(0, len(level), 2):
            r = level[a] // 2
            T[r] = hss.H(I + u32(r) + u16(D_INTR) + T[level[a]] + T[level[a + 1]])
            nxt.append(r)
        level = nxt
    return T, T[2 ** (VH - SLOT_H) + n]


def path(T, q):
    r = 2**VH + q
    out = []
    for _ in range(SLOT_H):
        out.append(T[r ^ 1])
        r //= 2
    return out


def root_from_sig(n, j, C, y, pth, message):
    q = 8 * n + j
    Kc = hss.ots_candidate(OTS, I, q, C, y, message)
    if Kc is None:
        return None
    r = 2**VH + q
    node = hss.H(I + u32(r) + u16(D_LEAF) + Kc)
    for sib in pth:
        node = hss.H(I + u32(r // 2) + u16(D_INTR) + (sib + node if r % 2 else node + sib))
        r //= 2
    return node


def sign(n, j, tx_hash, next_root):
    T, root = slot_tree(n)
    message = msg_bytes(tx_hash) + next_root
    C, y = hss.ots_sign(OTS, I, 8 * n + j, SEED, message)
    pth = path(T, 8 * n + j)
    assert root_from_sig(n, j, C, y, pth, message) == root
    return [felt(next_root), j, felt(C)] + [felt(v) for v in y] + [felt(v) for v in pth]


def unground(n, j, tx_hash, next_root):
    """Correct chains for an encoding-violating Q (digit sum not 292)."""
    T, root = slot_tree(n)
    q = 8 * n + j
    message = msg_bytes(tx_hash) + next_root
    ctr = 0
    while True:
        C = bytes(12) + struct.pack(">I", ctr)
        Q = hss.msg_rep(I, q, C, message)
        d = [coef(Q, i, 4) for i in range(32)]
        if sum(d) != 292:
            break
        ctr += 1
    y = [hss.chain(I, q, i, hss.ots_secret(I, q, i, SEED), 0, d[i]) for i in range(32)]
    pth = path(T, q)
    zs = [hss.chain(I, q, i, y[i], d[i], 15) for i in range(32)]
    K = hss.H(I + u32(q) + u16(0x8080) + b"".join(zs))
    r = 2**VH + q
    node = hss.H(I + u32(r) + u16(D_LEAF) + K)
    for sib in pth:
        node = hss.H(I + u32(r // 2) + u16(D_INTR) + (sib + node if r % 2 else node + sib))
        r //= 2
    assert node == root, "chains must be correct so only the sum check can reject"
    assert root_from_sig(n, j, C, y, pth, message) is None
    return [felt(next_root), j, felt(C)] + [felt(v) for v in y] + [felt(v) for v in pth]


def odd_chains(sig, tx_hash, n):
    """Chains the verifier completes with an odd number of steps (15 - digit odd)."""
    j, C = sig[1], sig[2]
    words = [(C >> (32 * (3 - k))) & 0xFFFFFFFF for k in range(4)]
    Cb = b"".join(struct.pack("<I", w) for w in words)
    next_root = b"".join(struct.pack("<I", (sig[0] >> (32 * (3 - k))) & 0xFFFFFFFF) for k in range(4))
    Q = hss.msg_rep(I, 8 * n + j, Cb, msg_bytes(tx_hash) + next_root)
    return sum((15 - coef(Q, i, 4)) % 2 for i in range(32))


def main():
    _, r0 = slot_tree(0)
    _, r1 = slot_tree(1)
    _, r2 = slot_tree(2)
    m = [det(b"ratchet", i) for i in range(4)]
    fx = {
        "sig0": sign(0, 0, m[0], r1),
        "sig0_bump": sign(0, 1, m[1], r1),
        "sig1": sign(1, 0, m[2], r2),
        "unground": unground(0, 2, m[3], r1),
    }
    arr = lambda xs: "array![" + ", ".join(hex(x) for x in xs) + "]"
    lines = [
        "//! Ratchet fixture (BLAKE2s, n = 16, WOTS+C 4-bit, digit sum 292; NON-STANDARD).",
        "//! Generated by scripts/gen_ratchet_fixture.py; do not hand-edit.",
        "",
        "/// The ratchet identifier `I`.",
        f"pub fn id() -> felt252 {{\n    {hex(felt(I))}\n}}",
        "",
        "/// The roots of slots 0, 1 and 2.",
        f"pub fn roots() -> Array<felt252> {{\n    {arr([felt(r0), felt(r1), felt(r2)])}\n}}",
        "",
        "/// The transaction hashes of sig0, sig0_bump, sig1 and unground.",
        f"pub fn msgs() -> Array<felt252> {{\n    {arr(m)}\n}}",
    ]
    docs = {
        "sig0": "Slot 0, key 0, committing to the root of slot 1.",
        "sig0_bump": "Slot 0, key 1 (a re-sign of the same nonce), committing to the root of slot 1.",
        "sig1": "Slot 1, key 0, committing to the root of slot 2.",
        "unground": "Slot 0, key 2: chains correct for the digits of Q, but the digit sum is not 292.",
    }
    for k, v in fx.items():
        lines += ["", f"/// {docs[k]} {len(v)} felts.", f"pub fn {k}() -> Array<felt252> {{\n    {arr(v)}\n}}"]
    with open(OUT, "w") as f:
        f.write("\n".join(lines) + "\n")
    print({k: len(v) for k, v in fx.items()})
    print("odd-step chains:", {
        "sig0": odd_chains(fx["sig0"], m[0], 0),
        "sig0_bump": odd_chains(fx["sig0_bump"], m[1], 0),
        "sig1": odd_chains(fx["sig1"], m[2], 1),
    })


if __name__ == "__main__":
    main()
