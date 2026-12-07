"""Hash calls a FIPS 205 signer makes for ONE signature (keygen excluded), per parameter
set: tweakable calls (F, H, T_l, PRF) plus PRF_msg and H_msg, and the BLAKE2s compressions
they cost with the PK.seed block precomputed once per key.

The formula is for the straightforward FIPS 205 signer (Algorithms 14-19 and 12: every
authentication-path node is recomputed from the leaves, nothing cached between signatures).
It is checked against an instrumented run of slh_generic's signer for 128s and 128f.
"""
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from slh_generic import P128_24, P128F, P128S, SLHG  # noqa: E402


def blocks(nbytes):
    return math.ceil(nbytes / 64)


def formula(p, last_layer_sig_steps):
    n2 = (1 << p.a) - 1
    fors = {"PRF": p.k * (1 + n2), "F": p.k * (n2 + 1), "H": p.k * (n2 - p.a + p.a), "T": 1}
    leaves = (1 << p.hp) - 1
    wots_full = p.len * (p.w - 1)
    ht = {"PRF": 0, "F": 0, "H": 0, "T": 0}
    for j in range(p.d):
        ht["PRF"] += leaves * p.len + p.len
        ht["F"] += leaves * wots_full
        ht["T"] += leaves
        ht["H"] += leaves - p.hp
        if j < p.d - 1:
            ht["F"] += wots_full  # signing steps + completion steps of this layer's chains
            ht["T"] += 1
            ht["H"] += p.hp
        else:
            ht["F"] += last_layer_sig_steps
    calls = {k: fors[k] + ht[k] for k in fors}
    t_fors, t_wots = p.k, p.len
    tl = lambda l: blocks(22 + 16 * l)  # noqa: E731
    comp = (calls["PRF"] + calls["F"] + calls["H"]
            + tl(t_fors) * 1 + tl(t_wots) * (calls["T"] - 1)
            + 4  # PRF_msg = HMAC-BLAKE2s: 2 + 2 compressions
            + blocks(48 + 34) + blocks(68) * math.ceil(p.m / 32)  # H_msg: inner + MGF1 blocks
            + 1)  # PK.seed block
    return calls, comp


class Counting:
    """Wraps a backend's hash object and counts calls."""

    def __init__(self, hs):
        self.hs = hs
        self.c = {"F": 0, "H": 0, "T": 0, "PRF": 0, "PRF_msg": 0, "H_msg": 0}

    def __getattr__(self, name):
        f = getattr(self.hs, name)
        if name in self.c:
            def g(*a):
                self.c[name] += 1
                return f(*a)
            return g
        return f


def instrumented(p):
    slh = SLHG("blake2s", p)
    rng = random.Random(7)
    sk, pk = slh.keygen_internal(rng.randbytes(16), rng.randbytes(16), rng.randbytes(16))
    cnt = Counting(slh.hs)
    slh.hs = cnt
    m = bytes(2) + rng.randbytes(32)
    sig = slh.sign_internal(m, sk)
    slh.hs = cnt.hs
    # the last layer's WOTS+ signing steps = sum of its digits
    total = p.len * (p.w - 1)
    steps_last = None
    # recompute the last layer's digits from the verifier path
    nf = p.k * (1 + p.a)
    md, idx_tree, idx_leaf = slh.split_digest(slh.hs.H_msg(sig[0], pk[0], pk[1], m))
    from slh_generic import Adrs, FORS_TREE
    node = slh.fors_pk_from_sig(sig[1:1 + nf], md, pk[0], Adrs(tree=idx_tree, typ=FORS_TREE, kp=idx_leaf))
    xs = p.len + p.hp
    tree, leaf = idx_tree, idx_leaf
    for j in range(p.d):
        if j:
            leaf, tree = tree % (1 << p.hp), tree >> p.hp
        digits = slh.wots_msg(node)
        if j == p.d - 1:
            steps_last = sum(digits)
        node = slh.xmss_pk_from_sig(leaf, sig[1 + nf + j * xs:1 + nf + (j + 1) * xs], node, pk[0], Adrs(layer=j, tree=tree))
    return cnt.c, steps_last, total


def expected_digit_sum(p, n=20000):
    slh = SLHG("sha2", p)
    rng = random.Random(3)
    return sum(sum(slh.wots_msg(rng.randbytes(16))) for _ in range(n)) / n


if __name__ == "__main__":
    for p in (P128F, P128S):
        c, steps_last, _ = instrumented(p)
        calls, _ = formula(p, steps_last)
        print(f"{p.name} instrumented {c}  formula {calls}")
        assert all(calls[k] == c[k] for k in calls), "formula does not match the instrumented signer"
    print()
    for p in (P128S, P128F, P128_24):
        e = expected_digit_sum(p)
        calls, comp = formula(p, round(e))
        tw = sum(calls.values())
        print(f"{p.name}: tweakable calls {tw:,} ({calls}), + PRF_msg 1 + H_msg 1; "
              f"BLAKE2s compressions about {comp:,}")
