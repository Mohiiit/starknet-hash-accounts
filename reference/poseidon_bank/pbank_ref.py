"""Reference signer and verifier for the Poseidon key bank (NON-STANDARD).

A key bank is a Merkle tree of 2^H one-time WOTS+C keys over Starknet's Poseidon, using
the felt-native tweakable hash of reference/slh_dsa/POSEIDON_CONSTRUCTION.md unchanged
(same F, H, T, PRF and the same 123-bit address layout). Only the one-time encoding
(WOTS+C: fixed digit sum, no checksum) and the stateful use differ from FIPS 205.

Two levels:
  layer 0, tree b   bank b: 2^H payment keys. Leaf q signs one payment.
  layer 1, tree 0   top tree: 2^H_TOP keys. Leaf b signs bank b's root, once.

Hashes (P = Starknet's Hades permutation, `hash_many` = poseidon_hash_span):
  chain step   F(seed, ADRS(layer, tree, WOTS_HASH, q, i, j), v)
  key          T(seed, ADRS(layer, tree, WOTS_PK, q, 0, 0), tops)       = the leaf
  node         H(seed, ADRS(layer, tree, TREE, 0, height, index), l, r)
  pay message  m = hash_many([TAG_PAY, seed, bank_root, b, q, M])        M = tx hash
  top message  m = hash_many([TAG_TOP, seed, top_root, b, bank_root])
  digest       Q = P(m, C, TAG_Q)[0]; C is the signer's grind counter.

TAG_Q is below 2^60, so it never equals a tweak (every tweak has type + 1 >= 1 at bit 60).

Digits: d_k = (Q >> (LG_W * k)) mod 2^LG_W for k < L. The first P digits are the kept
chains and must sum to exactly S; the last Z = L - P digits must be 0 (no chain).
"""
import os
import sys
from dataclasses import dataclass
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "slh_dsa"))
from poseidon_ref import F, H, PRF, T, hades, hash_many, pack_adrs, tweak  # noqa: E402

FIELD = 2**251 + 17 * 2**192 + 1

WOTS_HASH, WOTS_PK, TREE, WOTS_PRF = 0, 1, 2, 5
TAG_PAY = int.from_bytes(b"PQ-Bank-Poseidon-pay", "big")
TAG_TOP = int.from_bytes(b"PQ-Bank-Poseidon-top", "big")
TAG_Q = int.from_bytes(b"PQBANK", "big")
assert 3 <= TAG_Q < 2**60


@dataclass(frozen=True)
class Params:
    lg_w: int   # bits per digit
    L: int      # digits read from Q
    P: int      # kept chains (L - P trailing digits must be 0)
    S: int      # required digit sum of the kept chains
    H: int      # bank height (2^H payment keys)
    K: int      # keys per nonce (retries / fee bumps without key reuse)
    H_TOP: int  # top height (2^H_TOP banks)

    @property
    def w(self):
        return 1 << self.lg_w

    @property
    def B(self):
        """Payments (nonces) per bank."""
        return (1 << self.H) // self.K

    def normal_len(self):
        return 1 + self.P + self.H

    def switch_len(self):
        return 2 + self.P + self.H_TOP + self.normal_len()


def digits(par, Q):
    return [(Q >> (par.lg_w * k)) & (par.w - 1) for k in range(par.L)]


def digits_ok(par, d):
    return sum(d[: par.P]) == par.S and all(x == 0 for x in d[par.P:])


def adrs(layer, tree, typ, keypair, w2, w3):
    return pack_adrs(layer, tree, typ, keypair, w2, w3)


def chain(seed, layer, tree, q, i, v, start, end):
    for j in range(start, end):
        v = F(seed, adrs(layer, tree, WOTS_HASH, q, i, j), v)
    return v


def secret(seed, sk_seed, layer, tree, q, i):
    return PRF(seed, sk_seed, adrs(layer, tree, WOTS_PRF, q, i, 0))


def leaf_key(args):
    """Public key (= leaf) of one-time key q. Top-level so Pool can pickle it."""
    par, seed, sk_seed, layer, tree, q = args
    tops = [chain(seed, layer, tree, q, i, secret(seed, sk_seed, layer, tree, q, i), 0, par.w - 1)
            for i in range(par.P)]
    return T(seed, adrs(layer, tree, WOTS_PK, q, 0, 0), tops)


def build_tree(par, seed, sk_seed, layer, tree, height, procs=None):
    """All levels of the tree: levels[0] = leaves, levels[height] = [root]."""
    jobs = [(par, seed, sk_seed, layer, tree, q) for q in range(1 << height)]
    with Pool(procs or os.cpu_count()) as pool:
        leaves = pool.map(leaf_key, jobs, chunksize=8)
    levels = [leaves]
    for h in range(1, height + 1):
        prev = levels[-1]
        levels.append([H(seed, adrs(layer, tree, TREE, 0, h, idx), prev[2 * idx], prev[2 * idx + 1])
                       for idx in range(len(prev) // 2)])
    return levels


def auth_path(levels, q):
    path = []
    for h in range(len(levels) - 1):
        path.append(levels[h][q ^ 1])
        q >>= 1
    return path


def root_from(seed, layer, tree, q, leaf, path):
    node, idx = leaf, q
    for h, sib in enumerate(path, start=1):
        if idx & 1:
            node = H(seed, adrs(layer, tree, TREE, 0, h, idx >> 1), sib, node)
        else:
            node = H(seed, adrs(layer, tree, TREE, 0, h, idx >> 1), node, sib)
        idx >>= 1
    return node


def pay_m(seed, bank_root, b, q, msg):
    return hash_many([TAG_PAY, seed, bank_root, b, q, msg])


def top_m(seed, top_root, b, bank_root):
    return hash_many([TAG_TOP, seed, top_root, b, bank_root])


def digest(m, C):
    return hades(m, C, TAG_Q)[0]


def grind(par, m, start=0, step=1):
    """Smallest C = start + k*step whose digest satisfies the WOTS+C rule."""
    C = start
    tries = 0
    while True:
        tries += 1
        d = digits(par, digest(m, C))
        if digits_ok(par, d):
            return C, d, tries
        C += step


def ots_sign(par, seed, sk_seed, layer, tree, q, d):
    return [chain(seed, layer, tree, q, i, secret(seed, sk_seed, layer, tree, q, i), 0, d[i])
            for i in range(par.P)]


def ots_leaf_from_sig(par, seed, layer, tree, q, d, ys):
    tops = [chain(seed, layer, tree, q, i, ys[i], d[i], par.w - 1) for i in range(par.P)]
    return T(seed, adrs(layer, tree, WOTS_PK, q, 0, 0), tops)


class Bank:
    """The signer for one key: a top tree and banks built on demand."""

    def __init__(self, par, seed, sk_seed):
        assert 0 <= seed < 2**128
        self.par, self.seed, self.sk_seed = par, seed, sk_seed
        self.top = build_tree(par, seed, sk_seed, 1, 0, par.H_TOP)
        self.top_root = self.top[-1][0]
        self.banks = {}

    def bank(self, b):
        if b not in self.banks:
            self.banks[b] = build_tree(self.par, self.seed, self.sk_seed, 0, b, self.par.H)
        return self.banks[b]

    def bank_root(self, b):
        return self.bank(b)[-1][0]

    def pay_leaf(self, nonce, j):
        par = self.par
        b, r = divmod(nonce, par.B)
        assert 0 <= j < par.K
        return b, r * par.K + j

    def sign_pay(self, nonce, j, msg):
        """Normal signature `[C, y[0..P], path[0..H]]` for the payment at `nonce`, using
        spare key `j` (C = k * K + j, so the verifier reads j = C mod K)."""
        par = self.par
        b, q = self.pay_leaf(nonce, j)
        root = self.bank_root(b)
        m = pay_m(self.seed, root, b, q, msg)
        C, d, _ = grind(par, m, start=j, step=par.K)
        ys = ots_sign(par, self.seed, self.sk_seed, 0, b, q, d)
        return [C] + ys + auth_path(self.bank(b), q)

    def sign_top(self, b):
        """`[bank_root, C_top, y[0..P], path[0..H_TOP]]`: top leaf b signs bank b's root.
        The message is fixed per b, so re-signing it is the same signature (no leak)."""
        par = self.par
        root = self.bank_root(b)
        m = top_m(self.seed, self.top_root, b, root)
        C, d, _ = grind(par, m)
        ys = ots_sign(par, self.seed, self.sk_seed, 1, 0, b, d)
        return [root, C] + ys + auth_path(self.top, b)

    def sign_switch(self, nonce, j, msg):
        b, _ = self.pay_leaf(nonce, j)
        return self.sign_top(b) + self.sign_pay(nonce, j, msg)


def verify_pay(par, seed, bank_root, b, q_base, msg, sig):
    """Verifies a normal signature for the payment whose leaf is q_base + (C mod K)."""
    if len(sig) != par.normal_len():
        return False
    C = sig[0]
    q = q_base + C % par.K
    m = pay_m(seed, bank_root, b, q, msg)
    d = digits(par, digest(m, C))
    if not digits_ok(par, d):
        return False
    leaf = ots_leaf_from_sig(par, seed, 0, b, q, d, sig[1:1 + par.P])
    return root_from(seed, 0, b, q, leaf, sig[1 + par.P:]) == bank_root


def verify_top(par, seed, top_root, b, part):
    root, C = part[0], part[1]
    m = top_m(seed, top_root, b, root)
    d = digits(par, digest(m, C))
    if not digits_ok(par, d):
        return None
    leaf = ots_leaf_from_sig(par, seed, 1, 0, b, d, part[2:2 + par.P])
    ok = root_from(seed, 1, 0, b, leaf, part[2 + par.P:]) == top_root
    return root if ok else None


# The measured parameter sets. PB4: 32 four-bit chains, the headline. PB3: 43 three-bit
# chains (fewer hashes, more felts). Both: banks of 1,024 keys, 4 keys per nonce.
PB4 = Params(lg_w=4, L=32, P=32, S=300, H=10, K=4, H_TOP=10)
PB3 = Params(lg_w=3, L=43, P=43, S=190, H=10, K=4, H_TOP=10)
