"""Reference signer and verifier for the lean BLAKE2s key bank (NON-STANDARD).

Same shape as the Poseidon bank (pbank_ref.py): one-time WOTS+C keys, banks of 2^H keys
picked by the transaction nonce, a top tree whose leaf b signs bank b's root. Every hash is
ONE BLAKE2s-256 call on a 64-byte message, truncated to 16 bytes, so each verifier hash is a
single BLAKE2s compression (Stwo's native opcode) with no byte shuffling:

    F(adrs, j, v)     = BLAKE2s(v || seed || adrs || u32(j) || 0^12)[0:16]  chain step j
    H(adrs, l, r)     = BLAKE2s(l || r || seed || adrs)[0:16]             tree node
    leaf(q)           = BLAKE2s over seed || adrs_pk || 0^32 || top_0 || ... || top_{P-1}
                        (P/4 + 1 blocks), first 16 bytes
    m (payment)       = BLAKE2s(TAG_PAY || seed || bank_root || u32(b) u32(q) || tx_hash)[0:16]
    m (top)           = BLAKE2s(TAG_TOP || seed || top_root || u32(b) 0^12 || bank_root || 0^16)
    Q                 = BLAKE2s(m || seed || u64(C) 0^8 || TAG_Q)[0:16]

All 16-byte values are four little-endian u32 words; a value travels in one felt as the
integer w0 + w1*2^32 + w2*2^64 + w3*2^96. adrs is four words:
    [layer << 24 | type << 16, tree, keypair_or_index, chain_or_height]
The chain position j sits in its own word, so the verifier's per-step block differs only by
a constant.
The digest's digits are the nibbles of Q's 16 bytes, low nibble first, byte 0 first.
"""
import hashlib
import struct

WOTS_HASH, WOTS_PK, TREE = 0, 1, 2
TAG_PAY = b"PQ-LeanBank-pay\x00"
TAG_TOP = b"PQ-LeanBank-top\x00"
TAG_Q = b"PQ-LeanBank-dig\x00"
assert len(TAG_PAY) == len(TAG_TOP) == len(TAG_Q) == 16


def b2s(data):
    return hashlib.blake2s(data, digest_size=32).digest()


def adrs(layer, tree, typ, kp, hi):
    assert layer < 256 and typ < 256 and tree < 2**32 and kp < 2**32 and hi < 2**32
    return struct.pack("<4I", (layer << 24) | (typ << 16), tree, kp, hi)


def to_felt(v16):
    w = struct.unpack("<4I", v16)
    return w[0] | (w[1] << 32) | (w[2] << 64) | (w[3] << 96)


def from_felt(f):
    return struct.pack("<4I", f & 0xffffffff, (f >> 32) & 0xffffffff, (f >> 64) & 0xffffffff, f >> 96)


class Lean:
    def __init__(self, lg_w=4, P=32, S=300, H=10, K=4, H_TOP=10):
        self.w, self.P, self.S, self.H, self.K, self.H_TOP = 1 << lg_w, P, S, H, K, H_TOP
        self.B = (1 << H) // K
        assert lg_w == 4 and P == 32

    def F(self, seed, a, j, v):
        return b2s(v + seed + a + struct.pack("<I", j) + bytes(12))[:16]

    def Hn(self, seed, a, l, r):
        return b2s(l + r + seed + a)[:16]

    def chain(self, seed, layer, tree, q, i, v, start, end):
        for j in range(start, end):
            v = self.F(seed, adrs(layer, tree, WOTS_HASH, q, i), j, v)
        return v

    def secret(self, seed, sk, layer, tree, q, i):
        return b2s(sk + seed + adrs(layer, tree, 5, q, i) + bytes(16))[:16]

    def leaf_from_tops(self, seed, layer, tree, q, tops):
        return b2s(seed + adrs(layer, tree, WOTS_PK, q, 0) + bytes(32) + b"".join(tops))[:16]

    def digits(self, Q16):
        out = []
        for byte in Q16:
            out += [byte & 15, byte >> 4]
        return out

    def digest(self, m16, seed, C):
        return b2s(m16 + seed + struct.pack("<Q", C) + bytes(8) + TAG_Q)[:16]

    def pay_m(self, seed, root, b, q, msg_felt):
        return b2s(TAG_PAY + seed + root + struct.pack("<II", b, q) + bytes(8)
                   + msg_felt.to_bytes(32, "little"))[:16]

    def top_m(self, seed, top_root, b, bank_root):
        return b2s(TAG_TOP + seed + top_root + struct.pack("<I", b) + bytes(12) + bank_root + bytes(16))[:16]

    def grind(self, m16, seed, start, step):
        C = start
        while True:
            d = self.digits(self.digest(m16, seed, C))
            if sum(d) == self.S:
                return C, d
            C += step

    def build_tree(self, seed, sk, layer, tree, height):
        leaves = []
        for q in range(1 << height):
            tops = [self.chain(seed, layer, tree, q, i, self.secret(seed, sk, layer, tree, q, i), 0, self.w - 1)
                    for i in range(self.P)]
            leaves.append(self.leaf_from_tops(seed, layer, tree, q, tops))
        levels = [leaves]
        for h in range(1, height + 1):
            prev = levels[-1]
            levels.append([self.Hn(seed, adrs(layer, tree, TREE, idx, h), prev[2 * idx], prev[2 * idx + 1])
                           for idx in range(len(prev) // 2)])
        return levels

    def root_from(self, seed, layer, tree, q, leaf, path):
        node, idx = leaf, q
        for h, sib in enumerate(path, start=1):
            a = adrs(layer, tree, TREE, idx >> 1, h)
            node = self.Hn(seed, a, sib, node) if idx & 1 else self.Hn(seed, a, node, sib)
            idx >>= 1
        return node

    def leaf_from_sig(self, seed, layer, tree, q, d, ys):
        tops = [self.chain(seed, layer, tree, q, i, ys[i], d[i], self.w - 1) for i in range(self.P)]
        return self.leaf_from_tops(seed, layer, tree, q, tops)


class LeanBank:
    def __init__(self, par, seed16, sk16):
        self.par, self.seed, self.sk = par, seed16, sk16
        self.top = par.build_tree(seed16, sk16, 1, 0, par.H_TOP)
        self.top_root = self.top[-1][0]
        self.banks = {}

    def bank(self, b):
        if b not in self.banks:
            self.banks[b] = self.par.build_tree(self.seed, self.sk, 0, b, self.par.H)
        return self.banks[b]

    def path(self, levels, q):
        out = []
        for h in range(len(levels) - 1):
            out.append(levels[h][q ^ 1])
            q >>= 1
        return out

    def sign_pay(self, nonce, j, msg):
        p = self.par
        b, r = divmod(nonce, p.B)
        q = r * p.K + j
        levels = self.bank(b)
        root = levels[-1][0]
        m = p.pay_m(self.seed, root, b, q, msg)
        C, d = p.grind(m, self.seed, j, p.K)
        ys = [p.chain(self.seed, 0, b, q, i, p.secret(self.seed, self.sk, 0, b, q, i), 0, d[i]) for i in range(p.P)]
        return [C] + [to_felt(y) for y in ys] + [to_felt(x) for x in self.path(levels, q)]

    def sign_top(self, b):
        p = self.par
        root = self.bank(b)[-1][0]
        m = p.top_m(self.seed, self.top_root, b, root)
        C, d = p.grind(m, self.seed, 0, 1)
        ys = [p.chain(self.seed, 1, 0, b, i, p.secret(self.seed, self.sk, 1, 0, b, i), 0, d[i]) for i in range(p.P)]
        return [to_felt(root), C] + [to_felt(y) for y in ys] + [to_felt(x) for x in self.path(self.top, b)]


def verify_pay(par, seed, root, b, q_base, msg, sig):
    C = sig[0]
    q = q_base + C % par.K
    m = par.pay_m(seed, root, b, q, msg)
    d = par.digits(par.digest(m, seed, C))
    if sum(d) != par.S:
        return False
    leaf = par.leaf_from_sig(seed, 0, b, q, d, [from_felt(x) for x in sig[1:1 + par.P]])
    return par.root_from(seed, 0, b, q, leaf, [from_felt(x) for x in sig[1 + par.P:]]) == root
