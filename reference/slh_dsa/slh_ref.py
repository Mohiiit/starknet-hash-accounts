"""Pure-Python SLH-DSA reference (FIPS 205), written from the standard.

Two hash backends share every algorithm:
  - "sha2":    the standard FIPS 205 SHA2 instantiation for security category 1
               (F/H/T/PRF = Trunc_n(SHA-256(PK.seed || 0^(64-n) || ADRSc || M)),
               H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m),
               PRF_msg = HMAC-SHA-256).
  - "blake2s": NON-STANDARD. The same construction byte for byte, with BLAKE2s-256
               (hashlib.blake2s, digest 32, unkeyed) wherever SHA-256 appears, and
               HMAC-BLAKE2s for PRF_msg.
Only SHA2 category-1 parameter sets are supported (n = 16).
"""
import hashlib
import hmac
from dataclasses import dataclass


@dataclass(frozen=True)
class Params:
    name: str
    n: int
    h: int
    d: int
    hp: int
    a: int
    k: int
    lg_w: int
    m: int

    @property
    def w(self):
        return 1 << self.lg_w

    @property
    def len1(self):
        return (8 * self.n + self.lg_w - 1) // self.lg_w

    @property
    def len2(self):
        import math
        return (math.floor(math.log2(self.len1 * (self.w - 1))) // self.lg_w) + 1

    @property
    def len(self):
        return self.len1 + self.len2

    @property
    def sig_bytes(self):
        return (1 + self.k * (1 + self.a) + self.h + self.d * self.len) * self.n


P128S = Params("SLH-DSA-SHA2-128s", 16, 63, 7, 9, 12, 14, 4, 30)
P128F = Params("SLH-DSA-SHA2-128f", 16, 66, 22, 3, 6, 33, 4, 34)
PARAMS = {p.name: p for p in (P128S, P128F)}

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class ADRS:
    def __init__(self):
        self.b = bytearray(32)

    def copy(self):
        a = ADRS()
        a.b = bytearray(self.b)
        return a

    def set_layer(self, x):
        self.b[0:4] = x.to_bytes(4, "big")

    def set_tree(self, x):
        self.b[4:16] = x.to_bytes(12, "big")

    def set_type_and_clear(self, y):
        self.b[16:20] = y.to_bytes(4, "big")
        self.b[20:32] = bytes(12)

    def set_keypair(self, i):
        self.b[20:24] = i.to_bytes(4, "big")

    def get_keypair(self):
        return int.from_bytes(self.b[20:24], "big")

    def set_chain(self, i):
        self.b[24:28] = i.to_bytes(4, "big")

    set_tree_height = set_chain

    def set_hash(self, i):
        self.b[28:32] = i.to_bytes(4, "big")

    set_tree_index = set_hash

    def get_tree_index(self):
        return int.from_bytes(self.b[28:32], "big")

    def compressed(self):
        b = self.b
        return bytes(b[3:4] + b[8:16] + b[19:20] + b[20:32])


class Hasher:
    def __init__(self, backend, p):
        assert backend in ("sha2", "blake2s")
        self.backend = backend
        self.p = p
        self.new = hashlib.sha256 if backend == "sha2" else (lambda d=b"": hashlib.blake2s(d))
        self.digestmod = hashlib.sha256 if backend == "sha2" else hashlib.blake2s
        self._seed = None
        self._mid = None

    def _midstate(self, pk_seed):
        if self._seed != pk_seed:
            self._seed = pk_seed
            self._mid = self.new(pk_seed + bytes(64 - self.p.n))
        return self._mid.copy()

    def thash(self, pk_seed, adrs, m):
        o = self._midstate(pk_seed)
        o.update(adrs.compressed() + m)
        return o.digest()[: self.p.n]

    F = H = T = thash

    def PRF(self, pk_seed, sk_seed, adrs):
        return self.thash(pk_seed, adrs, sk_seed)

    def PRF_msg(self, sk_prf, opt_rand, msg):
        return hmac.new(sk_prf, opt_rand + msg, self.digestmod).digest()[: self.p.n]

    def mgf1(self, seed, length):
        out = b""
        c = 0
        while len(out) < length:
            out += self.new(seed + c.to_bytes(4, "big")).digest()
            c += 1
        return out[:length]

    def H_msg(self, R, pk_seed, pk_root, msg):
        inner = self.new(R + pk_seed + pk_root + msg).digest()
        return self.mgf1(R + pk_seed + inner, self.p.m)


def base_2b(x, b, out_len):
    i = 0
    bits = 0
    total = 0
    out = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


class SLH:
    def __init__(self, backend, p=P128S):
        self.p = p
        self.hs = Hasher(backend, p)

    # --- WOTS+ -----------------------------------------------------------------
    def chain(self, x, i, s, pk_seed, adrs):
        tmp = x
        for j in range(i, i + s):
            adrs.set_hash(j)
            tmp = self.hs.F(pk_seed, adrs, tmp)
        return tmp

    def wots_msg(self, m):
        p = self.p
        msg = base_2b(m, p.lg_w, p.len1)
        csum = sum(p.w - 1 - x for x in msg)
        csum <<= (8 - ((p.len2 * p.lg_w) % 8)) % 8
        msg += base_2b(csum.to_bytes((p.len2 * p.lg_w + 7) // 8, "big"), p.lg_w, p.len2)
        return msg

    def wots_pkgen(self, sk_seed, pk_seed, adrs):
        p = self.p
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(WOTS_PRF)
        sk_adrs.set_keypair(adrs.get_keypair())
        tmp = b""
        for i in range(p.len):
            sk_adrs.set_chain(i)
            sk = self.hs.PRF(pk_seed, sk_seed, sk_adrs)
            adrs.set_chain(i)
            tmp += self.chain(sk, 0, p.w - 1, pk_seed, adrs)
        pk_adrs = adrs.copy()
        pk_adrs.set_type_and_clear(WOTS_PK)
        pk_adrs.set_keypair(adrs.get_keypair())
        return self.hs.T(pk_seed, pk_adrs, tmp)

    def wots_sign(self, m, sk_seed, pk_seed, adrs):
        p = self.p
        msg = self.wots_msg(m)
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(WOTS_PRF)
        sk_adrs.set_keypair(adrs.get_keypair())
        sig = b""
        for i in range(p.len):
            sk_adrs.set_chain(i)
            sk = self.hs.PRF(pk_seed, sk_seed, sk_adrs)
            adrs.set_chain(i)
            sig += self.chain(sk, 0, msg[i], pk_seed, adrs)
        return sig

    def wots_pk_from_sig(self, sig, m, pk_seed, adrs):
        p = self.p
        msg = self.wots_msg(m)
        tmp = b""
        for i in range(p.len):
            adrs.set_chain(i)
            tmp += self.chain(sig[i * p.n:(i + 1) * p.n], msg[i], p.w - 1 - msg[i], pk_seed, adrs)
        pk_adrs = adrs.copy()
        pk_adrs.set_type_and_clear(WOTS_PK)
        pk_adrs.set_keypair(adrs.get_keypair())
        return self.hs.T(pk_seed, pk_adrs, tmp)

    # --- XMSS ------------------------------------------------------------------
    def xmss_node(self, sk_seed, i, z, pk_seed, adrs):
        if z == 0:
            adrs.set_type_and_clear(WOTS_HASH)
            adrs.set_keypair(i)
            return self.wots_pkgen(sk_seed, pk_seed, adrs)
        l = self.xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
        r = self.xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
        adrs.set_type_and_clear(TREE)
        adrs.set_tree_height(z)
        adrs.set_tree_index(i)
        return self.hs.H(pk_seed, adrs, l + r)

    def xmss_sign(self, m, sk_seed, idx, pk_seed, adrs):
        auth = b""
        for j in range(self.p.hp):
            k = (idx >> j) ^ 1
            auth += self.xmss_node(sk_seed, k, j, pk_seed, adrs)
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_keypair(idx)
        return self.wots_sign(m, sk_seed, pk_seed, adrs) + auth

    def xmss_pk_from_sig(self, idx, sig_xmss, m, pk_seed, adrs):
        p = self.p
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_keypair(idx)
        sig = sig_xmss[: p.len * p.n]
        auth = sig_xmss[p.len * p.n:]
        node = self.wots_pk_from_sig(sig, m, pk_seed, adrs)
        adrs.set_type_and_clear(TREE)
        adrs.set_tree_index(idx)
        for k in range(p.hp):
            adrs.set_tree_height(k + 1)
            a = auth[k * p.n:(k + 1) * p.n]
            if (idx >> k) & 1 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node = self.hs.H(pk_seed, adrs, node + a)
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node = self.hs.H(pk_seed, adrs, a + node)
        return node

    # --- hypertree ---------------------------------------------------------------
    def xmss_sig_bytes(self):
        return (self.p.len + self.p.hp) * self.p.n

    def ht_sign(self, m, sk_seed, pk_seed, idx_tree, idx_leaf):
        p = self.p
        adrs = ADRS()
        adrs.set_tree(idx_tree)
        sig_tmp = self.xmss_sign(m, sk_seed, idx_leaf, pk_seed, adrs)
        sig_ht = sig_tmp
        root = self.xmss_pk_from_sig(idx_leaf, sig_tmp, m, pk_seed, adrs)
        for j in range(1, p.d):
            idx_leaf = idx_tree % (1 << p.hp)
            idx_tree >>= p.hp
            adrs.set_layer(j)
            adrs.set_tree(idx_tree)
            sig_tmp = self.xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
            sig_ht += sig_tmp
            if j < p.d - 1:
                root = self.xmss_pk_from_sig(idx_leaf, sig_tmp, root, pk_seed, adrs)
        return sig_ht

    def ht_verify(self, m, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root):
        p = self.p
        xs = self.xmss_sig_bytes()
        adrs = ADRS()
        adrs.set_tree(idx_tree)
        node = self.xmss_pk_from_sig(idx_leaf, sig_ht[:xs], m, pk_seed, adrs)
        for j in range(1, p.d):
            idx_leaf = idx_tree % (1 << p.hp)
            idx_tree >>= p.hp
            adrs.set_layer(j)
            adrs.set_tree(idx_tree)
            node = self.xmss_pk_from_sig(idx_leaf, sig_ht[j * xs:(j + 1) * xs], node, pk_seed, adrs)
        return node == pk_root

    # --- FORS --------------------------------------------------------------------
    def fors_skgen(self, sk_seed, pk_seed, adrs, idx):
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(FORS_PRF)
        sk_adrs.set_keypair(adrs.get_keypair())
        sk_adrs.set_tree_index(idx)
        return self.hs.PRF(pk_seed, sk_seed, sk_adrs)

    def fors_node(self, sk_seed, i, z, pk_seed, adrs):
        if z == 0:
            sk = self.fors_skgen(sk_seed, pk_seed, adrs, i)
            adrs.set_tree_height(0)
            adrs.set_tree_index(i)
            return self.hs.F(pk_seed, adrs, sk)
        l = self.fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
        r = self.fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
        adrs.set_tree_height(z)
        adrs.set_tree_index(i)
        return self.hs.H(pk_seed, adrs, l + r)

    def fors_sign(self, md, sk_seed, pk_seed, adrs):
        p = self.p
        indices = base_2b(md, p.a, p.k)
        sig = b""
        for i in range(p.k):
            sig += self.fors_skgen(sk_seed, pk_seed, adrs, (i << p.a) + indices[i])
            for j in range(p.a):
                s = (indices[i] >> j) ^ 1
                sig += self.fors_node(sk_seed, (i << (p.a - j)) + s, j, pk_seed, adrs)
        return sig

    def fors_pk_from_sig(self, sig_fors, md, pk_seed, adrs):
        p = self.p
        indices = base_2b(md, p.a, p.k)
        roots = b""
        step = (1 + p.a) * p.n
        for i in range(p.k):
            part = sig_fors[i * step:(i + 1) * step]
            sk = part[: p.n]
            adrs.set_tree_height(0)
            adrs.set_tree_index((i << p.a) + indices[i])
            node = self.hs.F(pk_seed, adrs, sk)
            for j in range(p.a):
                auth = part[(1 + j) * p.n:(2 + j) * p.n]
                adrs.set_tree_height(j + 1)
                if (indices[i] >> j) & 1 == 0:
                    adrs.set_tree_index(adrs.get_tree_index() // 2)
                    node = self.hs.H(pk_seed, adrs, node + auth)
                else:
                    adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                    node = self.hs.H(pk_seed, adrs, auth + node)
            roots += node
        pk_adrs = adrs.copy()
        pk_adrs.set_type_and_clear(FORS_ROOTS)
        pk_adrs.set_keypair(adrs.get_keypair())
        return self.hs.T(pk_seed, pk_adrs, roots)

    # --- top level -----------------------------------------------------------------
    def keygen_internal(self, sk_seed, sk_prf, pk_seed):
        p = self.p
        adrs = ADRS()
        adrs.set_layer(p.d - 1)
        pk_root = self.xmss_node(sk_seed, 0, p.hp, pk_seed, adrs)
        return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root

    def _split_digest(self, digest):
        p = self.p
        ka = (p.k * p.a + 7) // 8
        tb = (p.h - p.hp + 7) // 8
        lb = (p.hp + 7) // 8
        md = digest[:ka]
        idx_tree = int.from_bytes(digest[ka:ka + tb], "big") % (1 << (p.h - p.hp))
        idx_leaf = int.from_bytes(digest[ka + tb:ka + tb + lb], "big") % (1 << p.hp)
        return md, idx_tree, idx_leaf

    def sign_internal(self, msg, sk, addrnd=None):
        p = self.p
        n = p.n
        sk_seed, sk_prf, pk_seed, pk_root = sk[:n], sk[n:2 * n], sk[2 * n:3 * n], sk[3 * n:]
        opt_rand = pk_seed if addrnd is None else addrnd
        R = self.hs.PRF_msg(sk_prf, opt_rand, msg)
        digest = self.hs.H_msg(R, pk_seed, pk_root, msg)
        md, idx_tree, idx_leaf = self._split_digest(digest)
        adrs = ADRS()
        adrs.set_tree(idx_tree)
        adrs.set_type_and_clear(FORS_TREE)
        adrs.set_keypair(idx_leaf)
        sig_fors = self.fors_sign(md, sk_seed, pk_seed, adrs)
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        sig_ht = self.ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)
        return R + sig_fors + sig_ht

    def verify_internal(self, msg, sig, pk):
        p = self.p
        n = p.n
        if len(sig) != p.sig_bytes or len(pk) != 2 * n:
            return False
        pk_seed, pk_root = pk[:n], pk[n:]
        R = sig[:n]
        fors_len = p.k * (1 + p.a) * n
        sig_fors = sig[n:n + fors_len]
        sig_ht = sig[n + fors_len:]
        digest = self.hs.H_msg(R, pk_seed, pk_root, msg)
        md, idx_tree, idx_leaf = self._split_digest(digest)
        adrs = ADRS()
        adrs.set_tree(idx_tree)
        adrs.set_type_and_clear(FORS_TREE)
        adrs.set_keypair(idx_leaf)
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        return self.ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)

    # FIPS 205 Alg. 22/24 "pure" external interface: M' = 0x00 || len(ctx) || ctx || M.
    @staticmethod
    def pure_prefix(msg, ctx=b""):
        assert len(ctx) < 256
        return bytes([0, len(ctx)]) + ctx + msg

    def sign(self, msg, sk, ctx=b"", addrnd=None):
        return self.sign_internal(self.pure_prefix(msg, ctx), sk, addrnd)

    def verify(self, msg, sig, pk, ctx=b""):
        return self.verify_internal(self.pure_prefix(msg, ctx), sig, pk)
