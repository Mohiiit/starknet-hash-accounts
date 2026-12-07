"""SLH-DSA (FIPS 205) written once over an abstract tweakable hash, so that byte-oriented
backends (SHA-256, BLAKE2s) and the felt-native Poseidon backend share every algorithm.

Values are opaque: 16-byte strings for "sha2" and "blake2s", field elements (ints) for
"poseidon". A signature is a list of values in FIPS 205 order R || SIG_FORS || SIG_HT.

- `SLHG.sign_internal` / `keygen_internal` are the full FIPS 205 signer (every tree node is
  derived from SK.seed). They are used for the 128s fixtures.
- `structural_sign` is a TEST signer for parameter sets whose full trees are too large for
  Python (SP 800-230 h' = 22, a = 24). See its docstring for exactly what it does.

The byte backends delegate to slh_ref.Hasher, which passes NIST ACVP for SHA2-128s/128f;
`python3 slh_generic.py` checks that this module reproduces slh_ref and the ACVP vectors.
"""
import hashlib
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poseidon_ref as pz  # noqa: E402
from slh_ref import ADRS, P128F, P128S, Hasher, Params, base_2b  # noqa: E402

# NIST SP 800-230 ipd (13 Apr 2026), Table 1, security category 1.
P128_24 = Params("SLH-DSA-SHA2-128-24", 16, 22, 1, 22, 24, 6, 2, 21)
assert P128_24.len == 68 and P128_24.sig_bytes == 3856

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Adrs:
    __slots__ = ("layer", "tree", "typ", "kp", "w2", "w3")

    def __init__(self, layer=0, tree=0, typ=0, kp=0, w2=0, w3=0):
        self.layer, self.tree, self.typ, self.kp, self.w2, self.w3 = layer, tree, typ, kp, w2, w3

    def copy(self):
        return Adrs(self.layer, self.tree, self.typ, self.kp, self.w2, self.w3)

    def set_type_and_clear(self, t):
        self.typ, self.kp, self.w2, self.w3 = t, 0, 0, 0


class ByteHash:
    """FIPS 205 SHA2 category-1 construction (or the same bytes with BLAKE2s)."""

    def __init__(self, backend, p):
        self.name = backend
        self.p = p
        self.hs = Hasher(backend, p)

    def _adrs(self, a):
        o = ADRS()
        o.set_layer(a.layer)
        o.set_tree(a.tree)
        o.set_type_and_clear(a.typ)
        o.set_keypair(a.kp)
        o.set_chain(a.w2)
        o.set_hash(a.w3)
        return o

    def F(self, seed, a, v):
        return self.hs.thash(seed, self._adrs(a), v)

    def H(self, seed, a, l, r):
        return self.hs.thash(seed, self._adrs(a), l + r)

    def T(self, seed, a, vals):
        return self.hs.thash(seed, self._adrs(a), b"".join(vals))

    def PRF(self, seed, sk_seed, a):
        return self.hs.thash(seed, self._adrs(a), sk_seed)

    def PRF_msg(self, sk_prf, opt_rand, msg):
        return self.hs.PRF_msg(sk_prf, opt_rand, msg)

    def H_msg(self, R, seed, root, msg):
        return self.hs.H_msg(R, seed, root, msg)

    def wots_bytes(self, v):
        return v

    def message(self, msg_felt):
        """Pure interface, empty context, 32-byte big-endian message."""
        return bytes([0, 0]) + msg_felt.to_bytes(32, "big")

    def rand_value(self, rng):
        return rng.randbytes(16)


class PoseidonHash:
    """Felt-native construction of POSEIDON_CONSTRUCTION.md."""

    name = "poseidon"

    def __init__(self, p):
        self.p = p

    @staticmethod
    def _pack(a):
        return pz.pack_adrs(a.layer, a.tree, a.typ, a.kp, a.w2, a.w3)

    def F(self, seed, a, v):
        return pz.F(seed, self._pack(a), v)

    def H(self, seed, a, l, r):
        return pz.H(seed, self._pack(a), l, r)

    def T(self, seed, a, vals):
        return pz.T(seed, self._pack(a), vals)

    def PRF(self, seed, sk_seed, a):
        return pz.PRF(seed, sk_seed, self._pack(a))

    def PRF_msg(self, sk_prf, opt_rand, msg):
        return pz.PRF_msg(sk_prf, opt_rand, msg)

    def H_msg(self, R, seed, root, msg):
        y = pz.H_msg_felt(R, seed, root, msg)
        m = self.p.m
        return (y % (1 << (8 * m))).to_bytes(m, "big")

    def wots_bytes(self, v):
        return (v % (1 << 128)).to_bytes(16, "big")

    def message(self, msg_felt):
        return msg_felt

    def rand_value(self, rng):
        return rng.randrange(pz.P)


def make_hash(backend, p):
    return PoseidonHash(p) if backend == "poseidon" else ByteHash(backend, p)


class SLHG:
    def __init__(self, backend, p):
        self.p = p
        self.hs = make_hash(backend, p)

    # --- WOTS+ -------------------------------------------------------------------
    def chain(self, x, i, s, seed, adrs):
        for j in range(i, i + s):
            adrs.w3 = j
            x = self.hs.F(seed, adrs, x)
        return x

    def wots_msg(self, v):
        p = self.p
        m = self.hs.wots_bytes(v)
        msg = base_2b(m, p.lg_w, p.len1)
        csum = sum(p.w - 1 - x for x in msg)
        csum <<= (8 - ((p.len2 * p.lg_w) % 8)) % 8
        msg += base_2b(csum.to_bytes((p.len2 * p.lg_w + 7) // 8, "big"), p.lg_w, p.len2)
        return msg

    def _wots_sk(self, sk_seed, seed, adrs, i):
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(WOTS_PRF)
        sk_adrs.kp = adrs.kp
        sk_adrs.w2 = i
        return self.hs.PRF(seed, sk_seed, sk_adrs)

    def _wots_pk_adrs(self, adrs):
        a = adrs.copy()
        a.set_type_and_clear(WOTS_PK)
        a.kp = adrs.kp
        return a

    def wots_pkgen(self, sk_seed, seed, adrs):
        tops = []
        for i in range(self.p.len):
            sk = self._wots_sk(sk_seed, seed, adrs, i)
            adrs.w2 = i
            tops.append(self.chain(sk, 0, self.p.w - 1, seed, adrs))
        return self.hs.T(seed, self._wots_pk_adrs(adrs), tops)

    def wots_sign(self, v, sk_seed, seed, adrs):
        msg = self.wots_msg(v)
        sig = []
        for i in range(self.p.len):
            sk = self._wots_sk(sk_seed, seed, adrs, i)
            adrs.w2 = i
            sig.append(self.chain(sk, 0, msg[i], seed, adrs))
        return sig

    def wots_pk_from_sig(self, sig, v, seed, adrs):
        p = self.p
        msg = self.wots_msg(v)
        tops = []
        for i in range(p.len):
            adrs.w2 = i
            tops.append(self.chain(sig[i], msg[i], p.w - 1 - msg[i], seed, adrs))
        return self.hs.T(seed, self._wots_pk_adrs(adrs), tops)

    # --- XMSS --------------------------------------------------------------------
    def xmss_node(self, sk_seed, i, z, seed, adrs):
        if z == 0:
            adrs.set_type_and_clear(WOTS_HASH)
            adrs.kp = i
            return self.wots_pkgen(sk_seed, seed, adrs)
        l = self.xmss_node(sk_seed, 2 * i, z - 1, seed, adrs)
        r = self.xmss_node(sk_seed, 2 * i + 1, z - 1, seed, adrs)
        adrs.set_type_and_clear(TREE)
        adrs.w2, adrs.w3 = z, i
        return self.hs.H(seed, adrs, l, r)

    def xmss_sign(self, v, sk_seed, idx, seed, adrs):
        auth = [self.xmss_node(sk_seed, (idx >> j) ^ 1, j, seed, adrs) for j in range(self.p.hp)]
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.kp = idx
        return self.wots_sign(v, sk_seed, seed, adrs) + auth

    def xmss_pk_from_sig(self, idx, sig_x, v, seed, adrs):
        p = self.p
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.kp = idx
        node = self.wots_pk_from_sig(sig_x[:p.len], v, seed, adrs)
        adrs.set_type_and_clear(TREE)
        adrs.w3 = idx
        for k in range(p.hp):
            adrs.w2 = k + 1
            a = sig_x[p.len + k]
            if (idx >> k) & 1 == 0:
                adrs.w3 //= 2
                node = self.hs.H(seed, adrs, node, a)
            else:
                adrs.w3 = (adrs.w3 - 1) // 2
                node = self.hs.H(seed, adrs, a, node)
        return node

    # --- FORS --------------------------------------------------------------------
    def fors_skgen(self, sk_seed, seed, adrs, idx):
        a = adrs.copy()
        a.set_type_and_clear(FORS_PRF)
        a.kp = adrs.kp
        a.w3 = idx
        return self.hs.PRF(seed, sk_seed, a)

    def fors_node(self, sk_seed, i, z, seed, adrs):
        if z == 0:
            sk = self.fors_skgen(sk_seed, seed, adrs, i)
            adrs.w2, adrs.w3 = 0, i
            return self.hs.F(seed, adrs, sk)
        l = self.fors_node(sk_seed, 2 * i, z - 1, seed, adrs)
        r = self.fors_node(sk_seed, 2 * i + 1, z - 1, seed, adrs)
        adrs.w2, adrs.w3 = z, i
        return self.hs.H(seed, adrs, l, r)

    def fors_indices(self, md):
        return base_2b(md, self.p.a, self.p.k)

    def fors_sign(self, md, sk_seed, seed, adrs):
        p = self.p
        sig = []
        for i, idx in enumerate(self.fors_indices(md)):
            sig.append(self.fors_skgen(sk_seed, seed, adrs, (i << p.a) + idx))
            for j in range(p.a):
                sig.append(self.fors_node(sk_seed, (i << (p.a - j)) + ((idx >> j) ^ 1), j, seed, adrs))
        return sig

    def fors_pk_from_sig(self, sig_f, md, seed, adrs):
        p = self.p
        roots = []
        for i, idx in enumerate(self.fors_indices(md)):
            part = sig_f[i * (1 + p.a):(i + 1) * (1 + p.a)]
            adrs.w2, adrs.w3 = 0, (i << p.a) + idx
            node = self.hs.F(seed, adrs, part[0])
            for j in range(p.a):
                adrs.w2 = j + 1
                if (idx >> j) & 1 == 0:
                    adrs.w3 //= 2
                    node = self.hs.H(seed, adrs, node, part[1 + j])
                else:
                    adrs.w3 = (adrs.w3 - 1) // 2
                    node = self.hs.H(seed, adrs, part[1 + j], node)
            roots.append(node)
        a = adrs.copy()
        a.set_type_and_clear(FORS_ROOTS)
        a.kp = adrs.kp
        return self.hs.T(seed, a, roots)

    # --- top level -----------------------------------------------------------------
    def split_digest(self, digest):
        p = self.p
        ka = (p.k * p.a + 7) // 8
        tb = (p.h - p.hp + 7) // 8
        lb = (p.hp + 7) // 8
        md = digest[:ka]
        idx_tree = int.from_bytes(digest[ka:ka + tb], "big") % (1 << (p.h - p.hp))
        idx_leaf = int.from_bytes(digest[ka + tb:ka + tb + lb], "big") % (1 << p.hp)
        return md, idx_tree, idx_leaf

    def keygen_internal(self, sk_seed, sk_prf, seed):
        adrs = Adrs(layer=self.p.d - 1)
        root = self.xmss_node(sk_seed, 0, self.p.hp, seed, adrs)
        return (sk_seed, sk_prf, seed, root), (seed, root)

    def sign_internal(self, msg, sk, opt_rand=None):
        p = self.p
        sk_seed, sk_prf, seed, root = sk
        R = self.hs.PRF_msg(sk_prf, seed if opt_rand is None else opt_rand, msg)
        md, idx_tree, idx_leaf = self.split_digest(self.hs.H_msg(R, seed, root, msg))
        adrs = Adrs(tree=idx_tree, typ=FORS_TREE, kp=idx_leaf)
        sig_f = self.fors_sign(md, sk_seed, seed, adrs)
        node = self.fors_pk_from_sig(sig_f, md, seed, adrs)
        sig = [R] + sig_f
        tree, leaf = idx_tree, idx_leaf
        for j in range(p.d):
            if j:
                leaf, tree = tree % (1 << p.hp), tree >> p.hp
            adrs = Adrs(layer=j, tree=tree)
            sx = self.xmss_sign(node, sk_seed, leaf, seed, adrs)
            sig += sx
            if j < p.d - 1:
                node = self.xmss_pk_from_sig(leaf, sx, node, seed, Adrs(layer=j, tree=tree))
        return sig

    def verify_internal(self, msg, sig, pk):
        p = self.p
        if len(sig) != p.sig_bytes // p.n or len(pk) != 2:
            return False
        seed, root = pk
        R = sig[0]
        nf = p.k * (1 + p.a)
        md, idx_tree, idx_leaf = self.split_digest(self.hs.H_msg(R, seed, root, msg))
        adrs = Adrs(tree=idx_tree, typ=FORS_TREE, kp=idx_leaf)
        node = self.fors_pk_from_sig(sig[1:1 + nf], md, seed, adrs)
        xs = p.len + p.hp
        tree, leaf = idx_tree, idx_leaf
        for j in range(p.d):
            if j:
                leaf, tree = tree % (1 << p.hp), tree >> p.hp
            sx = sig[1 + nf + j * xs:1 + nf + (j + 1) * xs]
            node = self.xmss_pk_from_sig(leaf, sx, node, seed, Adrs(layer=j, tree=tree))
        return node == root

    def chain_steps(self, msg, sig, pk):
        """Total WOTS+ chain steps the verifier performs for this signature."""
        p = self.p
        seed, root = pk
        nf = p.k * (1 + p.a)
        md, idx_tree, idx_leaf = self.split_digest(self.hs.H_msg(sig[0], seed, root, msg))
        node = self.fors_pk_from_sig(sig[1:1 + nf], md, seed, Adrs(tree=idx_tree, typ=FORS_TREE, kp=idx_leaf))
        xs = p.len + p.hp
        tree, leaf, steps = idx_tree, idx_leaf, 0
        for j in range(p.d):
            if j:
                leaf, tree = tree % (1 << p.hp), tree >> p.hp
            steps += sum(p.w - 1 - x for x in self.wots_msg(node))
            sx = sig[1 + nf + j * xs:1 + nf + (j + 1) * xs]
            node = self.xmss_pk_from_sig(leaf, sx, node, seed, Adrs(layer=j, tree=tree))
        return steps


# ---------------------------------------------------------------------------------------
# Structural TEST signer for d = 1 parameter sets (SP 800-230 category 1).
# ---------------------------------------------------------------------------------------

def _grind_worker(args):
    backend, p, R, seed, root, msg_prefix_seed, start, step, target, limit = args
    slh = SLHG(backend, p)
    if backend == "poseidon":
        # H_msg absorbs (TAG, R), (PK.seed, PK.root), (M, 1): only the last block varies.
        s = pz.hades(pz.TAG_H_MSG, R, 0)
        s = pz.hades((s[0] + seed) % pz.P, (s[1] + root) % pz.P, s[2])
    for c in range(start, limit, step):
        msg_felt = int.from_bytes(hashlib.sha256(msg_prefix_seed + c.to_bytes(8, "big")).digest(), "big") % (1 << 251)
        if backend == "poseidon":
            y = pz.hades((s[0] + msg_felt) % pz.P, (s[1] + 1) % pz.P, s[2])[0]
            digest = (y % (1 << (8 * p.m))).to_bytes(p.m, "big")
        else:
            digest = slh.hs.H_msg(R, seed, root, slh.hs.message(msg_felt))
        _, idx_tree, idx_leaf = slh.split_digest(digest)
        if idx_leaf == target and idx_tree == 0:
            assert slh.split_digest(slh.hs.H_msg(R, seed, root, slh.hs.message(msg_felt)))[2] == target
            return msg_felt
    return None


def structural_sign(backend, p, label, procs=12):
    """TEST signer for d = 1 sets, whose full trees (2^22 WOTS+ keys, 2^24-leaf FORS trees)
    are far too large to build in Python.

    What is genuine: every WOTS+ chain and every FORS leaf starts from a secret value derived
    from SK.seed with PRF, exactly as FIPS 205 does, and the WOTS+ signature is a real
    one-time signature of the real FORS public key.
    What is synthetic: the authentication-path nodes (the roots of the subtrees the
    signature never opens) are random values instead of hashes of PRF-derived leaves.
    PK.root is computed from the WOTS+ key of a chosen leaf and that random path; the
    message is then ground until H_msg selects that leaf. A verifier cannot tell such a
    signature from one made with the full trees, but this signer does not exercise the
    tree-building side of keygen/sign for these heights.
    Returns (msg_felt, sig, pk, sk_seed)."""
    assert p.d == 1
    rng = random.Random(label)
    hs = make_hash(backend, p)
    if backend == "poseidon":
        sk_seed, sk_prf, seed = rng.getrandbits(128), rng.getrandbits(128), rng.getrandbits(128)
    else:
        sk_seed, sk_prf, seed = rng.randbytes(16), rng.randbytes(16), rng.randbytes(16)
    slh = SLHG(backend, p)
    target = rng.randrange(1 << p.hp)
    # WOTS+ key of the target leaf and a random authentication path -> PK.root.
    adrs = Adrs(layer=0, tree=0, typ=WOTS_HASH, kp=target)
    wpk = slh.wots_pkgen(sk_seed, seed, adrs)
    xauth = [hs.rand_value(rng) for _ in range(p.hp)]
    node = wpk
    a = Adrs(layer=0, tree=0, typ=TREE, w3=target)
    for k in range(p.hp):
        a.w2 = k + 1
        if (target >> k) & 1 == 0:
            a.w3 //= 2
            node = hs.H(seed, a, node, xauth[k])
        else:
            a.w3 = (a.w3 - 1) // 2
            node = hs.H(seed, a, xauth[k], node)
    root = node
    # R = PRF_msg(SK.prf, opt_rand, ...) over a fixed label; the message is then ground.
    R = hs.PRF_msg(sk_prf, seed, 0) if backend == "poseidon" else hs.PRF_msg(sk_prf, seed, b"structural")
    # Grind the message so that H_msg picks the target leaf.
    from multiprocessing import Pool
    prefix = label.encode()
    limit = 1 << 40
    with Pool(procs) as pool:
        res = None
        for r in pool.imap_unordered(_grind_worker, [(backend, p, R, seed, root, prefix, i, procs, target, limit) for i in range(procs)]):
            if r is not None:
                res = r
                pool.terminate()
                break
    msg_felt = res
    msg = hs.message(msg_felt)
    md, idx_tree, idx_leaf = slh.split_digest(hs.H_msg(R, seed, root, msg))
    assert idx_leaf == target and idx_tree == 0
    # FORS: real leaves, random authentication paths.
    fadrs = Adrs(tree=0, typ=FORS_TREE, kp=target)
    sig_f = []
    for i, idx in enumerate(slh.fors_indices(md)):
        sig_f.append(slh.fors_skgen(sk_seed, seed, fadrs, (i << p.a) + idx))
        sig_f += [hs.rand_value(rng) for _ in range(p.a)]
    fpk = slh.fors_pk_from_sig(sig_f, md, seed, fadrs.copy())
    wsig = slh.wots_sign(fpk, sk_seed, seed, Adrs(layer=0, tree=0, typ=WOTS_HASH, kp=target))
    sig = [R] + sig_f + wsig + xauth
    pk = (seed, root)
    assert len(sig) == p.sig_bytes // p.n
    assert slh.verify_internal(msg, sig, pk)
    return msg_felt, sig, pk, sk_seed


def _self_check():
    """slh_generic must reproduce slh_ref (ACVP-validated) byte for byte."""
    from slh_ref import SLH
    import json
    D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "acvp")
    d = json.load(open(os.path.join(D, "SLH-DSA-sigVer-FIPS205.internalProjection.json")))
    ok = fail = 0
    for g in d["testGroups"]:
        if g["parameterSet"] not in ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f") or g.get("preHash") == "preHash":
            continue
        P = P128S if g["parameterSet"].endswith("128s") else P128F
        slh = SLHG("sha2", P)
        for t in g["tests"]:
            msg, sig, pk = bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["pk"])
            if len(sig) != P.sig_bytes:
                res = False
            else:
                sigl = [sig[i:i + 16] for i in range(0, len(sig), 16)]
                m = msg if g["signatureInterface"] == "internal" else SLH.pure_prefix(msg, bytes.fromhex(t.get("context", "")))
                res = slh.verify_internal(m, sigl, (pk[:16], pk[16:]))
            good = res == t["testPassed"]
            ok += good
            fail += not good
    print(f"slh_generic on ACVP SHA2-128s/128f sigVer: {ok} passed, {fail} failed")
    return fail == 0


if __name__ == "__main__":
    pz._kat()
    assert _self_check()
