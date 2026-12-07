#!/usr/bin/env python3
"""Pure-Python LMS / HSS reference (RFC 8554), plus a WOTS+C one-time-signature variant.

One code path, parameterised by the hash backend and by n:

  - backend "sha256": SHA-256 truncated to n bytes. With n = 32 this is RFC 8554
    (LMS_SHA256_M32_H*, LMOTS_SHA256_N32_W*); with n = 24 it is NIST SP 800-208's
    SHA-256/192. Validated against RFC 8554 Appendix F (see `selftest_rfc`).
  - backend "blake2s": BLAKE2s-256 (hashlib.blake2s, unkeyed, 32-byte digest) truncated to
    n bytes, hashing exactly the same byte strings. NON-STANDARD.

Every hash input is the RFC 8554 byte string:

  chain step   H(I || u32(q) || u16(i) || u8(j) || tmp)
  OTS pubkey   H(I || u32(q) || u16(D_PBLC) || z[0] || ... || z[p-1])
  message      H(I || u32(q) || u16(D_MESG) || C || message)
  leaf         H(I || u32(r) || u16(D_LEAF) || K)
  interior     H(I || u32(r) || u16(D_INTR) || left || right)
  secret       H(I || u32(q) || u16(i) || u8(0xff) || SEED)       (RFC 8554 Appendix A)

The WOTS+C variant (non-standard, from Kudinov-Hulsing-Ronen-Yogev, "SPHINCS+C") keeps every
byte string above and changes only the encoding of Q: there is no checksum. The signer
grinds the randomizer C until the 8n/w base-2^w digits of Q sum to a fixed target S and
the last z digits are zero; the z zero chains are dropped from the key. Constant sum makes
one signature's digits impossible to dominate, which is the job the checksum did.
"""
import hashlib
import math
import struct
from dataclasses import dataclass

D_PBLC = 0x8080
D_MESG = 0x8181
D_LEAF = 0x8282
D_INTR = 0x8383


def u32(x):
    return struct.pack(">I", x)


def u16(x):
    return struct.pack(">H", x)


def u8(x):
    return struct.pack(">B", x)


def make_hash(backend, n):
    if backend == "sha256":
        return lambda data: hashlib.sha256(data).digest()[:n]
    if backend == "blake2s":
        return lambda data: hashlib.blake2s(data).digest()[:n]
    raise ValueError(backend)


class Counter:
    """Counts hash-function calls (each one is one BLAKE2s/SHA-256 call; the compression
    count is reported separately where it differs)."""

    def __init__(self):
        self.calls = 0
        self.compressions = 0

    def add(self, nbytes):
        self.calls += 1
        # BLAKE2s: one compression per 64-byte block, a final partial block included.
        self.compressions += max(1, (nbytes + 63) // 64)


@dataclass(frozen=True)
class OtsParams:
    """LM-OTS parameters (RFC 8554 Section 4.1) or WOTS+C parameters.

    kind "lmots": the RFC checksum encoding. kind "wotsc": constant-sum encoding with target
    `s` and `z` trailing zero digits dropped from the key."""

    n: int
    w: int  # bits per digit (RFC 8554's w; lg_w in SPHINCS+ terms)
    kind: str = "lmots"
    s: int = 0
    z: int = 0
    typecode: int = 0

    @property
    def u(self):
        return math.ceil(8 * self.n / self.w)

    @property
    def v(self):
        if self.kind != "lmots":
            return 0
        return math.ceil((math.floor(math.log2((2**self.w - 1) * self.u)) + 1) / self.w)

    @property
    def ls(self):
        return 16 - self.v * self.w

    @property
    def p(self):
        """Number of chains in the key and values in a signature."""
        if self.kind == "lmots":
            return self.u + self.v
        return self.u - self.z

    @property
    def sig_bytes(self):
        return 4 + self.n + self.p * self.n


@dataclass(frozen=True)
class LmsParams:
    h: int
    ots: OtsParams
    typecode: int = 0

    @property
    def n(self):
        return self.ots.n

    @property
    def sig_bytes(self):
        return 4 + self.ots.sig_bytes + 4 + self.h * self.n

    @property
    def pub_bytes(self):
        return 4 + 4 + 16 + self.n


def coef(s, i, w):
    return (2**w - 1) & (s[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))


def cksm(q, ots):
    total = 0
    for i in range(ots.u):
        total += 2**ots.w - 1 - coef(q, i, ots.w)
    return (total << ots.ls) & 0xFFFF


def digits(q, ots):
    """The p chain positions a signature reveals for message representative q."""
    if ots.kind == "lmots":
        qc = q + u16(cksm(q, ots))
        return [coef(qc, i, ots.w) for i in range(ots.p)]
    d = [coef(q, i, ots.w) for i in range(ots.u)]
    return d


def wotsc_ok(q, ots):
    d = [coef(q, i, ots.w) for i in range(ots.u)]
    if ots.z and any(d[ots.u - ots.z :]):
        return False
    return sum(d[: ots.u - ots.z]) == ots.s


class Hss:
    """LMS/HSS with one hash backend. All algorithms follow RFC 8554 Sections 4-6."""

    def __init__(self, backend, n, counter=None):
        self.backend = backend
        self.n = n
        self._h = make_hash(backend, n)
        self.counter = counter

    def H(self, data):
        if self.counter is not None:
            self.counter.add(len(data))
        return self._h(data)

    # ---- LM-OTS ---------------------------------------------------------------------------
    def ots_secret(self, I, q, i, seed):
        return self.H(I + u32(q) + u16(i) + u8(0xFF) + seed)

    def chain(self, I, q, i, tmp, start, end):
        for j in range(start, end):
            tmp = self.H(I + u32(q) + u16(i) + u8(j) + tmp)
        return tmp

    def ots_pub(self, ots, I, q, seed):
        top = 2**ots.w - 1
        z = [self.chain(I, q, i, self.ots_secret(I, q, i, seed), 0, top) for i in range(ots.p)]
        return self.H(I + u32(q) + u16(D_PBLC) + b"".join(z))

    def msg_rep(self, I, q, C, message):
        return self.H(I + u32(q) + u16(D_MESG) + C + message)

    def ots_sign(self, ots, I, q, seed, message, C=None):
        """Returns (C, y list). For WOTS+C, C is ground deterministically from a counter."""
        if ots.kind == "lmots":
            if C is None:
                C = self.H(I + u32(q) + u16(0xFFFE) + u8(0xFF) + seed + message)
            Q = self.msg_rep(I, q, C, message)
        else:
            base = self._h(I + u32(q) + u16(0xFFFD) + u8(0xFF) + seed + message)[: self.n - 4]
            ctr = 0
            while True:
                C = base + u32(ctr)
                Q = self.msg_rep(I, q, C, message)
                if wotsc_ok(Q, ots):
                    break
                ctr += 1
            self.last_grind = ctr + 1
        a = digits(Q, ots)
        y = [self.chain(I, q, i, self.ots_secret(I, q, i, seed), 0, a[i]) for i in range(ots.p)]
        return C, y

    def ots_candidate(self, ots, I, q, C, y, message):
        """RFC 8554 Algorithm 4b; for WOTS+C, None if Q violates the encoding."""
        Q = self.msg_rep(I, q, C, message)
        if ots.kind == "wotsc" and not wotsc_ok(Q, ots):
            return None
        a = digits(Q, ots)
        top = 2**ots.w - 1
        z = [self.chain(I, q, i, y[i], a[i], top) for i in range(ots.p)]
        return self.H(I + u32(q) + u16(D_PBLC) + b"".join(z))

    def ots_sig_bytes(self, ots, C, y):
        return u32(ots.typecode) + C + b"".join(y)

    # ---- LMS --------------------------------------------------------------------------------
    def lms_keygen(self, lms, I, seed):
        """Returns the full tree T as a dict node_num -> value (RFC 8554 Section 5.3)."""
        T = {}
        for q in range(2**lms.h):
            K = self.ots_pub(lms.ots, I, q, seed)
            r = 2**lms.h + q
            T[r] = self.H(I + u32(r) + u16(D_LEAF) + K)
        for r in range(2**lms.h - 1, 0, -1):
            T[r] = self.H(I + u32(r) + u16(D_INTR) + T[2 * r] + T[2 * r + 1])
        return T

    def lms_pub(self, lms, I, T):
        return u32(lms.typecode) + u32(lms.ots.typecode) + I + T[1]

    def lms_path(self, lms, T, q):
        path = []
        r = 2**lms.h + q
        while r > 1:
            path.append(T[r ^ 1])
            r //= 2
        return path

    def lms_sign(self, lms, I, T, seed, q, message, C=None):
        Cc, y = self.ots_sign(lms.ots, I, q, seed, message, C)
        return {"q": q, "C": Cc, "y": y, "path": self.lms_path(lms, T, q)}

    def lms_sig_bytes(self, lms, sig):
        return (
            u32(sig["q"])
            + self.ots_sig_bytes(lms.ots, sig["C"], sig["y"])
            + u32(lms.typecode)
            + b"".join(sig["path"])
        )

    def lms_root_from_sig(self, lms, I, sig, message):
        q = sig["q"]
        if q >= 2**lms.h:
            return None
        Kc = self.ots_candidate(lms.ots, I, q, sig["C"], sig["y"], message)
        if Kc is None:
            return None
        r = 2**lms.h + q
        tmp = self.H(I + u32(r) + u16(D_LEAF) + Kc)
        for node in sig["path"]:
            if r % 2 == 1:
                tmp = self.H(I + u32(r // 2) + u16(D_INTR) + node + tmp)
            else:
                tmp = self.H(I + u32(r // 2) + u16(D_INTR) + tmp + node)
            r //= 2
        return tmp

    def lms_verify(self, lms, I, root, sig, message):
        return self.lms_root_from_sig(lms, I, sig, message) == root


# ---- RFC 8554 byte-level parsing (for the Appendix F vectors) ---------------------------------
RFC_LMOTS = {1: (32, 1), 2: (32, 2), 3: (32, 4), 4: (32, 8)}
RFC_LMS = {5: (32, 5), 6: (32, 10), 7: (32, 15), 8: (32, 20), 9: (32, 25)}


def parse_lms_pub(b):
    lms_t, ots_t = struct.unpack(">II", b[:8])
    n, h = RFC_LMS[lms_t]
    return lms_t, ots_t, b[8:24], b[24 : 24 + n], 24 + n


def parse_lms_sig(b, lms_t):
    q = struct.unpack(">I", b[:4])[0]
    ots_t = struct.unpack(">I", b[4:8])[0]
    n, w = RFC_LMOTS[ots_t]
    ots = OtsParams(n, w, typecode=ots_t)
    off = 8
    C = b[off : off + n]
    off += n
    y = [b[off + i * n : off + (i + 1) * n] for i in range(ots.p)]
    off += ots.p * n
    t2 = struct.unpack(">I", b[off : off + 4])[0]
    off += 4
    assert t2 == lms_t
    n2, h = RFC_LMS[lms_t]
    path = [b[off + i * n : off + (i + 1) * n] for i in range(h)]
    off += h * n
    return {"q": q, "C": C, "y": y, "path": path}, ots, LmsParams(h, ots, lms_t), off


def hss_verify_bytes(pub, sig, message, backend="sha256"):
    """RFC 8554 Section 6.3 on raw bytes."""
    L = struct.unpack(">I", pub[:4])[0]
    nspk = struct.unpack(">I", sig[:4])[0]
    if nspk + 1 != L:
        return False
    key = pub[4:]
    off = 4
    for i in range(nspk + 1):
        lms_t, ots_t, I, root, _ = parse_lms_pub(key)
        s, ots, lms, used = parse_lms_sig(sig[off:], lms_t)
        if ots.typecode != ots_t:
            return False
        off += used
        if i < nspk:
            _, _, _, _, publen = parse_lms_pub(sig[off:])
            nxt = sig[off : off + publen]
            off += publen
            msg = nxt
        else:
            msg = message
        hss = Hss(backend, lms.n)
        if not hss.lms_verify(lms, I, root, s, msg):
            return False
        if i < nspk:
            key = nxt
    return off == len(sig)


def parse_rfc_vectors(path):
    """Extracts the Appendix F hex values (all tokens of 8+ hex chars per section)."""
    import re

    text = open(path).read()
    start = text.index("Appendix F.  Test Cases\n\n   This section")
    body = text[start:]
    sections = {}
    cur = None
    for line in body.splitlines():
        m = re.match(r"\s*Test Case (\d) (Public Key|Message|Signature|Private Key)\s*$", line)
        if m:
            cur = (int(m.group(1)), m.group(2))
            sections[cur] = ""
            continue
        if cur is None:
            continue
        if line.startswith("RFC 8554") or line.startswith("McGrew"):
            continue
        line = line.split("#")[0]
        line = re.sub(r"\|.*\|", "", line)
        min_len = 2 if cur[1] == "Message" else 8
        for tok in line.split():
            if len(tok) >= min_len and len(tok) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", tok):
                sections[cur] += tok
    return {k: bytes.fromhex(v) for k, v in sections.items()}


def selftest_rfc(path):
    vec = parse_rfc_vectors(path)
    out = []
    for tc in (1, 2):
        pub, msg, sig = vec[(tc, "Public Key")], vec[(tc, "Message")], vec[(tc, "Signature")]
        ok = hss_verify_bytes(pub, sig, msg)
        out.append(f"RFC 8554 Test Case {tc}: verify genuine = {ok}")
        assert ok
        bad = bytearray(sig)
        bad[len(sig) // 2] ^= 1
        assert not hss_verify_bytes(pub, bytes(bad), msg)
        assert not hss_verify_bytes(pub, sig, msg + b"x")
        out.append(f"RFC 8554 Test Case {tc}: tampered signature and message rejected")
    # Test Case 2 gives the private seeds (Appendix A derivation): regenerate the top tree,
    # check the public key, and re-sign to reproduce the y values byte for byte.
    priv = vec[(2, "Private Key")]
    seed0, I0, seed1, I1 = priv[0:32], priv[32:48], priv[48:80], priv[80:96]
    hss = Hss("sha256", 32)
    ots0 = OtsParams(32, 4, typecode=3)
    lms0 = LmsParams(10, ots0, 6)
    T0 = hss.lms_keygen(lms0, I0, seed0)
    pub = vec[(2, "Public Key")]
    assert pub[4:] == hss.lms_pub(lms0, I0, T0), "TC2 top-level public key mismatch"
    out.append("RFC 8554 Test Case 2: top-level key regenerated from SEED matches K")
    sig = vec[(2, "Signature")]
    s0, _, _, used = parse_lms_sig(sig[4:], 6)
    nxt = sig[4 + used : 4 + used + 56]
    C0, y0 = hss.ots_sign(ots0, I0, s0["q"], seed0, nxt, C=s0["C"])
    assert y0 == s0["y"], "TC2 top-level y mismatch"
    assert hss.lms_path(lms0, T0, s0["q"]) == s0["path"]
    out.append(
        "RFC 8554 Test Case 2: re-signing level 0 at q=%d reproduces all %d y values and the path"
        % (s0["q"], ots0.p)
    )
    ots1 = OtsParams(32, 8, typecode=4)
    lms1 = LmsParams(5, ots1, 5)
    T1 = hss.lms_keygen(lms1, I1, seed1)
    assert nxt == hss.lms_pub(lms1, I1, T1), "TC2 second-level public key mismatch"
    s1, _, _, _ = parse_lms_sig(sig[4 + used + 56 :], 5)
    C1, y1 = hss.ots_sign(ots1, I1, s1["q"], seed1, vec[(2, "Message")], C=s1["C"])
    assert y1 == s1["y"]
    out.append(
        "RFC 8554 Test Case 2: second-level key regenerated and re-signing at q=%d reproduces y"
        % s1["q"]
    )
    return out


if __name__ == "__main__":
    import sys

    for line in selftest_rfc(sys.argv[1]):
        print(line)
