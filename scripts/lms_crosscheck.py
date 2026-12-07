#!/usr/bin/env python3
"""Cross-checks scripts/hss_ref.py against an independent LMS / HSS implementation, pyhsslms
(R. Housley, https://github.com/russhousley/pyhsslms, `pip install pyhsslms==2.0.1`), on the
exact NIST SP 800-208 SHAKE256/192 sets the standard accounts use.

No published test vector covers LMOTS_SHAKE_N24_W1, W2 or W4 (see scripts/lms_vectors.py),
so for each set below, on fixed SEED and I:

  1. both implementations derive the same LMS public key;
  2. pyhsslms signs three messages (its own random C): hss_ref verifies them, and rejects
     each with one flipped byte or a changed message;
  3. hss_ref signs three messages: pyhsslms verifies them;
  4. a two-level HSS key from pyhsslms (both levels LMS_SHAKE_M24_H5 with the same LM-OTS
     set) signs a message that hss_ref verifies from the raw HSS byte strings.

Usage: lms_crosscheck.py   (needs pyhsslms installed)
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hss_ref import Hss, LmsParams, OtsParams, hss_verify_bytes, u32  # noqa: E402

try:
    import pyhsslms
except ImportError:
    sys.exit("pyhsslms is not installed: pip install pyhsslms==2.0.1")

# (LMS typecode, LM-OTS typecode, h, w): the SP 800-208 SHAKE256/192 sets checked.
SETS = [
    (0x14, 0x0D, 5, 1),  # LMS_SHAKE_M24_H5 + LMOTS_SHAKE_N24_W1
    (0x14, 0x0E, 5, 2),  # LMS_SHAKE_M24_H5 + LMOTS_SHAKE_N24_W2
    (0x14, 0x0F, 5, 4),  # LMS_SHAKE_M24_H5 + LMOTS_SHAKE_N24_W4
    (0x14, 0x10, 5, 8),  # LMS_SHAKE_M24_H5 + LMOTS_SHAKE_N24_W8
    (0x15, 0x0D, 10, 1),  # LMS_SHAKE_M24_H10 + LMOTS_SHAKE_N24_W1
]


def fixed(label, n):
    return hashlib.shake_256(b"lms crosscheck " + label).digest(n)


def main():
    for lms_t, ots_t, h, w in SETS:
        name = f"LMS {lms_t:#04x} (H{h}) + LM-OTS {ots_t:#04x} (W{w})"
        seed, ident = fixed(b"seed %d %d" % (lms_t, ots_t), 24), fixed(b"I %d %d" % (lms_t, ots_t), 16)
        lms = LmsParams(h, OtsParams(24, w, typecode=ots_t), lms_t)
        ref = Hss("shake256", 24)
        T = ref.lms_keygen(lms, ident, seed)
        ours = ref.lms_pub(lms, ident, T)
        theirs = pyhsslms.LmsPrivateKey(u32(lms_t), u32(ots_t), SEED=seed, I=ident)
        assert theirs.publicKey().serialize() == ours, f"{name}: public keys differ"
        hss_pub = u32(1) + ours
        for k in range(3):
            msg = fixed(b"msg %d" % k, 40)
            sig = theirs.sign(msg)
            assert hss_verify_bytes(hss_pub, u32(0) + sig, msg), f"{name}: pyhsslms signature rejected"
            bad = bytearray(sig)
            bad[8 + 24 + 24 * (k + 1) + 3] ^= 0x10
            assert not hss_verify_bytes(hss_pub, u32(0) + bytes(bad), msg)
            assert not hss_verify_bytes(hss_pub, u32(0) + sig, msg + b"!")
        pub = pyhsslms.LmsPublicKey(ident, T[1], u32(lms_t), u32(ots_t))
        for k, q in enumerate((3, 4, 2**h - 1)):
            msg = fixed(b"ref msg %d" % k, 40)
            s = ref.lms_sign(lms, ident, T, seed, q, msg)
            assert pub.verify(msg, ref.lms_sig_bytes(lms, s)), f"{name}: hss_ref signature rejected"
        print(f"{name}: same public key; 3 pyhsslms signatures accepted by hss_ref (tampered "
              "rejected); 3 hss_ref signatures accepted by pyhsslms")
    for ots_t, w in ((0x0D, 1), (0x0E, 2), (0x0F, 4)):
        key = pyhsslms.HssPrivateKey(levels=2, lms_type=u32(0x14), lmots_type=u32(ots_t))
        msg = fixed(b"hss %d" % w, 32)
        sig = key.sign(msg)
        assert hss_verify_bytes(key.publicKey().serialize(), sig, msg), f"HSS W{w}: rejected"
        assert not hss_verify_bytes(key.publicKey().serialize(), sig, msg[:-1] + b"\0")
        print(f"HSS L=2, LMS_SHAKE_M24_H5 + LM-OTS {ots_t:#04x} (W{w}) at both levels: pyhsslms "
              "signature accepted by hss_ref")
    print("cross-check passes")


if __name__ == "__main__":
    main()
