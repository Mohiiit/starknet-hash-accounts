#!/usr/bin/env python3
"""Checks scripts/hss_ref.py against every published LMS / HSS test vector it can reach.

  1. RFC 8554 Appendix F (SHA-256, n = 32): both test cases, plus key regeneration and
     re-signing from the Test Case 2 private seeds.
  2. RFC 9858 Appendix A (the NIST SP 800-208 parameter sets): A.1 SHA-256/192
     (LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W8), A.2 SHAKE256/192 (LMS_SHAKE_M24_H5,
     LMOTS_SHAKE_N24_W8), A.3 SHAKE256/256 (LMS_SHAKE_M32_H5, LMOTS_SHAKE_N32_W8) and A.4
     SHA-256/192 with W = 4 (LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W4). For each: verify the
     signature and re-sign with the published C to reproduce every y value; for the height-5
     cases also regenerate the public key from SEED and I and reproduce the path.
  3. NIST ACVP sample vectors (LMS keyGen-1.0, sigGen-1.0, sigVer-1.0, sigGen-SP800-208,
     sigVer-SP800-208): every SP 800-208 set they cover (SHA-256/192, W1 and W2, H5 and H10).
     keyGen: the public key from SEED and I. sigGen: the expected signature verifies.
     sigVer: the verdict matches `testPassed` for every case, genuine and modified.

No published vector covers LMOTS_SHAKE_N24_W1, W2 or W4: RFC 9858 has SHAKE256/192 only with
W8, and the ACVP samples have SHA-256/192 only. Those sets are covered by the combination
above (the SHAKE256/192 hash and byte strings by A.2; the n = 24 digit and checksum logic for
W1 and W2 by ACVP and for W4 by A.4) and by the independent implementation in
scripts/lms_crosscheck.py.

Usage: lms_vectors.py   (reads reference/lms/)
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hss_ref import (  # noqa: E402
    RFC_LMOTS,
    RFC_LMS,
    Hss,
    LmsParams,
    OtsParams,
    hss_verify_bytes,
    parse_lms_sig,
    selftest_rfc,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REF = os.path.join(ROOT, "reference", "lms")


def rfc9858_figures(path):
    """Hex payload of every figure in RFC 9858 Appendix A, keyed by caption."""
    text = open(path).read()
    body = text[text.rindex("A.1.  Test Case 1") :]
    figs, acc = {}, ""
    for line in body.splitlines():
        m = re.match(r"\s*Figure \d+: (.*?)\s*$", line)
        if m:
            figs[m.group(1)] = bytes.fromhex(acc)
            acc = ""
            continue
        if line.startswith("RFC 9858") or line.startswith("Fluhrer"):
            continue
        line = re.sub(r"\|.*\|", "", line.split("#")[0])
        for tok in line.split():
            if len(tok) >= 8 and len(tok) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", tok):
                acc += tok
    return figs


def check_9858_case(figs, name, ndigest, keygen=True):
    """One RFC 9858 test case: verify, regenerate the key (skipped for tall trees), re-sign."""
    out = []
    priv = figs[f"Private Key for {name}"]
    pub = figs[f"Public Key for {name}"]
    msg = figs[f"Message for {name}"]
    sig = figs[f"Signature for {name}"]
    assert hss_verify_bytes(pub, sig, msg), f"{name}: genuine signature rejected"
    bad = bytearray(sig)
    bad[len(sig) // 2] ^= 1
    assert not hss_verify_bytes(pub, bytes(bad), msg)
    assert not hss_verify_bytes(pub, sig, msg + b"x")
    out.append(f"RFC 9858 {name}: genuine verifies; tampered signature and message rejected")
    seed, ident = priv[:ndigest], priv[ndigest : ndigest + 16]
    lms_t, ots_t = int.from_bytes(pub[4:8], "big"), int.from_bytes(pub[8:12], "big")
    backend, n, w = RFC_LMOTS[ots_t]
    _, m, h = RFC_LMS[lms_t]
    hss = Hss(backend, n)
    lms = LmsParams(h, OtsParams(n, w, typecode=ots_t), lms_t)
    s, _, _, _ = parse_lms_sig(sig[4:], lms_t)
    _, y = hss.ots_sign(lms.ots, ident, s["q"], seed, msg, C=s["C"])
    assert y == s["y"], f"{name}: re-sign mismatch"
    if not keygen:
        out.append(f"RFC 9858 {name}: re-signing at q={s['q']} reproduces all {lms.ots.p} y values (H{h}: no full keygen)")
        return out
    T = hss.lms_keygen(lms, ident, seed)
    assert pub[4:] == hss.lms_pub(lms, ident, T), f"{name}: public key mismatch"
    out.append(f"RFC 9858 {name}: public key regenerated from SEED and I")
    assert hss.lms_path(lms, T, s["q"]) == s["path"], f"{name}: path mismatch"
    out.append(f"RFC 9858 {name}: re-signing at q={s['q']} reproduces all {lms.ots.p} y values and the path")
    return out


def check_acvp(path):
    data = json.load(open(path))["sets"]
    out = []
    for name, groups in data.items():
        counts = {}
        for g in groups:
            key = (g["lmsMode"], g["lmOtsMode"])
            for t in g["tests"]:
                if name.startswith("LMS-keyGen"):
                    pub = bytes.fromhex(t["publicKey"])
                    lms_t, ots_t = int.from_bytes(pub[0:4], "big"), int.from_bytes(pub[4:8], "big")
                    backend, n, w = RFC_LMOTS[ots_t]
                    _, _, h = RFC_LMS[lms_t]
                    hss = Hss(backend, n)
                    lms = LmsParams(h, OtsParams(n, w, typecode=ots_t), lms_t)
                    ident, seed = bytes.fromhex(t["i"]), bytes.fromhex(t["seed"])
                    T = hss.lms_keygen(lms, ident, seed)
                    assert hss.lms_pub(lms, ident, T) == pub, f"{name} tc {t['tcId']}"
                else:
                    pub = bytes(4) + bytes.fromhex(g["publicKey"])
                    pub = (1).to_bytes(4, "big") + pub[4:]
                    sig = bytes(4) + bytes.fromhex(t["signature"])
                    ok = hss_verify_bytes(pub, sig, bytes.fromhex(t["message"]))
                    want = t.get("testPassed", True)
                    assert ok == want, f"{name} tc {t['tcId']}: got {ok}, want {want}"
                counts[key] = counts.get(key, 0) + 1
        for (lm, ots), c in sorted(counts.items()):
            out.append(f"ACVP {name}: {lm} + {ots}: {c}/{c} cases match")
    return out


def main():
    lines = selftest_rfc(os.path.join(REF, "rfc8554.txt"))
    figs = rfc9858_figures(os.path.join(REF, "rfc9858.txt"))
    lines += check_9858_case(figs, "SHA-256/192", 24)
    lines += check_9858_case(figs, "SHAKE256/192", 24)
    lines += check_9858_case(figs, "SHAKE256/256", 32)
    lines += check_9858_case(figs, "SHA256/192 with W=4", 24, keygen=False)
    lines += check_acvp(os.path.join(REF, "acvp_lms_sha256_n24.json"))
    for line in lines:
        print(line)
    print("all LMS test vectors pass")


if __name__ == "__main__":
    main()
