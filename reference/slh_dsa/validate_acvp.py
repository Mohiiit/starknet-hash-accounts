"""Validate slh_ref.py (sha2 backend) against official NIST ACVP SLH-DSA vectors.

Vectors: usnistgov/ACVP-Server gen-val/json-files/SLH-DSA-*-FIPS205/internalProjection.json
at the commit recorded in acvp/SOURCE.txt. Only SHA2-128s / SHA2-128f groups, only the
"pure" external and "internal" interfaces (preHash groups are skipped: they need HashML
pre-hashing that the account never uses).
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from slh_ref import PARAMS, SLH  # noqa: E402

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "acvp")
SIGGEN_PER_GROUP = int(os.environ.get("SIGGEN_PER_GROUP", "1"))


def load(name):
    return json.load(open(os.path.join(D, f"{name}.internalProjection.json")))


def hx(s):
    return bytes.fromhex(s)


def main():
    ok = fail = 0
    t0 = time.time()
    # keyGen (128s only: one full top XMSS tree per case; 128f is cheap too).
    for g in load("SLH-DSA-keyGen-FIPS205")["testGroups"]:
        ps = g["parameterSet"]
        if ps not in PARAMS:
            continue
        slh = SLH("sha2", PARAMS[ps])
        for t in g["tests"][:3]:
            sk, pk = slh.keygen_internal(hx(t["skSeed"]), hx(t["skPrf"]), hx(t["pkSeed"]))
            good = sk == hx(t["sk"]) and pk == hx(t["pk"])
            ok += good
            fail += not good
            print(f"keyGen {ps} tc{t['tcId']}: {'OK' if good else 'FAIL'}")
    # sigVer: every pure/internal case, including the expected failures.
    for g in load("SLH-DSA-sigVer-FIPS205")["testGroups"]:
        ps = g["parameterSet"]
        if ps not in PARAMS or g.get("preHash") == "preHash":
            continue
        slh = SLH("sha2", PARAMS[ps])
        for t in g["tests"]:
            msg, sig, pk = hx(t["message"]), hx(t["signature"]), hx(t["pk"])
            if g["signatureInterface"] == "internal":
                res = slh.verify_internal(msg, sig, pk)
            else:
                res = slh.verify(msg, sig, pk, hx(t.get("context", "")))
            good = res == t["testPassed"]
            ok += good
            fail += not good
            print(f"sigVer {ps} {g['signatureInterface']} tc{t['tcId']}: expect "
                  f"{t['testPassed']} got {res} ({t.get('reason','')}) {'OK' if good else 'FAIL'}")
    # sigGen: byte-exact signatures (deterministic and hedged), slow in pure Python.
    for g in load("SLH-DSA-sigGen-FIPS205")["testGroups"]:
        ps = g["parameterSet"]
        if ps not in PARAMS or g.get("preHash") == "preHash":
            continue
        slh = SLH("sha2", PARAMS[ps])
        for t in g["tests"][:SIGGEN_PER_GROUP]:
            msg, sk = hx(t["message"]), hx(t["sk"])
            addrnd = None if g["deterministic"] else hx(t["additionalRandomness"])
            if g["signatureInterface"] == "internal":
                sig = slh.sign_internal(msg, sk, addrnd)
            else:
                sig = slh.sign(msg, sk, hx(t.get("context", "")), addrnd)
            good = sig == hx(t["signature"])
            ok += good
            fail += not good
            print(f"sigGen {ps} {g['signatureInterface']} det={g['deterministic']} "
                  f"tc{t['tcId']}: {'OK' if good else 'FAIL'} ({time.time()-t0:.0f}s)")
    print(f"\nACVP SHA2-128s/128f: {ok} passed, {fail} failed")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
