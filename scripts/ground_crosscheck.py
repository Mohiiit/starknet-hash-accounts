#!/usr/bin/env python3
"""Checks the ground ratchet fixture against pyhsslms (R. Housley, `pip install
pyhsslms==2.0.1`), an LMS implementation that knows nothing about this repository.

For every signature in crates/lms/src/fixtures/ratchet_w1g.cairo it reads the felts the
account receives, rebuilds the RFC 8554 byte strings from them (the LMS public key of the
signing slot, the signed message and the LMS signature), and asks pyhsslms to verify. Each
must verify, and must fail after one flipped bit in the message, in C and in a chain value.
It also recounts the chain steps from Q and checks them against the fixture's doc line.
"""
import hashlib
import os
import re
import struct
import sys

import pyhsslms

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "crates", "lms", "src", "fixtures", "ratchet_w1g.cairo")


def parse():
    src = open(FIX).read()
    out = {}
    for m in re.finditer(r"/// (.*?)\npub fn (\w+)\(\) -> (Array<felt252>|felt252) \{\n\s+(.*?)\n\}", src, re.S):
        doc, name, kind, body = m.groups()
        if kind == "felt252":
            out[name] = (doc, int(body, 16))
        else:
            out[name] = (doc, [int(x, 16) for x in re.findall(r"0x[0-9a-f]+", body)])
    return out


def b24(f):
    return struct.pack("<3Q", f >> 128, (f >> 64) & (2**64 - 1), f & (2**64 - 1))


def b16(f):
    return struct.pack("<2Q", f >> 64, f & (2**64 - 1))


def u32(x):
    return x.to_bytes(4, "big")


def rebuild(felts, tx):
    """(message, RFC 8554 LMS signature bytes, C, Y) from the 213 account felts."""
    assert len(felts) == 213
    nI, nT, G, q, ots, C = felts[0], felts[1], felts[2], felts[3], felts[4], felts[5]
    h0, F, lms, path = felts[6], felts[7:207], felts[207], felts[208:213]
    assert G < 2**64 and h0 < 2**16 and F[-1] < 2**176 and all(f < 2**192 for f in F)
    Y = h0.to_bytes(2, "little") + b"".join(f.to_bytes(24, "little") for f in F[:-1]) + F[-1].to_bytes(22, "little")
    assert len(Y) == 4800
    msg = tx.to_bytes(32, "little") + u32(lms) + u32(ots) + b16(nI) + b24(nT) + G.to_bytes(8, "little")
    sig = u32(q) + u32(ots) + b24(C) + Y + u32(lms) + b"".join(b24(p) for p in path)
    return msg, sig, q, b24(C)


def steps(I, q, C, msg):
    Q = hashlib.shake_256(I + u32(q) + b"\x81\x81" + C + msg).digest(24)
    z = 192 - bin(int.from_bytes(Q, "big")).count("1")
    return z + 8 - bin(z).count("1")


def main():
    fx = parse()
    ids, roots, msgs = fx["ids"][1], fx["roots"][1], fx["msgs"][1]
    slot_of = {"sig1": 1}
    names = [n for n in fx if n.startswith("sig")]
    for name in names:
        doc, felts = fx[name]
        k = int(re.search(r"Signs msgs\(\)\[(\d+)\]", doc).group(1))
        want = int(re.search(r"(\d+) chain steps", doc).group(1))
        slot = slot_of.get(name, 0)
        I, root = b16(ids[slot]), b24(roots[slot])
        pub = pyhsslms.LmsPublicKey(I, root, u32(0x14), u32(0x0D))
        msg, sig, q, C = rebuild(felts, msgs[k])
        assert pub.verify(msg, sig), f"{name}: pyhsslms rejects"
        assert steps(I, q, C, msg) == want, f"{name}: chain steps differ"
        bad_msg = bytearray(msg)
        bad_msg[-1] ^= 1
        assert not pub.verify(bytes(bad_msg), sig), f"{name}: changed G accepted"
        for pos in (8, 40, 40 + 2400, 40 + 4799):  # C, y[0], y[100], last byte of y[199]
            bad = bytearray(sig)
            bad[pos] ^= 1
            assert not pub.verify(msg, bytes(bad)), f"{name}: flipped byte {pos} accepted"
        print(f"{name}: pyhsslms verifies, {want} chain steps, tampering rejected")
    print(f"all {len(names)} ground signatures are plain SP 800-208 LMS signatures")


if __name__ == "__main__":
    sys.exit(main())
