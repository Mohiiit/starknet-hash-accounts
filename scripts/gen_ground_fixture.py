#!/usr/bin/env python3
"""Generates crates/lms/src/fixtures/ratchet_w1g.cairo, the ground ratchet fixture.

The ground ratchet (crates/lms/src/ground.cairo) is the standard W1 ratchet, one
LMS_SHAKE_M24_H5 + LMOTS_SHAKE_N24_W1 key pair per slot, with two changes outside the
signature:

- The signed message is LE32(tx_hash) || u32(lms_type) || u32(ots_type) || I' || T'[1] || G,
  where G is 8 bytes the signer picks. The signer tries G = 0, 1, 2, ... (hashing public data
  only) until Q needs at most `cap` chain steps, then signs that one message once. C is one
  draw from the RBG stand-in per signature, never ground.
- Y = y[0] || ... || y[199] travels as h0 = Y[0..2] and F[k] = Y[2 + 24k .. 26 + 24k], each a
  little-endian integer.

Usage: gen_ground_fixture.py [cap]   (default 75)
"""
import hashlib
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_lms_fixture import OTS, LMS_H5, N, Slot, felt16, felt24, rbg, write  # noqa: E402
from hss_ref import D_MESG, LmsParams, OtsParams, digits, hss_verify_bytes, u16, u32  # noqa: E402

LINE = (65, 71, 75, 82, 89, 102)


def steps_of(Q):
    z = 192 - bin(int.from_bytes(Q, "big")).count("1")
    return z + 8 - bin(z).count("1")


def y_felts(y):
    Y = b"".join(y)
    assert len(Y) == 4800
    out = [int.from_bytes(Y[0:2], "little")]
    for k in range(200):
        out.append(int.from_bytes(Y[2 + 24 * k : 26 + 24 * k], "little"))
    assert out[-1] < 2**176 and all(f < 2**192 for f in out[1:]) and out[0] < 2**16
    return out


def y_from_felts(fs):
    Y = fs[0].to_bytes(2, "little")
    for k in range(199):
        Y += fs[1 + k].to_bytes(24, "little")
    Y += fs[200].to_bytes(22, "little")
    return [Y[24 * i : 24 * i + 24] for i in range(200)]


def message(tx, nxt, G):
    return tx.to_bytes(32, "little") + nxt.pub() + G


def grind(slot, q, C, tx, nxt, want):
    """First G = 0, 1, ... whose Q satisfies `want(steps)`; returns (G, steps, tries)."""
    prefix = slot.I + u32(q) + u16(D_MESG) + C + tx.to_bytes(32, "little") + nxt.pub()
    g = 0
    while True:
        G = g.to_bytes(8, "little")
        st = steps_of(hashlib.shake_256(prefix + G).digest(N))
        if want(st):
            return G, st, g + 1
        g += 1


def main():
    cap = int(sys.argv[1]) if len(sys.argv) > 1 else 75
    ots = OtsParams(N, 1, typecode=OTS[1])
    lms = LmsParams(5, ots, LMS_H5)
    slots = [Slot(lms, b"ground slot %d" % k) for k in range(3)]
    tx = [int.from_bytes(hashlib.sha256(b"ground tx %d" % k).digest(), "big") >> 8 for k in range(16)]

    stats = {}

    def sig(name, slot, q, k, nxt, want):
        C = rbg(b"ground C %s" % name.encode(), N)
        G, st, tries = grind(slots[slot], q, C, tx[k], slots[nxt], want)
        msg = message(tx[k], slots[nxt], G)
        s = slots[slot].sign(q, msg, C)
        Q = slots[slot].hss.msg_rep(slots[slot].I, q, C, msg)
        assert steps_of(Q) == st == sum(1 - d for d in digits(Q, ots))
        # The signature is a plain RFC 8554 LMS signature over msg.
        assert hss_verify_bytes(u32(1) + slots[slot].pub(), u32(0) + slots[slot].hss.lms_sig_bytes(lms, s), msg)
        yf = y_felts(s["y"])
        assert y_from_felts(yf) == s["y"]
        felts = (
            [felt16(slots[nxt].I), felt24(slots[nxt].root), int.from_bytes(G, "little")]
            + [s["q"], ots.typecode, felt24(s["C"])]
            + yf
            + [lms.typecode]
            + [felt24(v) for v in s["path"]]
        )
        assert len(felts) == 213
        stats[name] = {"slot": slot, "leaf": q, "tx": k, "chain_steps": st, "grind_tries": tries}
        return felts, k, st

    plan = [
        ("sig0", 0, 0, 0, 1, lambda st: st <= cap, "Slot 0, leaf 0, naming slot 1; first G with at most the cap's steps."),
        ("sig_bump", 0, 1, 1, 1, lambda st: st <= cap, "Slot 0, leaf 1 (a re-sign), naming slot 1."),
        ("sig1", 1, 0, 2, 2, lambda st: st <= cap, "Slot 1, leaf 0, naming slot 2."),
        ("sig_cap", 0, 2, 3, 1, lambda st: st == cap, "Slot 0, leaf 2, naming slot 1; exactly the cap's steps."),
        ("sig_over", 0, 3, 4, 1, lambda st: st > cap, "Slot 0, leaf 3, naming slot 1; the first G above the cap."),
    ]
    for i, n in enumerate(LINE):
        plan.append((f"sig_line_{n}", 0, 4 + i, 5 + i, 1, (lambda n: lambda st: st == n)(n), f"Slot 0, leaf {4 + i}, naming slot 1; exactly {n} chain steps."))

    items = [
        ("ids", "The identifiers I of slots 0, 1 and 2.", [felt16(s.I) for s in slots]),
        ("roots", "The roots T[1] of slots 0, 1 and 2.", [felt24(s.root) for s in slots]),
        ("msgs", "Transaction hashes; signature k signs msgs()[index].", tx),
        ("cap", "The chain-step cap the fixture was ground for.", cap),
    ]
    for name, slot, q, k, nxt, want, doc in plan:
        felts, k, st = sig(name, slot, q, k, nxt, want)
        items.append((name, f"{doc} Signs msgs()[{k}]. {st} chain steps.", felts))
    write("ratchet_w1g", "Ground ratchet fixture: LMS_SHAKE_M24_H5 (0x14) with LMOTS_SHAKE_N24_W1 (0x0d), signer-chosen G.", items)

    # Grind budget for this cap: P(steps <= cap) for a random Q, exact.
    p = sum(math.comb(192, z) for z in range(193) if z + 8 - bin(z).count("1") <= cap) / 2**192
    stats["cap"] = cap
    stats["p_at_most_cap"] = p
    stats["expected_tries"] = 1 / p
    stats["p99_tries"] = math.log(100) / -math.log1p(-p)
    print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
