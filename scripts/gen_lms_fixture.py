#!/usr/bin/env python3
"""Generates the standard-LMS fixtures (crates/lms/src/fixtures/*.cairo) from hss_ref.py.

Every key and signature uses NIST SP 800-208 parameter sets with SHAKE256/192 and RFC 8554
byte strings, unchanged. The felt transport follows crates/lms/src/lms.cairo: `q` and the
typecodes as integers; a 24-byte value as `L0 * 2^128 + L1 * 2^64 + L2` with `Lk` its bytes
8k..8k+8 read little-endian; the 16-byte `I` as `L0 * 2^64 + L1`.

Test randomness. SP 800-208 Section 6.1 requires I, SEED and the randomizer C to come from an
approved random bit generator. Fixtures must be reproducible, so here they come from SHAKE256
of fixed labels; a signing device draws them from its RBG. For the gas-band fixtures the
script picks, among labelled candidates for C, ones that give few or many chain steps.

Fixtures:
  ratchet_w1, ratchet_w2, ratchet_w4   LMS_SHAKE_M24_H5 with LMOTS_SHAKE_N24_W1 / W2 / W4.
      Slot k is one LMS key pair (I_k, SEED_k). sig0: slot 0, leaf 0, next key slot 1.
      sig0_bump: slot 0, leaf 1 (a re-sign), next key slot 1. sig1: slot 1, leaf 0, next key
      slot 2. sig_lo / sig_hi: slot 0, leaves 2 and 3, C picked for few / many chain steps.
      ratchet_w1 also has sig_ground: slot 0, leaf 4, the C with the fewest chain steps among
      2^16 candidates (the signer-side grinding inversion).
  hss_w1   HSS L = 2: top LMS_SHAKE_M24_H10, bottom LMS_SHAKE_M24_H5, LMOTS_SHAKE_N24_W1 at
      both levels. switch: top leaf 3 signs bottom tree B3, B3 leaf 0 signs msg 0. normal: B3
      leaf 1. normal2: B3 leaf 4 (a gap). switch2: top leaf 5 signs B5, B5 leaf 2.

The script prints, per signature, the hash calls and SHAKE blocks a verifier runs, and the
hash calls a signer makes per transaction, including generating the next slot.
"""
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hss_ref import Counter, Hss, LmsParams, OtsParams, digits, hss_verify_bytes, u32  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "crates", "lms", "src", "fixtures")
N = 24
LMS_H5, LMS_H10 = 0x14, 0x15
OTS = {1: 0x0D, 2: 0x0E, 4: 0x0F}


def rbg(label, n):
    """The fixtures' stand-in for an approved RBG: SHAKE256 of a fixed label."""
    return hashlib.shake_256(b"lms fixture rbg " + label).digest(n)


def felt24(b):
    assert len(b) == 24
    l0, l1, l2 = struct.unpack("<3Q", b)
    return (l0 << 128) | (l1 << 64) | l2


def bytes24(f):
    return struct.pack("<3Q", f >> 128, (f >> 64) & (2**64 - 1), f & (2**64 - 1))


def felt16(b):
    assert len(b) == 16
    l0, l1 = struct.unpack("<2Q", b)
    return (l0 << 64) | l1


def bytes16(f):
    return struct.pack("<2Q", f >> 64, f & (2**64 - 1))


def tx_bytes(tx_hash):
    return tx_hash.to_bytes(32, "big")


def det(label, k):
    """A transaction hash below the Stark prime."""
    return int.from_bytes(hashlib.sha256(label + bytes([k])).digest(), "big") >> 8


def sig_felts(lms, s):
    return (
        [s["q"], lms.ots.typecode, felt24(s["C"])]
        + [felt24(v) for v in s["y"]]
        + [lms.typecode]
        + [felt24(v) for v in s["path"]]
    )


def chain_steps(hss, ots, ident, q, C, message):
    a = digits(hss.msg_rep(ident, q, C, message), ots)
    return sum(2**ots.w - 1 - x for x in a)


class Slot:
    def __init__(self, lms, label):
        self.lms = lms
        self.I = rbg(b"I " + label, 16)
        self.SEED = rbg(b"SEED " + label, N)
        self.hss = Hss("shake256", N)
        self.T = self.hss.lms_keygen(lms, self.I, self.SEED)
        self.root = self.T[1]

    def pub(self):
        return self.hss.lms_pub(self.lms, self.I, self.T)

    def sign(self, q, message, C):
        s = self.hss.lms_sign(self.lms, self.I, self.T, self.SEED, q, message, C=C)
        assert self.hss.lms_verify(self.lms, self.I, self.root, s, message)
        assert hss_verify_bytes(u32(1) + self.pub(), u32(0) + self.hss.lms_sig_bytes(self.lms, s), message)
        return s


def pick_c(slot, q, message, label, tries, lowest):
    best = None
    for k in range(tries):
        C = rbg(b"C %s %d" % (label, k), N)
        st = chain_steps(slot.hss, slot.lms.ots, slot.I, q, C, message)
        if best is None or (st < best[0] if lowest else st > best[0]):
            best = (st, C)
    return best[1]


def verifier_cost(lms, ident, s, message):
    c = Counter("shake256")
    h = Hss("shake256", N, c)
    h.lms_root_from_sig(lms, ident, s, message)
    return c.calls, c.compressions


def signer_cost(lms, with_next_slot):
    """Hash calls (and SHAKE blocks) a signer makes for one transaction: one LMS signature,
    plus generating a whole next slot when the ratchet needs one."""
    c = Counter("shake256")
    h = Hss("shake256", N, c)
    I, SEED = rbg(b"cost I", 16), rbg(b"cost SEED", N)
    if with_next_slot:
        T = h.lms_keygen(lms, I, SEED)
    else:
        T = Hss("shake256", N).lms_keygen(lms, I, SEED)
    h.lms_sign(lms, I, T, SEED, 0, b"\x00" * 80, C=rbg(b"cost C", N))
    return c.calls, c.compressions


def arr(xs):
    return "array![" + ", ".join(hex(x) for x in xs) + "]"


def write(name, header, items):
    lines = [f"//! {header}", "//! Generated by scripts/gen_lms_fixture.py; do not hand-edit.", ""]
    for fname, doc, value in items:
        lines.append(f"/// {doc}")
        if isinstance(value, list):
            lines.append(f"pub fn {fname}() -> Array<felt252> {{\n    {arr(value)}\n}}")
        else:
            lines.append(f"pub fn {fname}() -> felt252 {{\n    {hex(value)}\n}}")
        lines.append("")
    with open(os.path.join(OUT, name + ".cairo"), "w") as f:
        f.write("\n".join(lines))


def ratchet(w):
    ots = OtsParams(N, w, typecode=OTS[w])
    lms = LmsParams(5, ots, LMS_H5)
    slots = [Slot(lms, b"ratchet w%d slot %d" % (w, k)) for k in range(3)]
    m = [det(b"lms ratchet w%d" % w, k) for k in range(8)]

    def msg(k, nxt):
        return tx_bytes(m[k]) + slots[nxt].pub()

    def rsig(slot, q, k, nxt, C):
        s = slots[slot].sign(q, msg(k, nxt), C)
        return [felt16(slots[nxt].I), felt24(slots[nxt].root)] + sig_felts(lms, s), s

    out, stats = {}, {}
    plan = [
        ("sig0", 0, 0, 0, 1, rbg(b"C w%d sig0" % w, N)),
        ("sig0_bump", 0, 1, 1, 1, rbg(b"C w%d bump" % w, N)),
        ("sig1", 1, 0, 2, 2, rbg(b"C w%d sig1" % w, N)),
        ("sig_lo", 0, 2, 3, 1, pick_c(slots[0], 2, msg(3, 1), b"w%d lo" % w, 64, True)),
        ("sig_hi", 0, 3, 4, 1, pick_c(slots[0], 3, msg(4, 1), b"w%d hi" % w, 64, False)),
    ]
    if w == 1:
        plan.append(("sig_ground", 0, 4, 5, 1, pick_c(slots[0], 4, msg(5, 1), b"w1 ground", 2**16, True)))
    for name, slot, q, k, nxt, C in plan:
        felts, s = rsig(slot, q, k, nxt, C)
        out[name] = (felts, k)
        calls, blocks = verifier_cost(lms, slots[slot].I, s, msg(k, nxt))
        stats[name] = {
            "chain_steps": chain_steps(slots[slot].hss, ots, slots[slot].I, q, C, msg(k, nxt)),
            "verify_hash_calls": calls,
            "verify_shake_blocks": blocks,
            "felts": len(felts),
        }
    docs = {
        "sig0": "Slot 0, leaf 0, naming slot 1.",
        "sig0_bump": "Slot 0, leaf 1 (a re-sign for the same slot), naming slot 1.",
        "sig1": "Slot 1, leaf 0, naming slot 2.",
        "sig_lo": "Slot 0, leaf 2, naming slot 1; C picked for few chain steps.",
        "sig_hi": "Slot 0, leaf 3, naming slot 1; C picked for many chain steps.",
        "sig_ground": "Slot 0, leaf 4, naming slot 1; C ground over 2^16 candidates for the fewest chain steps.",
    }
    items = [
        ("ids", "The identifiers I of slots 0, 1 and 2.", [felt16(s.I) for s in slots]),
        ("roots", "The roots T[1] of slots 0, 1 and 2.", [felt24(s.root) for s in slots]),
        ("msgs", "Transaction hashes; signature k signs msgs()[index].", m),
    ]
    for name, (felts, k) in out.items():
        items.append((name, f"{docs[name]} Signs msgs()[{k}]. {stats[name]['chain_steps']} chain steps.", felts))
    write(
        f"ratchet_w{w}",
        f"Standard ratchet fixture: LMS_SHAKE_M24_H5 (0x14) with LMOTS_SHAKE_N24_W{w} ({OTS[w]:#04x}).",
        items,
    )
    sig_bytes = lms.sig_bytes
    return {
        "set": f"LMS_SHAKE_M24_H5 + LMOTS_SHAKE_N24_W{w}",
        "p": ots.p,
        "lms_sig_bytes": sig_bytes,
        "ratchet_sig_bytes": sig_bytes + 40,
        "signatures": stats,
        "signer_per_tx_calls_blocks": signer_cost(lms, True),
    }


def hss_w1():
    ots = OtsParams(N, 1, typecode=OTS[1])
    top_l = LmsParams(10, ots, LMS_H10)
    bot_l = LmsParams(5, ots, LMS_H5)
    top = Slot(top_l, b"hss top")
    b3 = Slot(bot_l, b"hss bottom 3")
    b5 = Slot(bot_l, b"hss bottom 5")
    m = [det(b"lms hss w1", k) for k in range(6)]
    stats = {}

    def bottom(tree, q, k):
        C = rbg(b"C hss %d %d" % (q, k), N)
        s = tree.sign(q, tx_bytes(m[k]), C)
        stats["bottom leaf %d msg %d chain_steps" % (q, k)] = chain_steps(tree.hss, ots, tree.I, q, C, tx_bytes(m[k]))
        return s

    def switch(tq, tree, q, k):
        Ct = rbg(b"C hss top %d" % tq, N)
        ts = top.sign(tq, tree.pub(), Ct)
        stats["top leaf %d chain_steps" % tq] = chain_steps(top.hss, ots, top.I, tq, Ct, tree.pub())
        bs = bottom(tree, q, k)
        full = u32(2) + top.pub()
        hsig = u32(1) + top.hss.lms_sig_bytes(top_l, ts) + tree.pub() + tree.hss.lms_sig_bytes(bot_l, bs)
        assert hss_verify_bytes(full, hsig, tx_bytes(m[k]))
        return [1] + sig_felts(top_l, ts) + [felt16(tree.I), felt24(tree.root)] + sig_felts(bot_l, bs)

    sw = switch(3, b3, 0, 0)
    nm = [0] + sig_felts(bot_l, bottom(b3, 1, 1))
    nm2 = [0] + sig_felts(bot_l, bottom(b3, 4, 2))
    sw2 = switch(5, b5, 2, 3)
    items = [
        ("top_id", "The top-level identifier I.", felt16(top.I)),
        ("top_root", "The top-level root T[1].", felt24(top.root)),
        ("child_ids", "The identifiers of bottom trees 3 and 5.", [felt16(b3.I), felt16(b5.I)]),
        ("child_roots", "The roots of bottom trees 3 and 5.", [felt24(b3.root), felt24(b5.root)]),
        ("msgs", "Transaction hashes.", m),
        ("switch", "Top leaf 3 signs bottom tree 3; its leaf 0 signs msgs()[0].", sw),
        ("normal", "Bottom tree 3, leaf 1, signs msgs()[1].", nm),
        ("normal2", "Bottom tree 3, leaf 4 (a gap), signs msgs()[2].", nm2),
        ("switch2", "Top leaf 5 signs bottom tree 5; its leaf 2 signs msgs()[3].", sw2),
    ]
    write(
        "hss_w1",
        "HSS L = 2 fixture: top LMS_SHAKE_M24_H10 (0x15), bottom LMS_SHAKE_M24_H5 (0x14), LMOTS_SHAKE_N24_W1 (0x0d).",
        items,
    )
    return {"chain_steps": stats, "felts_switch": len(sw), "felts_normal": len(nm), "normal_sig_bytes": bot_l.sig_bytes,
            "switch_sig_bytes": top_l.sig_bytes + 48 + bot_l.sig_bytes,
            "signer_normal_calls_blocks": signer_cost(bot_l, False)}


def main():
    # Felt transport round trip.
    for k in range(64):
        b = rbg(b"roundtrip %d" % k, 24)
        assert bytes24(felt24(b)) == b and bytes16(felt16(b[:16])) == b[:16]
    os.makedirs(OUT, exist_ok=True)
    report = {f"ratchet_w{w}": ratchet(w) for w in (1, 2, 4)}
    report["hss_w1"] = hss_w1()
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
