#!/usr/bin/env python3
"""Generates the HSS account fixtures (crates/hss/src/fixtures/*.cairo) from hss_ref.py.

Each fixture is one two-level key with BLAKE2s, n = 16 (NON-STANDARD), and three genuine
signatures for the account's flow:

  switch   at global leaf g0 = B * 2^H_BOT + Q0: installs bottom tree B, signs MSG0
  normal   at g1 = g0 + 1:                      signs MSG1 under the cached bottom key
  normal2  at g2 = g0 + 4 (a gap):              signs MSG2

Felt encodings follow crates/hss/src/lms.cairo: a 16-byte value is the 128-bit integer
whose 32-bit limbs, most significant first, are its four little-endian words; the message
is the transaction hash as eight little-endian words, its 32-bit limbs most significant
first.

Usage: gen_hss_fixture.py [--check-only]
"""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hss_ref import Counter, Hss, LmsParams, OtsParams, u16, u32, u8  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "crates", "hss", "src", "fixtures")

N = 16


def lms_type(h):
    return 0xB2510000 | h


def ots_type(w, wotsc):
    return 0xB2520000 | (0x1000 if wotsc else 0) | w


# name -> (w, kind, S, z, h_top, h_bot)
SETS = {
    "lmots4_h10": (4, "lmots", 0, 0, 10, 10),
    "wotsc4_h10": (4, "wotsc", 255, 2, 10, 10),
    "wotsc2_h10": (2, "wotsc", 120, 0, 10, 10),
    "lmots2_h10": (2, "lmots", 0, 0, 10, 10),
    "wotsc4_h10_b6": (4, "wotsc", 300, 0, 10, 6),
    "wotsc2_h8": (2, "wotsc", 120, 0, 8, 8),
}


def felt(v16):
    words = struct.unpack("<4I", v16)
    x = 0
    for w in words:
        x = (x << 32) | w
    return x


def msg_bytes(tx_hash):
    limbs = [(tx_hash >> (32 * (7 - k))) & 0xFFFFFFFF for k in range(8)]
    return b"".join(struct.pack("<I", l) for l in limbs)


def det(tag, i):
    """A deterministic 251-bit test message."""
    import hashlib

    return int.from_bytes(hashlib.sha256(tag + bytes([i])).digest(), "big") >> 5


def build(name, w, kind, S, z, h_top, h_bot, B=3, Q0=5):
    ots = OtsParams(N, w, kind=kind, s=S, z=z, typecode=ots_type(w, kind == "wotsc"))
    top = LmsParams(h_top, ots, lms_type(h_top))
    bot = LmsParams(h_bot, ots, lms_type(h_bot))
    hss = Hss("blake2s", N)
    seed = bytes(range(32))
    I_top = bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
    T_top = hss.lms_keygen(top, I_top, seed)
    # Child key B: identifier and seed derived from the parent's (as RFC 8554 Appendix A).
    I_b = hss.H(I_top + u32(B) + u16(0xFFFC) + u8(0xFF) + seed)
    seed_b = hss.H(I_top + u32(B) + u16(0xFFFB) + u8(0xFF) + seed) + hss.H(
        I_top + u32(B) + u16(0xFFFA) + u8(0xFF) + seed
    )
    T_b = hss.lms_keygen(bot, I_b, seed_b)
    child_pub = hss.lms_pub(bot, I_b, T_b)
    assert len(child_pub) == 40
    top_sig = hss.lms_sign(top, I_top, T_top, seed, B, child_pub)
    assert hss.lms_verify(top, I_top, T_top[1], top_sig, child_pub)
    msgs = [det(name.encode(), i) for i in range(3)]
    qs = [Q0, Q0 + 1, Q0 + 4]
    grinds = []
    sigs = []
    for q, m in zip(qs, msgs):
        s = hss.lms_sign(bot, I_b, T_b, seed_b, q, msg_bytes(m))
        assert hss.lms_verify(bot, I_b, T_b[1], s, msg_bytes(m))
        grinds.append(getattr(hss, "last_grind", 1))
        sigs.append(s)
    g = [B * 2**h_bot + q for q in qs]

    # Unground signature (WOTS+C sets only): chains are correct for the digits of Q, but Q
    # breaks the encoding. For z = 0 the digit sum is not S; for z > 0 the kept digits sum
    # to S and a dropped digit is nonzero. Only the encoding check can reject it.
    from hss_ref import coef, digits as ots_digits_ref

    unground = None
    unground_msg = det(name.encode(), 9)
    if kind == "wotsc":
        qu = Q0 + 2
        ctr = 0
        while True:
            C = bytes(12) + struct.pack(">I", ctr)
            Q = hss.msg_rep(I_b, qu, C, msg_bytes(unground_msg))
            d = [coef(Q, i, w) for i in range(ots.u)]
            kept = sum(d[: ots.u - z])
            if z == 0 and kept != S:
                break
            if z > 0 and kept == S and any(d[ots.u - z :]):
                break
            ctr += 1
        y = [hss.chain(I_b, qu, i, hss.ots_secret(I_b, qu, i, seed_b), 0, d[i]) for i in range(ots.p)]
        us = {"q": qu, "C": C, "y": y, "path": hss.lms_path(bot, T_b, qu)}
        # Sanity: with the encoding check removed, the chain ends give the right root.
        chain_top = 2**w - 1
        zs = [hss.chain(I_b, qu, i, y[i], d[i], chain_top) for i in range(ots.p)]
        K = hss.H(I_b + u32(qu) + u16(0x8080) + b"".join(zs))
        r = 2**h_bot + qu
        node = hss.H(I_b + u32(r) + u16(0x8282) + K)
        for sib in us["path"]:
            node = hss.H(I_b + u32(r // 2) + u16(0x8383) + (sib + node if r % 2 else node + sib))
            r //= 2
        assert node == T_b[1]
        assert hss.lms_root_from_sig(bot, I_b, us, msg_bytes(unground_msg)) is None
        unground = [0, B * 2**h_bot + qu] + [felt(C)] + [felt(v) for v in y] + [felt(v) for v in us["path"]]
    odd_chains = []
    for q, m, s in zip(qs, msgs, sigs):
        Q = hss.msg_rep(I_b, q, s["C"], msg_bytes(m))
        a = ots_digits_ref(Q, ots)[: ots.p]
        odd_chains.append(sum(1 for x in a if (2**w - 1 - x) % 2 == 1))

    def lms_felts(s):
        return [felt(s["C"])] + [felt(v) for v in s["y"]] + [felt(v) for v in s["path"]]

    switch = [1, felt(I_b), felt(T_b[1])] + lms_felts(top_sig) + [g[0]] + lms_felts(sigs[0])
    normal = [0, g[1]] + lms_felts(sigs[1])
    normal2 = [0, g[2]] + lms_felts(sigs[2])
    return {
        "name": name,
        "top": [felt(I_top), felt(T_top[1])],
        "child": [felt(I_b), felt(T_b[1])],
        "msgs": msgs,
        "g": g,
        "switch": switch,
        "normal": normal,
        "normal2": normal2,
        "grind_tries": grinds,
        "bytes_normal_rfc": bot.sig_bytes,
        "bytes_top_rfc": top.sig_bytes,
        "pub_bytes": top.pub_bytes,
        "p": ots.p,
        "unground": unground,
        "unground_msg": unground_msg,
        "odd_chains": odd_chains,
    }


def emit(fx):
    def arr(xs):
        body = ", ".join(hex(x) for x in xs)
        return f"array![{body}]"

    name = fx["name"]
    lines = [
        f"//! HSS fixture `{name}` (BLAKE2s, n = 16, NON-STANDARD). Generated by",
        "//! scripts/gen_hss_fixture.py; do not hand-edit.",
        "",
        "/// The top key `[I, T[1]]`.",
        f"pub fn top_key() -> Array<felt252> {{\n    {arr(fx['top'])}\n}}",
        "",
        "/// The bottom key `[I_b, T_b[1]]` the switch signature installs.",
        f"pub fn child_key() -> Array<felt252> {{\n    {arr(fx['child'])}\n}}",
        "",
        "/// The global leaf indices of the switch, normal and normal2 signatures.",
        f"pub fn indices() -> Array<u64> {{\n    {arr(fx['g'])}\n}}",
        "",
        "/// The transaction hashes the switch, normal and normal2 signatures sign.",
        f"pub fn msgs() -> Array<felt252> {{\n    {arr(fx['msgs'])}\n}}",
    ]
    for k in ("switch", "normal", "normal2"):
        lines += ["", f"/// The `{k}` signature ({len(fx[k])} felts, tag first).",
                  f"pub fn {k}() -> Array<felt252> {{\n    {arr(fx[k])}\n}}"]
    if fx["unground"] is not None:
        lines += [
            "",
            "/// A normal signature whose chains are correct for the digits of its Q, but whose Q",
            "/// breaks the WOTS+C encoding (wrong digit sum, or a nonzero dropped digit).",
            f"pub fn unground() -> Array<felt252> {{\n    {arr(fx['unground'])}\n}}",
            "",
            "/// The transaction hash the unground signature signs.",
            f"pub fn unground_msg() -> felt252 {{\n    {hex(fx['unground_msg'])}\n}}",
        ]
    return "\n".join(lines) + "\n"


def main():
    os.makedirs(OUT, exist_ok=True)
    meta = {}
    for name, (w, kind, S, z, ht, hb) in SETS.items():
        fx = build(name, w, kind, S, z, ht, hb)
        with open(os.path.join(OUT, f"{name}.cairo"), "w") as f:
            f.write(emit(fx))
        meta[name] = {k: fx[k] for k in ("grind_tries", "bytes_normal_rfc", "bytes_top_rfc", "pub_bytes", "p", "odd_chains")}
        meta[name]["felts_switch"] = len(fx["switch"])
        meta[name]["felts_normal"] = len(fx["normal"])
        print(name, json.dumps(meta[name]))
    mods = "".join(f"pub mod {n};\n" for n in sorted(list(SETS) + ["ratchet"]))
    with open(os.path.join(ROOT, "crates", "hss", "src", "fixtures.cairo"), "w") as f:
        f.write(
            "//! Test fixtures: genuine HSS signatures for every parameter set, generated by\n"
            "//! `scripts/gen_hss_fixture.py` from the Python reference. Do not hand-edit.\n\n" + mods
        )


if __name__ == "__main__":
    main()
