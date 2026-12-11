#!/usr/bin/env python3
"""Generate single-use test keys for three isolated Argent transfers. Never fund these keys."""
import argparse
import json
from pathlib import Path
import secrets
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "pq-accounts/signers/ratchet-python"))
import gen_ground_fixture as ground
import ratchet_signer as wots


def public(scheme, master, slot):
    """Return the library's two public storage words for a numbered slot."""
    if scheme == "wots":
        ident, seed = wots.derive(master, 0, "isolated-argent-benchmark", 1)
        _, root = wots.slot_tree(ident, seed, slot)
        return [wots.felt(ident), (wots.felt(root) << 32) + slot]
    key = ground_slot(master, slot)
    return [ground.felt16(key.I), ground.felt24(key.root)]


def ground_slot(master, slot):
    ots = ground.OtsParams(ground.N, 1, typecode=ground.OTS[1])
    lms = ground.LmsParams(5, ots, ground.LMS_H5)
    return ground.Slot(lms, b"isolated-argent-ground" + master + slot.to_bytes(4, "big"))


def signature(scheme, master, slot, tx):
    if scheme == "wots":
        ident, seed = wots.derive(master, 0, "isolated-argent-benchmark", 1)
        return wots.ratchet_sign(ident, seed, slot, 0, tx)
    current, nxt = ground_slot(master, slot), ground_slot(master, slot + 1)
    c = secrets.token_bytes(ground.N)
    g, _, _ = ground.grind(current, 0, c, tx, nxt, lambda steps: steps <= 65)
    sig = current.sign(0, ground.message(tx, nxt, g), c)
    return [
        ground.felt16(nxt.I), ground.felt24(nxt.root), int.from_bytes(g, "little"),
        0, current.lms.ots.typecode, ground.felt24(c), *ground.y_felts(sig["y"]),
        current.lms.typecode, *(ground.felt24(node) for node in sig["path"]),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scheme", choices=["wots", "ground"])
    parser.add_argument("directory", type=Path)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("keygen")
    public_args = actions.add_parser("state")
    public_args.add_argument("slot", type=int, choices=range(4))
    sign = actions.add_parser("sign")
    sign.add_argument("slot", type=int, choices=range(3))
    sign.add_argument("tx_hash", type=lambda n: int(n, 0))
    sign.add_argument("current", nargs=2, type=lambda n: int(n, 0))
    args = parser.parse_args()
    master_path = args.directory / "private-master"
    if args.action == "keygen":
        # Exclusive creation keeps a rerun from resetting an account's one-time key ledger.
        with master_path.open("xb") as f:
            f.write(secrets.token_bytes(32))
        with sqlite3.connect(args.directory / "ledger.sqlite") as db:
            db.execute("CREATE TABLE spent (slot INTEGER PRIMARY KEY)")
    master = master_path.read_bytes()
    slot = getattr(args, "slot", 0)
    state = public(args.scheme, master, slot)
    if args.action == "sign":
        if state != args.current:
            raise ValueError("on-chain ratchet state differs from this signer's slot")
        # Commit the reservation before signing. A failed submission needs a fresh benchmark.
        with sqlite3.connect((args.directory / "ledger.sqlite").resolve().as_uri() + "?mode=rw", uri=True) as db:
            db.execute("INSERT INTO spent(slot) VALUES (?)", (slot,))
        result = signature(args.scheme, master, slot, args.tx_hash)
    elif args.action == "keygen" and args.scheme == "wots":
        result = [state[0], state[1] >> 32]
    else:
        result = state
    print(json.dumps([hex(x) for x in result]))


if __name__ == "__main__":
    import os
    os.umask(0o077)
    main()
