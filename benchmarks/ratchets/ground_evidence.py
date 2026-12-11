#!/usr/bin/env python3
"""Verify an Argent ground LMS transfer with the byte-oriented reference and print its grind cost."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from gen_ground_fixture import steps_of, y_from_felts
from gen_lms_fixture import bytes16, bytes24
from hss_ref import D_MESG, hss_verify_bytes, u16, u32


def inspect(case):
    raw = [int(x, 0) for x in case["signature"]]
    if len(raw) != 217 or raw[:2] != [1, 5] or raw[3] != 213:
        raise ValueError("Unexpected Argent ground signature")
    next_id, next_root, counter, leaf, ots_type, c = raw[4:10]
    ys = b"".join(y_from_felts(raw[10:211]))
    lms_type = raw[211]
    if (lms_type, ots_type) != (0x14, 0x0D):
        raise ValueError("Unexpected LMS parameters")
    path = b"".join(map(bytes24, raw[212:]))
    typecodes = u32(lms_type) + u32(ots_type)
    # The transfer exporter records these storage words in owner, identifier, state order.
    owner, previous_id, previous_root = (int(value, 0) for _, value in case["initial_storage"])
    if owner != raw[2]:
        raise ValueError("Owner commitment differs")
    ident = bytes16(previous_id)
    public = typecodes + ident + bytes24(previous_root)
    successor = typecodes + bytes16(next_id) + bytes24(next_root)
    message = int(case["tx_hash"], 0).to_bytes(32, "little") + successor + counter.to_bytes(8, "little")
    signature = u32(leaf) + u32(ots_type) + bytes24(c) + ys + u32(lms_type) + path
    if not hss_verify_bytes(u32(1) + public, u32(0) + signature, message):
        raise ValueError("Byte-oriented LMS verification failed")
    q = hashlib.shake_256(ident + u32(leaf) + u16(D_MESG) + bytes24(c) + message).digest(24)
    steps = steps_of(q)
    if steps > 65:
        raise ValueError("Signature exceeds the 65-step cap")
    return {"tx_hash": case["tx_hash"], "chain_steps": steps, "candidates": counter + 1}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path, nargs="+")
    print(json.dumps([inspect(json.loads(p.read_text())) for p in parser.parse_args().cases], indent=2))
