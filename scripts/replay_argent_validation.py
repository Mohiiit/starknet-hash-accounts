#!/usr/bin/env python3
"""Measure validation gas and steps for signed Argent transactions and supplied classes."""
import argparse
import importlib.util
import json
from itertools import groupby
from pathlib import Path
import re
import tempfile

OFFLINE = Path(__file__).resolve().parents[1] / "benchmarks/argent/offline"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", type=Path, nargs="+", help="Signed input JSON files in Argent replay format")
    parser.add_argument("--account", type=Path, nargs=2, metavar=("SIERRA", "CASM"),
                        help="Use these account artifacts for all inputs instead of the pinned class archive")
    parser.add_argument("--library", type=Path, nargs=2, metavar=("SIERRA", "CASM"),
                        help="Use these verifier artifacts instead of the pinned archive")
    parser.add_argument("--output", type=Path, help="Write per-transaction measurements as JSON")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("argent_replay", OFFLINE / "replay.py")
    if not spec.origin or not Path(spec.origin).is_file():
        parser.error("initialize the benchmarks/argent submodule")
    replay = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(replay)
    cases = [json.loads(path.read_text()) for path in args.fixtures]
    hashes = [int(case["tx_hash"], 0) for case in cases]
    if len(set(hashes)) != len(cases):
        parser.error("each input must have a distinct transaction hash")

    with tempfile.TemporaryDirectory(prefix="argent-classes-") as tmp:
        root = Path(tmp)
        (root / "template").symlink_to(OFFLINE / "template", target_is_directory=True)
        for kind, supplied in (("account_class", args.account), ("library_class", args.library)):
            ids = {case[kind] for case in cases if case[kind] is not None}
            if supplied and len(ids) != 1:
                parser.error(f"supplied artifacts must correspond to exactly one {kind}")
            for class_hash in ids:
                if not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", class_hash):
                    parser.error(f"invalid {kind} identifier")
                dest = root / "classes" / class_hash
                dest.mkdir(parents=True, exist_ok=True)
                names = ("contract_class.json", "compiled_contract_class.json")
                sources = supplied or [OFFLINE / "classes" / class_hash / name for name in names]
                for name, path in zip(names, sources):
                    (dest / name).symlink_to(path.resolve(strict=True))

        replay.ROOT = root
        metrics = []
        # Each Foundry build installs one account and its optional verifier library.
        for _, series in groupby(cases, key=lambda c: (c["account_class"], c["library_class"])):
            metrics.extend(replay.measure(list(series), ("sierra-gas", "cairo-steps")))
    rows = [dict(transaction=case["tx_hash"], validation_gas=m["sierra-gas"],
                 validation_steps=m["cairo-steps"], signature_felts=len(case["signature"]))
            for case, m in zip(cases, metrics, strict=True)]
    data = json.dumps(rows, indent=2) + "\n"
    if args.output:
        args.output.write_text(data)
    else:
        print(data, end="")


if __name__ == "__main__":
    main()
