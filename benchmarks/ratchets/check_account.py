#!/usr/bin/env python3
"""Check the ratchet authorization boundaries against the built classes and a signed live input."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
OFFLINE = HERE.parent / "argent/offline"


def test_source(replay, case):
    # Start with the same deployment, state, nonce and protocol caller used by the gas replay.
    header = replay.source(case).split("    let before =")[0]
    tx_hash = case["tx_hash"]
    sig = list(case["signature"])
    changed = sig.copy()
    changed[4] = hex(int(changed[4], 0) ^ 1)
    return header + f"""
    let before = snforge_std::load(a, selector!("ratchet_state"), 1);
    let id = snforge_std::load(a, selector!("ratchet_id"), 1);
    let result = starknet::syscalls::call_contract_syscall(a, selector!("is_valid_signature"),
        {replay.array([tx_hash, len(sig), *sig])}.span()).unwrap_syscall();
    assert(*result.at(0) == 'VALID', 'valid signature view');
    assert(snforge_std::load(a, selector!("ratchet_state"), 1) == before, 'view advanced ratchet');
    assert(snforge_std::load(a, selector!("ratchet_id"), 1) == id, 'view changed key id');
    start_cheat_signature(a, {replay.array(changed)}.span());
    assert(starknet::syscalls::call_contract_syscall(a, selector!("__validate__"), calls.span()).is_err(),
        'changed successor accepted');
    assert(snforge_std::load(a, selector!("ratchet_state"), 1) == before, 'bad sig consumed state');
    assert(snforge_std::load(a, selector!("ratchet_id"), 1) == id, 'bad sig changed key id');
    start_cheat_signature(a, {replay.array(sig)}.span());
    let accepted = starknet::syscalls::call_contract_syscall(a, selector!("__validate__"), calls.span()).unwrap_syscall();
    assert(*accepted.at(0) == 'VALID', 'valid transaction rejected');
    assert(snforge_std::load(a, selector!("ratchet_state"), 1) != before, 'ratchet did not advance');
    assert(starknet::syscalls::call_contract_syscall(a, selector!("__validate__"), calls.span()).is_err(),
        'spent key accepted');
}}
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("scheme", choices=["wots", "ground"])
    p.add_argument("artifacts", type=Path)
    p.add_argument("case", type=Path)
    args = p.parse_args()
    case = json.loads(args.case.read_text())
    spec = importlib.util.spec_from_file_location("argent_replay", OFFLINE / "replay.py")
    replay = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(replay)
    env = dict(os.environ, REAL_SCARB=shutil.which("scarb") or "scarb",
               REAL_USC=shutil.which("universal-sierra-compiler") or "universal-sierra-compiler",
               RAYON_NUM_THREADS="1", TOKIO_WORKER_THREADS="1")
    with tempfile.TemporaryDirectory() as tmp:
        lab = Path(tmp)
        shutil.copytree(OFFLINE / "template", lab, dirs_exist_ok=True)
        for sub in ["src", "inputs", "tests"]:
            (lab/sub).mkdir()
        for local, built in [("Account", "account"), ("Verifier", args.scheme)]:
            for suffix in ["contract_class.json", "compiled_contract_class.json"]:
                shutil.copyfile(args.artifacts/f"{built}.{suffix}", lab/"inputs"/f"{local}.{suffix}")
        (lab/"src/lib.cairo").write_text("\n".join(
            f"#[starknet::contract]\nmod {n} {{ #[storage] struct Storage {{}} }}" for n in ("Account", "Verifier")))
        (lab/"tests/check.cairo").write_text(test_source(replay, case))
        env.update(PROFILE_LAB=tmp, UNIVERSAL_SIERRA_COMPILER=str(lab/"bin/usc"),
                   PATH=str(lab/"bin")+os.pathsep+env["PATH"])
        subprocess.run(["snforge", "test", "archived_validation", "--max-n-steps", "150000000"], cwd=lab, env=env, check=True)


if __name__ == "__main__":
    main()
