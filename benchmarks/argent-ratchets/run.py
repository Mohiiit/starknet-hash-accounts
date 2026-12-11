"""Submit nine transfers to disposable Madara, replay their validation, optionally prove every block."""
import argparse
import datetime
import importlib.util
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ARGENT = HERE.parent / "argent"
RATCHETS = HERE.parent / "ratchets"
spec = importlib.util.spec_from_file_location("argent_live", ARGENT / "ci/live.py")
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)


def baseline(directory, env):
    template = live.prepare("argent", directory)
    live.submit("argent", directory, env)
    export_baseline_cases(directory, template["account_class"])


def export_baseline_cases(directory, account_class):
    state = live.read(directory / "work.json")
    cases = directory / "cases"
    cases.mkdir(exist_ok=True)
    for number, row in enumerate(state["rows"], 1):
        h = row["tx"]
        tx = live.rpc("getTransactionByHash", [h])
        val = live.rpc("traceTransaction", [h])["validate_invocation"]
        live.write(cases / f"{number}.json", dict(
            account_class=account_class, library_class=None, constructor=state["constructor"], sender=state["address"],
            tx_hash=h, signature=tx["signature"], nonce=tx["nonce"], calldata=tx["calldata"],
            initial_storage=[], gas=val["execution_resources"]["l2_gas"], steps=None, signed_invoke=tx))


def verify_transfer(case, index, env):
    h = case["tx_hash"]
    addr = case["sender"]
    tx = live.rpc("getTransactionByHash", [h])
    receipt = live.rpc("getTransactionReceipt", [h])
    block = receipt["block_number"]
    header = live.rpc("getBlockWithTxHashes", [{"block_number": block}])
    val = live.rpc("traceTransaction", [h])["validate_invocation"]
    expected = ["0x1", env["BENCH_STRK_ADDRESS"], "0x83afd3f4caedc6eebf44246fe54e38c95e3179a5ec9ea81740eca5b482d12e",
                "0x3", env.get("BENCH_RECIPIENT") or env["BENCH_FUNDER_ADDRESS"], "0x1", "0x0"]
    if (tx["type"] != "INVOKE" or int(tx["version"], 16) != 3 or int(tx["tip"], 16) != 0
        or int(tx["nonce"], 16) != index - 1 or int(case["nonce"], 0) != index - 1
        or tx["signature"] != case["signature"] or [int(x, 0) for x in case["calldata"]] != [int(x, 0) for x in expected]
        or int(tx["sender_address"], 16) != int(addr, 0) or int(val["class_hash"],16) != int(case["account_class"],0)
        or [int(x, 0) for x in tx["calldata"]] != [int(x, 0) for x in expected]
        or header["transactions"] != [h] or receipt["execution_status"] != "SUCCEEDED"
        or val["result"] != [hex(int.from_bytes(b"VALID","big"))] or val["execution_resources"]["l2_gas"] != case["gas"]):
        raise ValueError(f"Benchmark transfer or validation receipt mismatch at {h}")
    return block


def measure(label, directory, artifacts, env, proof_tools=None):
    paths = [directory / "cases" / f"{n}.json" for n in (1, 2, 3)]
    cmd = [sys.executable, ROOT / "scripts/replay_argent_validation.py", "--output", directory / "validation.json"]
    if label != "argent":
        verifier = {"wots-ratchet": "wots", "lms-ground": "ground"}[label]
        for flag, name in (("--account", "account"), ("--library", verifier)):
            cmd += [flag, artifacts / (name + ".contract_class.json"), artifacts / (name + ".compiled_contract_class.json")]
    subprocess.run([*cmd, *paths], check=True)
    rows = []
    for index, (path, validation) in enumerate(zip(paths, live.read(directory / "validation.json"), strict=True), 1):
        case = live.read(path)
        block = verify_transfer(case, index, env)
        h = case["tx_hash"]
        if (validation["transaction"] != h or validation["validation_gas"] != case["gas"]
            or validation["signature_felts"] != len(case["signature"])):
            raise ValueError("Replay results do not match the original transaction")
        row = dict(validation)
        row["tx_hash"] = row.pop("transaction")
        row["block"] = block
        row["account_class"] = case["account_class"]
        row["library_class"] = case["library_class"]
        if proof_tools:
            program = [sys.executable, HERE / "proof_block.py"]
            out = directory / "proofs" / str(index)
            chain = int(env["BENCH_CHAIN_ID_HEX"], 16)
            chain_name = chain.to_bytes((chain.bit_length() + 7)//8, "big").decode("ascii")
            subprocess.run([*program, "capture", "--rpc", env["BENCH_RPC_URL"], "--chain", chain_name, "--block", str(block),
                            "--transaction", h, "--generate-pie", proof_tools[0], "--dir", out], check=True)
            subprocess.run([*program, "prove", "--proving-src", proof_tools[1], "--dir", out], check=True)
            proof = live.read(out / "proof-metrics.json")
            if (proof.pop("transaction") != h or proof["signature_felts"] != row["signature_felts"]
                or proof["validation_gas"] != row["validation_gas"] or not proof["proof_verified"]):
                raise ValueError("Proof evidence mismatch")
            row.update(proof)
        rows.append(row)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--generate-pie", type=Path)
    ap.add_argument("--proving-src", type=Path)
    args = ap.parse_args()
    if bool(args.generate_pie) != bool(args.proving_src):
        ap.error("Full proof mode needs both --generate-pie and --proving-src")
    proof_tools = (args.generate_pie.resolve(), args.proving_src.resolve()) if args.generate_pie else None
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="argent-ratchets-") as tmp:
        work = Path(tmp)
        artifacts = work / "artifacts"
        subprocess.run([sys.executable, RATCHETS / "build.py", artifacts], check=True)
        container = "argent-ratchets-" + work.name.rsplit("-",1)[-1]
        try:
            env = live.start(container)
            baseline(work / "argent", env)
            schemes = {"argent": measure("argent", work / "argent", artifacts, env, proof_tools)}
            for label, verifier in (("wots-ratchet", "wots"), ("lms-ground", "ground")):
                directory = work / verifier
                subprocess.run(["node", RATCHETS / "transfer.mjs", verifier, directory, artifacts], env=env, check=True)
                subprocess.run([sys.executable, RATCHETS / "check_account.py", verifier, artifacts,
                                directory / "cases/1.json"], check=True)
                schemes[label] = measure(label, directory, artifacts, env, proof_tools)
            hashes = {r["tx_hash"] for rows in schemes.values() for r in rows}
            if len(hashes) != 9:
                raise ValueError("Expected nine distinct successful transfers")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            live.write(args.output, dict(measured_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                         image=live.IMAGE, revision=subprocess.check_output(
                                             ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                                         schemes=schemes))
        finally:
            subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
