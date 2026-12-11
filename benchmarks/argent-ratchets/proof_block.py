"""Capture one signed transfer as a Cairo PIE, or prove that exact PIE on a CPU worker."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# The public Argent reproduction package pins the expected OS, bootloader and parameters.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "argent/reproduction"))
from fresh_block import os_output, rpc
from replay import CASE, check_binding, prove, require

TOKEN = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d"
TRANSFER = "0x83afd3f4caedc6eebf44246fe54e38c95e3179a5ec9ea81740eca5b482d12e"


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def capture(args):
    block = args.block
    rpc_url = args.rpc
    expected = args.transaction
    require(int(rpc(rpc_url, "chainId", []), 16) == int.from_bytes(args.chain.encode("ascii"), "big"), "wrong chain")
    old, new = [rpc(rpc_url, "getBlockWithTxHashes", [{"block_number": n}]) for n in (block - 1, block)]
    require(old["block_hash"] == new["parent_hash"] and new["starknet_version"] == "0.14.2", "wrong headers")
    require(new["transactions"] == [expected], "expected a one-transfer block")
    tx = rpc(rpc_url, "getTransactionByHash", [expected])
    receipt = rpc(rpc_url, "getTransactionReceipt", [expected])
    trace = rpc(rpc_url, "traceTransaction", [expected])
    call = tx["calldata"]
    require(tx["type"] == "INVOKE" and int(tx["version"], 16) == 3 and receipt["execution_status"] == "SUCCEEDED", "unsuccessful invoke")
    require(call == ["0x1", TOKEN, TRANSFER, "0x3", call[4], "0x1", "0x0"], "unexpected transfer")
    val = trace["validate_invocation"]
    require(val["result"] == [hex(int.from_bytes(b"VALID", "big"))], "account did not validate")
    out = args.dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    pie = out / "execution.zip"
    env = dict(os.environ, RAYON_NUM_THREADS="1", SNOS_MAX_PARALLEL_BLOCKS="1", TOKIO_WORKER_THREADS="2",
               RUST_LOG="info,cairo_vm=warn,rpc_client::state_reader=error,rpc_client::utils=error,starknet_os::hint_processor::os_logger=debug")
    with (out / "snos.log").open("w") as log:
        subprocess.run([args.generate_pie.resolve(), "--rpc-url", rpc_url, "--chain", args.chain, "--blocks", str(block),
                        "--layout", "all_cairo", "--output", pie], env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    words, program = os_output(pie)
    require(program == CASE["sha256"]["os_pie_program_sorted_python_json"], "wrong OS program")
    require(words[:6] == [int(old["new_root"], 16), int(new["new_root"], 16), block - 1, block,
                         int(old["block_hash"], 16), int(new["block_hash"], 16)], "wrong OS output")
    log = (out / "snos.log").read_text()
    spans = re.findall(r"Exiting Transaction: (\w+)\s+Hash: (0x\w+)\s+Steps: (\d+)", log)
    require(len(spans) == 1 and int(spans[0][1], 16) == int(expected, 16), "SNOS counted a different transaction")
    elapsed = re.search(r"SNOS processing timing summary for blocks .*?total_elapsed=([0-9.]+)s", log)
    require(elapsed is not None, "missing SNOS duration")
    statement = dict(block=block, pie_output=words, previous_root=old["new_root"], new_root=new["new_root"],
                     previous_block_hash=old["block_hash"], block_hash=new["block_hash"])
    metrics = dict(block=block, transaction=expected, snos_transaction_steps=int(spans[0][2]),
                   snos_seconds=float(elapsed[1]), validation_gas=val["execution_resources"]["l2_gas"],
                   signature_felts=len(tx["signature"]), receipt_l2_gas=receipt["execution_resources"]["l2_gas"],
                   pie_sha256=sha(pie), snos_binary_sha256=sha(args.generate_pie))
    write(out / "statement.json", statement)
    write(out / "capture.json", metrics)
    for name, data in (("transaction", tx), ("headers", [old, new]), ("receipt", receipt), ("trace", trace)):
        write(out / (name + ".json"), data)


def prove_capture(args):
    out = args.dir.resolve()
    pie = out / "execution.zip"
    stored = json.loads((out / "capture.json").read_text())
    require(sha(pie) == stored["pie_sha256"], "PIE digest mismatch")
    statement = dict(CASE, **json.loads((out / "statement.json").read_text()))
    dest = out / "proof"
    source = args.proving_src.resolve()
    prove(source, dest, pie, statement)  # runs STWO --verify and checks exact bootloader and OS public output
    log = (dest / "prover.log").read_text()
    pattern = r"^(\S+) .*?prove_cairo: stwo_cairo_prover::prover: (enter|close)\b"
    spans = re.findall(pattern, log, flags=re.MULTILINE)
    require([event for _, event in spans] == ["enter", "close"], "missing or ambiguous STWO proof span")
    start, end = [datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")) for ts, _ in spans]
    proof = dest / "proof.json"
    check_binding(json.loads(proof.read_text()), case=statement)
    write(out / "proof-metrics.json", dict(stored, proof_seconds=(end - start).total_seconds(), proof_verified=True,
          proof_sha256=sha(proof), proof_json_bytes=proof.stat().st_size,
          prover_binary_sha256=sha(source / "target/release/stwo-run-and-prove")))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(required=True)
    capture_cli = sub.add_parser("capture")
    capture_cli.add_argument("--rpc", required=True)
    capture_cli.add_argument("--chain", required=True)
    capture_cli.add_argument("--block", type=int, required=True)
    capture_cli.add_argument("--transaction", required=True)
    capture_cli.add_argument("--generate-pie", type=Path, required=True)
    capture_cli.add_argument("--dir", type=Path, required=True)
    capture_cli.set_defaults(run=capture)
    prove_cli = sub.add_parser("prove")
    prove_cli.add_argument("--dir", type=Path, required=True)
    prove_cli.add_argument("--proving-src", type=Path, required=True)
    prove_cli.set_defaults(run=prove_capture)
    args = ap.parse_args()
    args.run(args)
