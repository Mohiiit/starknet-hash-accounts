# Signed Argent ratchet transfers

Each account signs three INVOKE v3 transactions with sequential nonces. Each transaction transfers one base unit of STRK to the same recipient with zero tip. Each measured block contains exactly one successful transaction. Declaration, deployment, funding, key generation and the rejected authorization controls happen outside the measurements.

## Repeat the campaign

Initialize the `benchmarks/argent` submodule. On Linux x86-64, install Node 22, Python 3.12, Docker, Scarb 2.10.1 for Argent, Scarb 2.18.0 and Starknet Foundry 0.59.0 for replay and the Sam verifier adapters. Set `SCARB210` and `SCARB218` to the respective executable paths and put Scarb 2.18.0 and the pinned Foundry tools on `PATH`. The [workflow](../../.github/workflows/efficiency.yml) records the installation steps.

```sh
npm ci --prefix benchmarks/argent/contracts/accounts-and-lattice/tools --ignore-scripts --no-audit --no-fund
python3 benchmarks/argent-ratchets/run.py --output results/argent-ratchets.json
```

The command builds the account and verifiers, starts a disposable node with the [pinned Madara image and launch settings](../argent/ci/live.py), signs and submits the transfers, checks the live receipts, then measures each signed validation in gas and step modes. On the ratchet accounts the replay restores the three public storage words from the parent block so that the verifier sees the correct key at each nonce. Signature length counts all felts in the signed invocation, including its Argent encoding.

## Measure a full-block proof

Build the pinned SNOS and STWO tools using the [Argent proof guide](../argent/reproduction/README.md). Use a Linux x86-64 prover with enough memory for the pinned CPU parameters. The reference prover had a 48 GiB memory limit and six CPU threads. Execute proofs serially and exclude compiler and setup time.

```sh
python3 benchmarks/argent-ratchets/run.py --output results/argent-ratchets.json \
  --generate-pie "$SNOS_SRC/target/release/generate-pie" --proving-src "$PROVING_SRC"
```

With separate node and prover workers, `proof_block.py capture` takes the chain ID, RPC URL, expected transaction hash, block height and SNOS binary. It emits a Cairo PIE, the signed transaction, receipt, trace, linked headers, OS public output and SNOS measurements. Move the resulting directory to the prover and use `proof_block.py prove --dir DIRECTORY --proving-src "$PROVING_SRC"`. This runs STWO with native verification, checks the exact bootloader program, roots, block hashes and OS public output, and captures the `prove_cairo` span. SNOS transaction steps include the transfer and fee. Raw account validation steps cover the Argent validation entrypoint. STWO time covers the whole one-transfer block.

A [WOTS+C transfer PIE](fixture/execution.zip) from the reference campaign permits a full-block proof rerun without a node or wallet. Copy the contents of [fixture](fixture/) to a fresh directory and execute the following command after building the pinned STWO binary. The capture records the expected PIE digest and transaction hash. The [original result](fixture/proof-metrics.json) records the reference prover, verification and timing.

```sh
cp -R benchmarks/argent-ratchets/fixture /tmp/ratchet-proof-example
python3 benchmarks/argent-ratchets/proof_block.py prove --dir /tmp/ratchet-proof-example --proving-src "$PROVING_SRC"
```

The fixture includes public execution of the ratchet account, its verifier and STRK. The [source notices](../argent/reproduction/licenses/) cover Argent, OpenZeppelin and the proof stack. The ratchet implementation comes from this repository.
