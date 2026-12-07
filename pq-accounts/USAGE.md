# Deploying and transacting with the accounts

How to deploy the `pq-accounts` account contracts and send transactions through them,
from the CLI in [`cli/`](cli) or from an LLM through the MCP server. This guide is
devnet-first; for Sepolia, mainnet, and browser dapps like Voyager, see
[`SEPOLIA.md`](SEPOLIA.md).

> Keep this guide in sync with the code. Whenever the account contracts
> ([`contracts/`](contracts)), the CLI ([`cli/`](cli)), or a signer ([`signers/`](signers))
> change, re-check every command and layout reference here and update as needed.

Paths below are relative to this `pq-accounts/` directory.

## Quickstart (devnet)

One-time setup:

```bash
# Toolchain (pinned in ../.tool-versions): scarb + starknet-devnet, e.g. via asdf.
# Node >= 20, and Python 3.9+ for the Falcon signer.
git clone https://github.com/tprest/falcon.py /path/to/falcon.py
git -C /path/to/falcon.py checkout 5145a818c9512b4a443507d3375e75dae3076af6
python3 -m venv .venv
.venv/bin/pip install numpy pycryptodome beartype
(cd contracts && scarb build)
(cd cli && npm install && npm run build)
```

The signer's dependencies live in the local `.venv`; `PQ_PYTHON` (below) points the CLI,
the MCP server, and the wallet daemon at it — no global installs, no activation needed.
If pip fails with SSL errors, your default `python3` was built without OpenSSL (common
with old pyenv builds): recreate the venv from another interpreter, e.g.
`/opt/homebrew/bin/python3 -m venv .venv`.

Set up the environment (from `pq-accounts/`; the CLI and the MCP server read the same
`PQ_*` variables, and flags always override them):

```bash
export PQ_FALCON_PY=/path/to/falcon.py
export PQ_FALCON_KEY=$PWD/signers/falcon-python/demo-key.json   # INSECURE demo key, devnet only
export PQ_PYTHON=$PWD/.venv/bin/python3
alias pq-accounts="node $PWD/cli/dist/index.js"
```

Run a devnet in a second terminal, then the quickstart:

```bash
starknet-devnet --seed 0
```

```bash
pq-accounts quickstart --scheme falcon-512-shake
```

The quickstart declares the scheme's account class (paid by a devnet predeployed
account), derives the account address from the signer's public key, mints 1000 STRK to
it, deploys the account — the deployment signature is Falcon-verified on-chain — and
sends 1 STRK back to the funder. It prints the transaction hashes plus the L2 gas and
fee each on-chain step consumed. Any scheme key from the reference table below works.

Send further transactions from the deployed account:

```bash
pq-accounts execute --scheme falcon-512-shake --account 0xACCOUNT \
  --to 0xTARGET --entrypoint transfer --calldata 0xRECIPIENT 0x1 0x0
pq-accounts status --address 0xACCOUNT
```

To sign with your own key instead of the committed demo key
([`signers/falcon-python/demo-key.json`](signers/falcon-python/demo-key.json), whose
private material is public), generate one and re-point the variable:

```bash
"$PQ_PYTHON" signers/falcon-python/falcon_signer.py keygen \
  --falcon-py "$PQ_FALCON_PY" --key my-falcon-key.json
export PQ_FALCON_KEY=$PWD/my-falcon-key.json
```

`ecdsa-stark` needs no Python signer: export `PQ_PRIVATE_KEY=0x...` (or pass
`--private-key`) instead of the `PQ_FALCON_*` variables — the quickstart generates a
throwaway key by itself.

## From an LLM (MCP)

`cli/dist/mcp.js` is a stdio MCP server exposing the same operations as the CLI:
`list_schemes`, `account_status`, `declare`, `deploy_account`, `execute`, `sign_hash`,
`mint`, and `quickstart`. With a stateful default scheme (`PQ_SCHEME=ratchet-blake2s`)
the server is locked: see [the ratchet account](#stateful-ratchet-account-ratchet-blake2s).
Register it in any MCP client, e.g. Claude Code:

```bash
claude mcp add pq-accounts \
  -e PQ_FALCON_PY=/path/to/falcon.py \
  -e PQ_PYTHON=/absolute/path/to/pq-accounts/.venv/bin/python3 \
  -- node /absolute/path/to/pq-accounts/cli/dist/mcp.js
```

Then ask, for example:

- "Run the pq-accounts quickstart for falcon-512-shake and report the gas per step."
- "Deploy a falcon-512-poseidon account on my devnet."
- "Send 5 STRK from 0xACCOUNT to 0xRECIPIENT."
- "What is the status of account 0xACCOUNT?"

Configuration is environment-only:

| Variable | Meaning | Default |
|---|---|---|
| `PQ_RPC` | JSON-RPC endpoint (CLI `--rpc` default) | `http://127.0.0.1:5050/rpc` |
| `PQ_SCHEME` | default scheme key | `falcon-512-shake` |
| `PQ_FALCON_PY` | falcon.py checkout (required for Falcon schemes) | — |
| `PQ_FALCON_KEY` | Falcon key file | the committed demo key |
| `PQ_PRIVATE_KEY` | private key for `ecdsa-stark` | — |
| `PQ_FUNDER_ADDRESS` / `PQ_FUNDER_PRIVATE_KEY` | funded account for declarations | devnet predeployed account |
| `PQ_PYTHON` | python executable for the signer (the `.venv` one) | `python3` |
| `PQ_SIGNER_COMMAND` | external signer for schemes without a bundled signer (the SLH-DSA schemes) | — |
| `PQ_SIGNER_ARGS` | its arguments, as a JSON array of strings | `[]` |

The same variables configure the CLI (flags take precedence).

## Scheme reference

| Scheme key | Contract | Signature | Hash-to-point |
|---|---|---|---|
| `ecdsa-stark` | `EcdsaStarkAccount` | 2 felts (`[r, s]`) | — (classical control) |
| `falcon-512` | `Falcon512Account` | 60 felts (hint layout) | BLAKE2s |
| `falcon-512-direct` | `Falcon512DirectAccount` | 31 felts (`s1 \|\| salt`) | BLAKE2s |
| `falcon-512-shake` | `Falcon512ShakeAccount` | 60 felts (hint layout) | standard SHAKE-256 |
| `falcon-512-shake-direct` | `Falcon512ShakeDirectAccount` | 31 felts (`s1 \|\| salt`) | standard SHAKE-256 |
| `falcon-512-poseidon` | `Falcon512PoseidonAccount` | 60 felts (hint layout) | native Poseidon |
| `slh-dsa-blake2s-128s` | `SlhDsaBlake2s128sAccount` | 491 felts | SLH-DSA-128s with BLAKE2s (non-standard) |
| `slh-dsa-sha2-128s` | `SlhDsaSha2128sAccount` | 491 felts | SLH-DSA-SHA2-128s (over the validation gas cap) |
| `ratchet-blake2s` | `RatchetBlake2sAccount` | 38 felts (ratchet); 492 felts (backup or message) | stateful WOTS+C ratchet, BLAKE2s, n = 16 (non-standard); SLH-DSA-128s BLAKE2s backup |

All Falcon accounts store a 29-felt packed public key. One key file serves every Falcon
variant: the keypair is hash-to-point agnostic, and the signer selects the construction
from the scheme key in each request.

## Stateful ratchet account (`ratchet-blake2s`)

`RatchetBlake2sAccount` spends one WOTS+C one-time key per validated transaction (invoke,
declare and deploy-account alike) and names the next slot of 8 keys in each signature; the
ratchet and its wallet rules are described in
[`crates/hss/README.md`](../crates/hss/README.md). Its SLH-DSA-128s BLAKE2s backup key
signs two things only: a transaction whose single call is the account's own
`rotate_ratchet` (which moves the account to a higher epoch), and off-chain messages for
`is_valid_signature`, as `[3, SLH-DSA signature]` over
`poseidon('RATCHET_OFFCHAIN_MESSAGE_V1', chain_id, account, hash)`. A transaction hash is a
Poseidon digest whose first input is the transaction type, so a message signature cannot
pass as a transaction signature or the reverse.

It needs the stateful signer [`signers/ratchet-python/ratchet_signer.py`](signers/ratchet-python/ratchet_signer.py),
which keeps the per-slot key counter in a state file (one per account) and reads the slot
from the chain on every request. It talks only to a loopback RPC unless
`--allow-remote-rpc` is given.

```bash
S=(--scheme ratchet-blake2s --signer-command python3
   --signer-arg "$PWD/signers/ratchet-python/ratchet_signer.py"
   --signer-arg --state --signer-arg /path/to/ratchet-state.json
   --signer-arg --master-file --signer-arg /path/to/master.hex
   --signer-arg --label --signer-arg my-account)
pq-accounts quickstart "${S[@]}"
pq-accounts execute "${S[@]}" --account 0xACCOUNT --to 0xTOKEN --entrypoint transfer --calldata 0xTO 1000 0
pq-accounts ratchet-status "${S[@]}"
pq-accounts ratchet-rotate "${S[@]}" --account 0xACCOUNT
pq-accounts sign-message "${S[@]}" --account 0xACCOUNT --hash 0xMESSAGE_HASH
```

`--demo-master LABEL` replaces `--master-file` with a key derived from a public label, for
devnet demos only.

What differs from the stateless schemes:

- **Fee estimates are never signed.** A signed estimate would spend a one-time key, so the
  signer refuses query-version transactions. `execute` and `deploy-account` estimate with
  `SKIP_VALIDATE` (Starknet.js then sends no signature request) and add the validation
  the estimate skipped. When the node cannot estimate (starknet-devnet under Sierra gas
  tracking), they fall back to fixed resource bounds at twice the latest gas prices.
- **No raw hash signing.** `sign-hash` and the MCP `sign_hash` tool refuse this scheme, and
  the signer refuses the request itself. Off-chain messages use `sign-message`; the wallet
  daemon's `wallet_signTypedData` uses it too.
- **Locked MCP server.** With `PQ_SCHEME=ratchet-blake2s`, no tool takes a `scheme` or
  `rpc` argument (the endpoint is `PQ_RPC`), `sign_hash` is not registered, `execute`
  refuses calls to the account itself, and two tools are added: `ratchet_status` and
  `ratchet_rotate`.
- **Recovery is a rotation.** An empty or lost state file for a deployed account makes
  the signer refuse ratchet signatures until `ratchet-rotate` has moved the account to a
  higher epoch with the backup key. Each rotation's key includes 16 fresh random bytes
  kept in the state file, so another device with the same seed cannot sign in the new
  epoch. Rotate also when a slot is exhausted (8 signatures released at one slot and none
  landed) or the ratchet is retired (a backup transaction whose rotation reverted).
- **What the signer cannot check.** The signer trusts the transaction hash the CLI computes:
  it checks the calls it is shown, not that the hash commits to them, so a compromised
  host can obtain a signature on another transaction of the same account. It also cannot
  detect a state file rolled back from a copy, which would release a key twice; keep one
  live copy. Deleting a state file and deploying again with the same master and label
  gives a second account the same epoch-1 keys; use a new label for every account.

## What transactions cost

The repository's benchmark tables price measured VM resources (steps and builtins) with
the protocol gas table. Transaction **fees** use a separate meter: for Sierra >= 1.7
classes the receipt's L2 gas comes from the Sierra gas counter compiled into the class.
Both meters are real; the first compares verifier resources, while the second determines
what a transaction pays. `quickstart` prints the live deploy and invoke receipt gas and
fee for the class it just declared.

The table below was measured with `quickstart` against a local devnet on Starknet
0.14.3, one run per scheme, from the classes in the current tree. The demo invoke is a
single STRK transfer, and fee equals L2 gas times the network's L2 gas price.

| Account | Invoke L2 gas | Deploy L2 gas |
|---|--:|--:|
| `ecdsa-stark` | 1,207,040 | 1,097,360 |
| `falcon-512` (BLAKE2s) | 31,144,000 | 45,320,800 |
| `falcon-512-direct` | 41,755,520 | 55,892,320 |
| `falcon-512-poseidon` | 31,144,000 | 45,280,800 |
| `falcon-512-shake` (standard) | 140,024,000 | 152,160,800 |
| `falcon-512-shake-direct` (standard, no hint) | 139,875,520 | 136,492,320 |

About 1.1M gas of every transaction is fixed protocol overhead (the `ecdsa-stark` rows
are nearly all overhead). The SHAKE rows move between runs in steps of 7,760,000 gas —
one Keccak permutation more or fewer in the salt-dependent hash-to-point (observed
invoke range for `falcon-512-shake`: 124,504,000–140,024,000). The `quickstart` and MCP
tools print live values from each run's receipts.

## Public networks and browser dapps

To declare, deploy, and transact on Sepolia or mainnet — including driving an account
from a browser dapp like Voyager — see [`SEPOLIA.md`](SEPOLIA.md). It is the same CLI
with `PQ_RPC` pointed at a public endpoint and your own key.

## Handy checks

- Sign a hash in isolation (the exact `tx_info.signature` felts, no deploy needed):
  ```bash
  pq-accounts sign-hash --scheme falcon-512-shake --hash 0xABC
  ```
- List adapters (account contract names, expected felt counts):
  ```bash
  pq-accounts accounts
  ```

## Notes

- The signer key file holds private material as a pickle-in-JSON: local experimentation
  only, not a production wallet format.
- The CLI submits Starknet.js v10 v3 transactions and estimates fees with validation
  enabled — a skip-validate estimate would under-provision gas for these
  validation-heavy accounts.
- A custom external signer can replace the bundled one via `--signer-command` /
  `--signer-arg`; the JSON protocol is documented in [`cli/README.md`](cli/README.md).
- The benchmark accounts in `../crates/bench_targets` are measurement harnesses, not for
  on-chain interaction — these `pq-accounts` contracts are the deployable ones.
