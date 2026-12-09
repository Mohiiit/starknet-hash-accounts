# Poseidon key bank verifier

**Scheme:** Poseidon key bank (one-time WOTS+C keys in Merkle trees over Starknet's Poseidon), hash-based and stateful, not standardized.
**Status:** measured.

A key bank is a Merkle tree of 1,024 one-time WOTS+C keys. A payment uses one key and reveals that key's path to the bank's root. A top tree of the same keys signs each bank's root once, so the account's public key is just a 128-bit seed and the top root. Every hash is one permutation of Starknet's native Poseidon, using the felt-native tweakable hash of the Poseidon SLH-DSA backend ([`POSEIDON_CONSTRUCTION.md`](../../reference/slh_dsa/POSEIDON_CONSTRUCTION.md)). WOTS+C fixes the digit sum of the signed digest (the signer grinds a counter), so there are no checksum chains.

- Verification: [`src/bank.cairo`](src/bank.cairo). Parameter sets: [`src/params.cairo`](src/params.cairo). Generated chain walks and the 10-level climb: [`src/walk.cairo`](src/walk.cairo).
- The accounts (nonce-tied and indexed): [`crates/bench_targets/src/pbank.cairo`](../bench_targets/src/pbank.cairo).
- Reference signer and verifier: [`reference/poseidon_bank/pbank_ref.py`](../../reference/poseidon_bank/pbank_ref.py). Fixtures are built from full trees by [`scripts/gen_pbank_fixture.py`](../../scripts/gen_pbank_fixture.py).
- Construction, costs, the key-reuse forgery and open questions: [`POSEIDON_BANK.md`](../../POSEIDON_BANK.md).

`PoseidonWotsVerifier` checks one payment key of bank 0 with no state: `public_key = [seed, bank_root]`, `signature = [q, C, y[0..32], path[0..10]]`.

## Current efficiency

| Benchmark | L2 gas | Cairo steps |
|---|--:|--:|
| `poseidon_wots_verify`: one payment key, bare verify | 411,061 | 2,872 |
