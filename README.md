# Hash-based signature accounts for Starknet (research fork)

This is a research fork of OpenZeppelin's [cairo-pq-verifiers](https://github.com/OpenZeppelin/cairo-pq-verifiers). It adds hash-based signature verifiers and accounts and measures them with the same paired harness that the upstream repo uses for Falcon-512. It is experimental and unaudited, and it is not a StarkWare or OpenZeppelin product. It was built through autoresearch with AI agents and checked by separate agent reviews. No cryptographer has reviewed it yet.

## Headline

If you are reviewing this, start with [PROTOCOL.md](PROTOCOL.md). It covers both accounts in about 20 minutes: the exact bytes, every check in order, why no key signs twice, and the claim, code and test map.

- **Poseidon key bank: 0.58M L2 gas to validate, 43 felts.** One-time WOTS+C keys in banks of 1,024 over Starknet's Poseidon. The transaction nonce picks the payment key, so a normal payment writes nothing. With its calldata a payment costs about 0.80M L2 gas, 4.7 times ECDSA. The indexed form of the same bank costs 4.7 times less than the BLAKE2s bank of the same shape. [POSEIDON_BANK.md](POSEIDON_BANK.md) also measures what happens when a device signs several messages with one key.
- **Ratchet account: 3.63M L2 gas to validate.** It is a stateful hash-based account (BLAKE2s, WOTS+C) with a 38-felt signature. That is 3.8 times less than the cheapest Falcon-512 account in this repo, and 6.6 times less than the [falcon.provably.fast](https://falcon.provably.fast) contest record for Falcon-512 with standard SHAKE (24,045,594, verify only).
- **Fully standard account: at most 22.26M.** The [ground ratchet](#the-ground-ratchet-fully-standard) uses only NIST SP 800-208 LMS parameter sets (SHAKE256/192), and its signatures are plain RFC 8554 signatures that the independent pyhsslms library verifies. Every signature the account accepts validates for at most 22,255,486 L2 gas, 7.4% below that contest record.
- **A deployable wallet.** [`pq-accounts`](pq-accounts) has the ratchet as a SNIP-6 account (`ratchet-blake2s`), with a stateful signer, the SLH-DSA backup key for restores, and an MCP server locked to it. On a local devnet an AI agent with only those tools deployed it, paid, rotated with the backup key and paid again.

## Results

All figures are L2 gas inside an account's `__validate__`, from `scripts/run_bench.py` and pinned in `efficiency_baseline.json`. The validation cap is 100,000,000 L2 gas. Felts are what the account receives on chain; bytes are each scheme's own wire encoding.

| Account | Validate L2 gas | Signature felts | Signature bytes | Public key | Basis |
|---|--:|--:|--:|--:|---|
| **Ratchet** (one WOTS+C key per transaction, next slot root held by the account) | **3,627,282** measured; 3,578,142 to 3,665,502 across signatures | 38 | 604 B | 2 felts | RFC 8554 / SP 800-208 layout, with BLAKE2s, n=16 and WOTS+C |
| HSS with the verified bottom key cached in the account | 3,594,232, plus 7,232,580 for the switch every 64 transactions | 41 | 636 B | 2 felts | same |
| **Ground ratchet** ([`ground.cairo`](crates/lms/src/ground.cairo): standard ratchet, signer-chosen message counter, 65-step cap) | **21,669,715** measured; at most 22,255,486 for any signature the account accepts | 213 | 5,004 B | 2 felts | NIST SP 800-208 parameter sets, unchanged |
| Standard ratchet ([`lms`](crates/lms): one LMS_SHAKE_M24_H5 key pair per slot, LMOTS_SHAKE_N24_W1) | 28,569,164 measured; 12.5M to 50.2M across all possible signatures, mean 30.8M | 211 | 4,996 B | 2 felts | NIST SP 800-208 parameter sets, unchanged |
| Falcon-512, Poseidon hash-to-point (upstream) | 13,615,909 | 60 | 666 B | 29 felts | FIPS 206 draft, hash-to-point swapped |
| Falcon-512, BLAKE2s hint (upstream) | 14,380,100 | 60 | 666 B | 29 felts | FIPS 206 draft, hash-to-point swapped |
| Falcon-512, BLAKE2s direct (upstream) | 24,525,310 | 31 | 666 B | 29 felts | FIPS 206 draft, hash-to-point swapped |
| Falcon-512, SHAKE-256 (upstream) | 51,733,728 | 60 | 666 B | 29 felts | FIPS 206 draft |
| SLH-DSA-128s, BLAKE2s | 31,827,204 | 491 | 7,856 B | 2 felts | FIPS 205 structure, hash swapped |
| SLH-DSA-128f, BLAKE2s | 85,844,848 | 1,068 | 17,088 B | 2 felts | FIPS 205 structure, hash swapped |
| SLH-DSA 128-24, BLAKE2s | 7,668,428 | 241 | 3,856 B | 2 felts | SP 800-230 draft parameters, hash swapped, at most 2^24 signatures per key |
| SLH-DSA 128-24, Poseidon | 2,551,550 | 241 | | 2 felts | SP 800-230 draft parameters, felt-native Poseidon, at most 2^24 signatures per key |
| SLH-DSA-SHA2-128s (FIPS 205 as published) | 1,894,066,225 | 491 | 7,856 B | 2 felts | FIPS 205 |

The standard SHA-2 SLH-DSA cannot fit under the cap. Almost all of its cost is the price of Starknet's `sha256_process_block` syscall.

How to read the ratchet and HSS rows:
- **They include a storage write.** The ratchet, ground ratchet and HSS figures include the one storage write their `validate` makes (the next root and slot, or HSS's leaf index). The Falcon and SLH-DSA accounts write nothing in `validate`. Each such write is also one more storage diff per transaction, which is paid in L1 data gas and is not in these figures.
- **The ratchet's cost depends on the signature.** It varies only with how many of the 32 chains the verifier completes with an odd number of steps. The measured fixture has 14. The band runs from 3,578,142 L2 gas (32 odd chains) to 3,665,502 (none). The band edges are derived from the measured cost of 2,730 L2 gas per odd chain; they are not measured signatures.
- **Felts and bytes differ.** On chain the ratchet signature is 38 felts, against 60 for Falcon-512 with a hint and 31 for Falcon-512 BLAKE2s direct, which sends no hint. The byte column compares wire encodings: the RFC 8554 encoding with typecodes plus the 16-byte next root for the ratchet, and the 666-byte Falcon-512 signature.

## The ratchet account

- **Keys.** Each transaction is signed with one WOTS+C one-time key: BLAKE2s truncated to 16 bytes, 32 four-bit chains, and a randomizer that the signer derives from its secret seed and grinds until the digit sum is 292.
- **Slots.** Keys come in slots of 8. The account stores the current slot and its root, and each accepted signature moves to the next slot. The 8 keys of a slot let the signer re-sign the same transaction (a fee bump, for example) without reusing a key. The signing device reads the current slot from the account and counts used keys per slot, not per nonce.
- **What is signed.** The signature covers the transaction hash together with the root of the next slot.
- **What the account checks.** `__validate__` checks the signature against the stored slot root and then stores the next root and slot. A key from an earlier slot is never accepted again. One identifier signs at most 2^28 − 1 transactions.
- **Epochs.** The top 32 bits of the identifier are an epoch, and a rotation must name a strictly higher one, so a key of an earlier epoch is never accepted again. The device derives each epoch's keys from its seed, the chain id, the account address and the epoch.
- **Backup key.** A stateless SLH-DSA-128s BLAKE2s key (31,914,244 L2 gas to validate) can sign only a transaction whose single call is the account's `rotate_ratchet`. Its `__validate__` retires the ratchet, and `rotate_ratchet` accepts only a retired ratchet, so the one-time keys cannot rotate the account. The backup is meant for restoring from a seed: a restored device has lost its state, so it rotates to the next epoch. Blockstream's SHRINCS uses the same split between a stateful daily key and a stateless fallback.
- **Revert behaviour.** On a local devnet, a storage write in `__validate__` was confirmed to persist when `__execute__` reverts. So a transaction that uses a nonce always moves the ratchet: to the next slot, or to the retired state for a backup transaction.

The state rules for a signing device and the one-time-key security argument, with its assumptions and limits, are in [crates/hss/README.md](crates/hss/README.md).

## The ground ratchet (fully standard)

The [`lms`](crates/lms) crate verifies LMS with the NIST SP 800-208 SHAKE256/192 parameter sets over Starknet's keccak syscall, with RFC 8554 byte strings and checksum unchanged. The ground ratchet ([`crates/lms/src/ground.cairo`](crates/lms/src/ground.cairo)) is its W1 ratchet (one LMS_SHAKE_M24_H5 + LMOTS_SHAKE_N24_W1 key pair per slot) with three changes outside the signature.

- **A message counter.** The signed message ends with 8 bytes `G` that the signer picks. A W1 verifier runs one chain step per zero bit of the message representative `Q` and of its checksum, so the signer tries `G = 0, 1, 2, ...` and signs once, with the one-time key, a message whose `Q` needs few steps. The randomizer `C` stays one random draw, which SP 800-208 §6.1 asks for. The grind hashes only public values, but it needs `C` first, so it runs inside the signing device.
- **A cap.** The account counts the chain steps before running any and rejects a signature above a cap set at deployment. So no signature, valid or not, costs more than the cap's price.
- **A lane-aligned layout.** The 4,800 bytes of chain values travel in the lane alignment of the hash the account computes over them, so a revealed chain end needs no shifting.

Gas is exactly linear in chain steps: 195,257 L2 gas per step plus 9,563,781. The cap trades signer work for gas. Tries are SHAKE calls; the time is pure Python with OpenSSL SHAKE on an M4 Pro laptop.

| Cap (chain steps) | Most L2 gas any signature costs | Mean tries | Mean time |
|--:|--:|--:|--:|
| 65 (as tested) | 22,255,486 | 916k | 1.25 s |
| 72 | 23,622,285 | 58k | 0.08 s |
| 74 | 24,012,799 | 16.8k | 0.02 s |
| 82 | 25,574,855 | 118 | instant |

The signature is 213 felts against Falcon's 60, which adds about 0.78M of calldata gas outside `validate`. Signer speeds on phones and hardware wallets have not been measured. A slower signer picks a higher cap.

## Tests and reference code

- **LMS/HSS reference.** `scripts/hss_ref.py` reproduces the RFC 8554 Appendix F test vectors byte for byte with SHA-256, and then swaps in BLAKE2s or SHAKE256/192.
- **Standard LMS checks.** `scripts/lms_vectors.py` runs RFC 9858 Appendix A and the NIST ACVP LMS samples (87 of 87). `scripts/lms_crosscheck.py` and `scripts/ground_crosscheck.py` check against pyhsslms 2.0.1 (`pip install pyhsslms==2.0.1`). The second rebuilds every ground-ratchet signature from the exact felts the account receives.
- **SLH-DSA reference.** The code in [reference/slh_dsa/](reference/slh_dsa/) passes the NIST ACVP SLH-DSA vectors for SHA2-128s and SHA2-128f, and the SP 800-230 SHA2-128-24 sigVer vectors. Run `fetch_acvp.sh` first; it downloads the two large vector files, which are not committed.
- **Cairo tests.** They cover genuine signatures and the rejection of changed signature fields, wrong messages, wrong keys, reused or out-of-slot keys, the WOTS+C digit-sum check, the ground ratchet's cap, misuse of the backup key (other calls, other targets, extra calls), rotation by the one-time keys, rotation to an old epoch or to values of 2^128 or more, and keys of an earlier epoch after a rotation. Run them with `make test`, the wallet contracts' tests with `snforge test` in `pq-accounts/contracts`, and the benchmarks with `python3 scripts/run_bench.py`.

## Not yet done

- **Standards.** BLAKE2s at n=16 and the WOTS+C encoding are outside SP 800-208, and the SLH-DSA BLAKE2s and Poseidon variants are outside FIPS 205. The ground ratchet's message counter is our reading of SP 800-208 §6.1. A cryptographer has to review all of them.
- **Accounts.** The BLAKE2s ratchet is a deployable SNIP-6 account in `pq-accounts`. The HSS and standard LMS contracts are benchmark accounts with no backup key, rotation or off-chain signature check.
- **Seeds.** SP 800-208 §8.1 does not allow exporting a stateful private key, so a seed backup sits outside it for any stateful scheme.
- **Device signing.** There is no hardware-wallet app, and no device signing times have been measured. The ratchet signer trusts the transaction hash its host computes.
- **Scope.** This work covers the signature check an account runs.

Credits: OpenZeppelin for the upstream repository and harness (MIT), RFC 8554, RFC 9858 and NIST SP 800-208 for LMS/HSS, Kudinov, Hülsing, Ronen and Yogev for SPHINCS+C/WOTS+C, Blockstream's SHRINCS for the stateful-plus-fallback design, R. Housley's pyhsslms for an independent LMS check, and nconsigny's SPHINCS- for an external SHA2-128-24 test vector.

---

# PQ verifiers for Starknet accounts

[![CI](https://img.shields.io/github/actions/workflow/status/OpenZeppelin/cairo-pq-verifiers/efficiency.yml?branch=main&label=CI)](https://github.com/OpenZeppelin/cairo-pq-verifiers/actions/workflows/efficiency.yml)

_Comparing candidate post-quantum signature verifiers for a Starknet account by their
verification cost._

> [!WARNING]
> **Experimental and unaudited.** This repository is intended for research and benchmarking. The verifiers and account contracts have not undergone an independent security audit. This software is provided on an “as is” and “as available” basis, without warranties or liability for any losses incurred through its use.

## Why

Starknet's STARK proofs are post-quantum. The ECDSA signatures that authorize account
transactions are not, and Shor's algorithm could forge them. Because Starknet accounts are
smart contracts (account abstraction), a post-quantum account can ship today by swapping the
check inside `__validate__`, provided that verification fits Starknet's validation limits.
This repo measures which schemes fit, and which is cheapest — and ships deployable
post-quantum accounts you can try today (see below).

## What we measure

For each scheme, the cost of verifying one signature, both alone and inside a real
`__validate__`: L2 gas, Cairo steps, signature and key size, contract class size, and where
the steps go.

Validation is capped at 1,000,000 steps and 100,000,000 L2 gas (blockifier v0.13.4;
both unchanged as of Starknet 0.14.3), so a verifier has to fit under both.

These are resource measurements — steps and builtins priced with the protocol gas table.
Transaction **fees** meter L2 gas differently for Sierra ≥ 1.7 classes and run between
about 1.7× and 2.7× these values, depending on the variant. The CLI prints live receipt
gas; the fee meter and devnet-measured receipts per scheme are documented in
[`pq-accounts/USAGE.md`](pq-accounts/USAGE.md#what-transactions-cost).

## Snapshot

Current efficiency of every measured entry, per crate (the values pinned in
[`efficiency_baseline.json`](efficiency_baseline.json); caps are 100,000,000 L2 gas and
1,000,000 steps):

| Crate | Measurement | L2 gas | Steps | % of gas cap |
|---|---|--:|--:|--:|
| [`ecdsa_stark`](crates/ecdsa_stark) | verify (classical control) | 30,855 | 152 | 0.03% |
| [`falcon_512`](crates/falcon_512) | verify, hint variant (BLAKE2s) | 12,809,640 | 104,854 | 12.8% |
| [`falcon_512`](crates/falcon_512) | verify, direct variant (BLAKE2s) | 23,005,760 | 205,781 | 23.0% |
| [`falcon_512`](crates/falcon_512) | verify, Poseidon variant (native) | 12,045,449 | 97,681 | 12.0% |
| [`falcon_512`](crates/falcon_512) | verify, SHAKE-256 variant (standard) | 50,163,668 | 312,892 | 50.2% |
| [`falcon_512`](crates/falcon_512) | verify, SHAKE-256 direct variant (standard) | 60,359,788 | 413,819 | 60.4% |
| [`bench_targets`](crates/bench_targets) | ECDSA-STARK account, inside `__validate__` | 160,795 | 1,437 | 0.16% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 hint account, inside `__validate__` | 14,380,100 | 119,124 | 14.4% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 direct account, inside `__validate__` | 24,525,310 | 219,565 | 24.5% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 Poseidon account, inside `__validate__` | 13,615,909 | 111,950 | 13.6% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 SHAKE-256 account, inside `__validate__` | 51,733,728 | 327,157 | 51.7% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 SHAKE-256 direct account, inside `__validate__` | 61,878,938 | 427,598 | 61.9% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | Ratchet account, `rotate_ratchet` call (execute phase of a backup transaction) | 278,870 | 2,716 | 0.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 8/8, normal, inside `validate` | 3,254,520 | 26,171 | 3.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 10/10, normal (second fixture), inside `validate` | 3,310,268 | 26,569 | 3.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 10/10, normal, inside `validate` | 3,310,268 | 26,569 | 3.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit, heights 10/6, normal (second fixture), inside `validate` | 3,583,312 | 26,415 | 3.6% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit, heights 10/6, normal, inside `validate` | 3,594,232 | 26,515 | 3.6% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | Ratchet account (WOTS+C, BLAKE2s), slot 0, inside `validate` | 3,627,282 | 26,709 | 3.6% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | Ratchet account, slot 1, inside `validate` | 3,632,742 | 26,759 | 3.6% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=2, heights 10/10, normal, inside `validate` | 3,857,106 | 30,380 | 3.9% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit z=2, heights 10/10, normal, inside `validate` | 3,963,874 | 29,281 | 4.0% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=4, heights 10/10, normal, inside `validate` | 4,329,782 | 31,566 | 4.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=4, heights 10/10, normal (second fixture), inside `validate` | 4,690,562 | 33,926 | 4.7% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 8/8, subtree switch, inside `validate` | 6,425,280 | 51,527 | 6.4% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 10/10, subtree switch, inside `validate` | 6,547,696 | 52,423 | 6.5% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit, heights 10/6, subtree switch, inside `validate` | 7,232,580 | 53,161 | 7.2% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=2, heights 10/10, subtree switch, inside `validate` | 7,668,756 | 60,107 | 7.7% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit z=2, heights 10/10, subtree switch, inside `validate` | 7,816,688 | 57,497 | 7.8% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=4, heights 10/10, subtree switch, inside `validate` | 9,280,984 | 66,887 | 9.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS account, backup-key rotation, inside `validate` | 31,866,244 | 209,199 | 31.9% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | Ratchet account, backup-key rotation, inside `validate` | 31,914,244 | 209,677 | 31.9% |
| [`lms`](crates/lms) | SHAKE256/192 over the keccak syscall, one block | 216,417 | 691 | 0.2% |
| [`lms`](crates/lms) | one `sha256_process_block` (comparison) | 850,475 | 1,956 | 0.9% |
| [`lms`](crates/lms) | two `sha256_process_block` calls (comparison) | 1,705,790 | 3,953 | 1.7% |
| [`lms`](crates/lms) | SHAKE256/192 over the keccak syscall, 36 blocks | 6,221,202 | 10,482 | 6.2% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W1, C ground (72 chain steps), inside `validate` | 25,278,715 | 74,647 | 25.3% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W1, 87 chain steps, inside `validate` | 28,262,920 | 81,217 | 28.3% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W1, 89 chain steps, inside `validate` | 28,660,814 | 82,093 | 28.7% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard HSS (SHAKE N24, W1, heights 10/5), normal (second fixture), inside `validate` | 28,828,851 | 82,225 | 28.8% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard HSS (SHAKE N24, W1, heights 10/5), normal, inside `validate` | 30,221,480 | 85,291 | 30.2% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W1, slot 1 (102 chain steps), inside `validate` | 31,247,125 | 87,787 | 31.2% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W2, 129 chain steps (second fixture), inside `validate` | 31,997,208 | 80,872 | 32.0% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W2, 129 chain steps, inside `validate` | 32,031,498 | 81,196 | 32.0% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W1, 117 chain steps, inside `validate` | 34,230,390 | 94,349 | 34.2% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W2, 177 chain steps, inside `validate` | 41,440,924 | 100,896 | 41.4% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard HSS (SHAKE N24, W1, heights 10/5), subtree switch, inside `validate` | 59,414,555 | 167,834 | 59.4% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard HSS (SHAKE N24, W1, heights 10/5), subtree switch (second fixture), inside `validate` | 62,400,140 | 174,416 | 62.4% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W4, 315 chain steps, inside `validate` | 66,190,734 | 147,035 | 66.2% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W4, 405 chain steps, inside `validate` | 83,757,814 | 183,259 | 83.8% |
| [`bench_targets`](crates/bench_targets) / [`lms`](crates/lms) | Standard ratchet, LMOTS_SHAKE_N24_W4, 435 chain steps, inside `validate` | 89,614,794 | 195,347 | 89.6% |
| [`ntt`](crates/ntt) | forward 512-point transform | 8,895,740 | 81,826 | 8.9% |
| [`ntt`](crates/ntt) | forward transform, unreduced output | 7,832,270 | 73,587 | 7.8% |
| [`ntt`](crates/ntt) | generated Falcon-512 transform, felt input | 2,137,010 | 15,635 | 2.1% |
| [`ntt`](crates/ntt) | generated Falcon-512 transform, `u16` input | 2,137,010 | 15,635 | 2.1% |
| [`ntt`](crates/ntt) | forward + inverse roundtrip | 22,725,980 | 211,044 | 22.7% |
| [`ml_dsa_44`](crates/ml_dsa_44) | verify | stub (not yet measured) | — | — |
| [`poseidon_wots`](crates/poseidon_wots) | Poseidon key bank, one payment key, bare verify | 411,061 | 2,872 | 0.4% |
| [`bench_targets`](crates/bench_targets) / [`poseidon_wots`](crates/poseidon_wots) | Poseidon key bank (PB4), nonce-tied, normal payment, inside `validate` | 575,201 | 4,444 | 0.6% |
| [`bench_targets`](crates/bench_targets) / [`poseidon_wots`](crates/poseidon_wots) | Poseidon key bank (PB4), nonce-tied, the bank's last key, inside `validate` | 575,771 | 4,442 | 0.6% |
| [`bench_targets`](crates/bench_targets) / [`poseidon_wots`](crates/poseidon_wots) | Poseidon key bank (PB4), bank switch, inside `validate` | 1,048,571 | 7,901 | 1.0% |
| [`bench_targets`](crates/bench_targets) / [`poseidon_wots`](crates/poseidon_wots) | Poseidon key bank (PB4), indexed, normal payment, inside `validate` | 673,721 | 5,472 | 0.7% |
| [`bench_targets`](crates/bench_targets) / [`poseidon_wots`](crates/poseidon_wots) | Poseidon key bank (PB3, 3-bit chains), nonce-tied, normal payment, inside `validate` | 722,018 | 6,142 | 0.7% |
| [`bench_targets`](crates/bench_targets) / [`poseidon_wots`](crates/poseidon_wots) | Poseidon key bank (PB3), bank switch, inside `validate` | 1,341,845 | 11,293 | 1.3% |

ECDSA-STARK is the classical scheme in use today, a cost reference rather than a PQ
candidate. Falcon-512 is the first PQ verifier measured, in five variants that share one
NTT-domain public key and a canonical 29-felt base-Q encoding. Packed coefficients are
validated and decoded directly to `u16`. The hint variants use two generated, fully unrolled
Falcon-512 forward transforms from the shared [`ntt`](crates/ntt) crate, followed by a fused
pointwise hint check and norm pass. The two direct variants (`falcon_512_direct`,
`falcon_512_shake_direct`) instead compute `INTT(NTT(s1) ∘ h_ntt)`, using the generated
forward transform and the generic inverse engine. They trade a more expensive inverse
transform for almost half the signature calldata (31 vs 60 felts) and no signer-supplied
hint. The variants otherwise differ only in the on-chain hash-to-point that binds the
message:

- **BLAKE2s** (hint and direct): a non-standard XOF swap via the `core::blake` builtin.
  Nearly the cheapest, but needs a matching signer.
- **Poseidon**: a native `hades_permutation` squeeze. Message-binding, the cheapest variant
  (marginally below BLAKE2s), and the most STARK-proving-friendly since it uses native field
  arithmetic. Also non-standard.
- **SHAKE-256**: the standard Falcon hash-to-point, interoperable with any compliant signer
  (e.g. falcon.py). The pure-Cairo Keccak-f[1600] (flat unrolled rounds, u128 lanes, lazy
  block squeezing) dominates this backend, so even the standards-compliant variant fits
  both validation caps. Its bare hint verifier uses about 4.2× the gas and 3.2× the steps
  of the native-Poseidon variant. A native
  `keccak_f1600` syscall ([SNIP-32](https://github.com/starknet-io/SNIPs)) would close the
  remaining gap. It comes in hint and direct forms; `falcon_512_shake_direct` carries no
  hint, mirroring a bare FIPS signature most closely, and is the most expensive of the five.

All five use genuine falcon.py-signed fixtures and fit the validation caps — the non-standard
variants with wide margin, and the SHAKE-256 accounts at 51.7–61.9% of the gas cap and
32.7–42.8% of the step cap.

All five derive the message point on-chain from `message_hash`, which binds the signature to
the message. At s2morrow commit `4eff9ab`, its packed Poseidon verifier measures 81,212 steps
with Scarb 2.15.1 and Starknet Foundry 0.55.0, versus 97,681 here with Scarb 2.18.0 and
Starknet Foundry 0.59.0. That comparison is directional, not protocol-equivalent:
[s2morrow](https://github.com/feltroidprime/s2morrow) uses a different Poseidon
absorb-and-extract construction, while this verifier preserves its existing 16-bit-word
rejection stream. The NTT and packing costs here are already comparable to or below
s2morrow's; the remaining gap is concentrated in hash-to-point and the fused verification
core. Each variant also has an account contract measured inside `__validate__`, where the
realistic cost sits just above bare verify (the verifier dominates; dispatch, the 29-slot key
read, and deserialization are small). The remaining PQ verifiers are stubs behind the same
interface.

## Try the accounts

[`pq-accounts/`](pq-accounts) holds deployable SNIP-6 account contracts for every measured
verifier, plus three ways to drive them: a CLI whose devnet quickstart declares, funds,
deploys, and transacts in one command; an MCP server exposing the same operations to LLM
clients; and a local wallet daemon that plugs the accounts into browser dapps (they appear
in Voyager's connect-wallet dialog and sign contract calls with Falcon). The walkthrough
is [`pq-accounts/USAGE.md`](pq-accounts/USAGE.md), including deploying to Sepolia.

## Report

`make report` regenerates these from the latest run:

```
results/report.html      # standalone HTML: sortable table, charts, profiler attribution
results/summary.md       # text summary
results/results.json     # raw data plus metadata
```

## Run

The toolchain is pinned in `.tool-versions` (Scarb 2.18.0, Starknet Foundry 0.59.0,
cairo-profiler 0.16.0, plus starknet-devnet 0.9.0 for the
[`pq-accounts`](pq-accounts/USAGE.md) walkthrough). Install it with
[asdf](https://asdf-vm.com) or [starkup](https://github.com/software-mansion/starkup).

```bash
make all        # measure, profile, then render the report
make test       # run the test suite
make check-eff  # efficiency ratchet: fail if any tracked cost regressed
make ratchet    # lock measured improvements into efficiency_baseline.json
```

Efficiency is a one-way ratchet: `efficiency_baseline.json` pins the cost of every
tracked benchmark pair (L2 gas and steps), CI fails any change that raises a number,
and improvements are committed via `make ratchet`.

## Schemes

| Crate | Scheme | Family | Standardization |
|---|---|---|---|
| [`ecdsa_stark`](crates/ecdsa_stark) | ECDSA-STARK | classical EC (control) | none |
| [`falcon_512`](crates/falcon_512) | Falcon-512 (FN-DSA); BLAKE2s hint+direct, SHAKE-256 hint+direct, Poseidon variants | lattice (NTRU) | draft, FIPS 206 (standard SHAKE-256; non-standard BLAKE2s / Poseidon) |
| [`ml_dsa_44`](crates/ml_dsa_44) | ML-DSA-44 (Dilithium) | lattice (module) | final, FIPS 204 |
| [`poseidon_wots`](crates/poseidon_wots) | Poseidon key bank: one-time WOTS+C keys in Merkle trees over Poseidon; nonce-tied and indexed accounts | hashing, stateful | not standardized |
| [`hss`](crates/hss) | LMS / HSS with BLAKE2s (n = 16) and WOTS+C; HSS and ratchet accounts | hashing, stateful | not standardized (SP 800-208 approves n = 24 / 32 with SHA-256 or SHAKE256 only) |

## Method

Every scheme implements the one interface in
[`crates/bench_interface`](crates/bench_interface); each cost is the measured test minus a
baseline test that builds the same inputs but omits the verify call. Bare verify covers the
function alone. The validate scenario deploys an account mock from
[`crates/bench_targets`](crates/bench_targets) and calls it, which adds dispatch,
signature deserialization, and a storage read. Numbers come from Starknet Foundry (gas,
steps, builtins), a release build (class size), and cairo-profiler (attribution by
function).

## Layout

```
crates/
  bench_interface/   # the common PqSignatureVerifier interface plus cap constants
  ecdsa_stark/       # one crate per scheme (see each crate's README)
  falcon_512/
  ml_dsa_44/
  poseidon_wots/
  ntt/               # generic NTT engine + generated Falcon-512 forward path
  bench_targets/     # one account contract per verifier, for the validate scenario
scripts/             # run_bench.py, profile.py, gen_report.py, check_efficiency.py
schemes.json         # the scheme registry
efficiency_baseline.json  # the efficiency ratchet (CI-enforced)
results/             # generated report plus committed snapshot
pq-accounts/         # deployable accounts + CLI, MCP server, browser wallet (USAGE.md)
```

Adding a scheme is documented in [`AGENTS.md`](AGENTS.md).

## References

- Falcon / FN-DSA: [spec](https://falcon-sign.info/falcon.pdf) ·
  [NIST PQC](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [ML-DSA / FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf) ·
  [SLH-DSA / FIPS 205](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf)
- Reference Falcon wallet on Starknet: [s2morrow](https://github.com/feltroidprime/s2morrow)
- Starknet [fees](https://docs.starknet.io/learn/protocol/fees) ·
  [accounts](https://docs.starknet.io/learn/protocol/accounts)

## License

MIT. See [LICENSE](LICENSE).
