# pqbench_hss

**Scheme:** LMS / HSS (RFC 8554 structure) with BLAKE2s truncated to n = 16 bytes and WOTS+C one-time keys, stateful hash-based, not standardized (NIST SP 800-208 approves LMS only with n = 24 or 32 and SHA-256 or SHAKE256).
**Status:** measured.

The crate verifies stateful hash-based signatures for a Starknet account. Every hash input is the RFC 8554 byte string; only the hash function differs from LMS_SHA256. Two one-time encodings share one verifier: the RFC 8554 checksum (LM-OTS) and WOTS+C, where the signer grinds the randomizer until the digits of the message representative sum to a fixed target (Kudinov, Hülsing, Ronen and Yogev, SPHINCS+C, ePrint 2022/778).

Two account designs use it ([`src/account.cairo`](src/account.cairo), [`src/ratchet.cairo`](src/ratchet.cairo)):

- **HSS with a cached bottom key.** A two-level key; the account stores the verified bottom-tree key and the lowest leaf index it still accepts. A normal signature is one LMS signature under the cached key; a switch signature also carries the top tree's signature on a new bottom key.
- **Ratchet.** The account stores the identifier `I`, the current slot number and the root of the current slot of 8 one-time keys. Each signature spends one key and signs the root of the next slot, which the account then stores together with the slot number. The top 32 bits of `I` are an epoch; a rotation must name a strictly higher epoch. One identifier signs at most 2^28 − 1 transactions.

Both are deployed in [`pqbench_targets`](../bench_targets) with a stateless SLH-DSA-128s BLAKE2s backup key that can only rotate the stateful key. In the ratchet account, a backup signature retires the ratchet inside `validate`, and `rotate_ratchet` accepts only a retired ratchet, so only a backup-signed transaction can rotate. In the HSS accounts, `rotate_hss_key` needs only the account itself as caller, so a transaction signed with the HSS key can also rotate.

Correctness: the Python reference [`scripts/hss_ref.py`](../../scripts/hss_ref.py) is validated against the RFC 8554 Appendix F test vectors (SHA-256, n = 32) and generates every fixture ([`scripts/gen_hss_fixture.py`](../../scripts/gen_hss_fixture.py), [`scripts/gen_ratchet_fixture.py`](../../scripts/gen_ratchet_fixture.py)). The Cairo rejection suite is in [`crates/bench_targets/tests`](../bench_targets/tests).

## Current efficiency

| Account | Measurement | L2 gas | Steps |
|---|---|--:|--:|
| `RatchetAccount` | `rotate_ratchet` call (execute phase of a backup transaction) | 278,870 | 2,716 |
| `HssWotsc2H8Account` | normal signature, inside `validate` | 3,254,520 | 26,171 |
| `HssWotsc2H10Account` | normal signature (second fixture), inside `validate` | 3,310,268 | 26,569 |
| `HssWotsc2H10Account` | normal signature, inside `validate` | 3,310,268 | 26,569 |
| `HssWotsc4H10B6Account` | normal signature (second fixture), inside `validate` | 3,583,312 | 26,415 |
| `HssWotsc4H10B6Account` | normal signature, inside `validate` | 3,594,232 | 26,515 |
| `RatchetAccount` | ratchet transaction, slot 0, inside `validate` | 3,627,282 | 26,709 |
| `RatchetAccount` | ratchet transaction, slot 1, inside `validate` | 3,632,742 | 26,759 |
| `HssLmots2H10Account` | normal signature, inside `validate` | 3,857,106 | 30,380 |
| `HssWotsc4H10Account` | normal signature, inside `validate` | 3,963,874 | 29,281 |
| `HssLmots4H10Account` | normal signature, inside `validate` | 4,329,782 | 31,566 |
| `HssLmots4H10Account` | normal signature (second fixture), inside `validate` | 4,690,562 | 33,926 |
| `HssWotsc2H8Account` | subtree switch, inside `validate` | 6,425,280 | 51,527 |
| `HssWotsc2H10Account` | subtree switch, inside `validate` | 6,547,696 | 52,423 |
| `HssWotsc4H10B6Account` | subtree switch, inside `validate` | 7,232,580 | 53,161 |
| `HssLmots2H10Account` | subtree switch, inside `validate` | 7,668,756 | 60,107 |
| `HssWotsc4H10Account` | subtree switch, inside `validate` | 7,816,688 | 57,497 |
| `HssLmots4H10Account` | subtree switch, inside `validate` | 9,280,984 | 66,887 |
| `HssWotsc4H10Account` | backup-key rotation (SLH-DSA-128s BLAKE2s), inside `validate` | 31,866,244 | 209,199 |
| `RatchetAccount` | backup-key rotation (SLH-DSA-128s BLAKE2s, plus the retired-state write), inside `validate` | 31,914,244 | 209,677 |

Every ratchet transaction and HSS normal signature figure includes one storage write in `validate`: the ratchet's next root and slot, or the HSS account's `next_index`. An HSS switch writes three slots (`next_index` and the bottom key), and the ratchet's backup path writes the retired state. The HSS backup path, the ECDSA and Falcon accounts in [`pqbench_targets`](../bench_targets) write nothing in `validate`. `rotate_ratchet` is measured as its own call, in the execute phase of a backup transaction.

**The ratchet's gas band.** A ratchet signature always completes 188 chain steps (32 × 15 − 292), and the verifier runs them two at a time, so validate gas depends on a signature only through the number of chains with an odd number of steps. Each odd chain measures 2,730 L2 gas and 25 steps less. The slot 0 fixture has 14 odd chains (3,627,282) and the slot 1 fixture 12 (3,632,742); both give the same band: 3,578,142 L2 gas at 32 odd chains to 3,665,502 at none. The top of the band is derived from the measured slope, not measured on a signature. A fee estimate that skips signature validation should quote the top.

## Ratchet wallet rules

The account enforces the slot, the key index `j < 8`, the epoch order and the backup restriction. The rules below are for the signing device; the account cannot check them.

- **Keys per account, chain and epoch.** The device derives `I` and the RFC 8554 SEED of each epoch from its secret, the chain id, the account address and the epoch, with the epoch in the first word of `I` ([`scripts/gen_ratchet_fixture.py`](../../scripts/gen_ratchet_fixture.py) shows one derivation). The same keys on two chains or two accounts would sign two messages with one key.
- **A deployable signer.** [`pq-accounts/signers/ratchet-python`](../../pq-accounts/signers/ratchet-python/ratchet_signer.py) follows these rules for the deployable [`RatchetBlake2sAccount`](../../pq-accounts/contracts/src/accounts/ratchet_blake2s.cairo). Its epoch-1 key cannot depend on the account address, which is a hash of that key, so it derives from an account label instead and binds its state file to the one address it deploys; every rotated-in key also takes 16 fresh random bytes, so a second device with the same secret cannot sign in the new epoch.
- **Read the slot from the chain.** The current slot comes from the account's stored state (`ratchet_state`), never from the transaction nonce.
- **Count keys per slot, not per nonce.** The device keeps one counter per (epoch, slot), writes it to its own storage before it releases a signature, and uses key `j` = counter. A fee bump or a re-signed transaction for the same slot takes the next key and commits the same next root. After 8 keys at one slot, the device refuses to sign until one of them lands or the account is rotated.
- **Why per slot.** A nonce and a slot are different counters. Suppose the device signs slot `s` with key 0 for nonce `N`, and before that transaction lands, a backup transaction takes nonce `N`. A device that counted keys per nonce would start again at key 0 for nonce `N + 1`, still at slot `s`: a second message under one one-time key. In this account the backup transaction retires the ratchet in `validate`, so slot `s` accepts nothing more even if the rotation in its execute phase reverts (tested: `test_ratchet_rejects_old_slot_after_reverted_rotation`). Within one epoch, every transaction that uses a nonce therefore moves the slot by one. The per-slot counter keeps the device safe without relying on that property.
- **Every validated transaction type.** A full account must run the same check, and the same state write, for every transaction type it validates (invoke and declare). Otherwise a transaction could use a nonce without moving the slot.
- **Rotation.** The backup key signs a transaction whose single call is `rotate_ratchet(I', root')`, with the epoch of `I'` one above the stored epoch. Its `validate` retires the ratchet; its execute phase installs `(I', root')` at slot 0. If the rotation reverts (a wrong epoch, for example), the ratchet stays retired until another backup transaction lands.
- **Restore from seed.** A restored device does not know which keys of the pending slot the old device released. It must not sign with the ratchet key; it rotates to the next epoch with the backup key.

## One-time key security (WOTS+C)

This is a generic-attack estimate under stated assumptions. It is not a reduction proof, and no cryptographer has reviewed it.

**Assumptions.**
1. `H`, BLAKE2s-256 truncated to 16 bytes, behaves like an independent random function for each distinct prefix. Every input starts with `I || u32(q)` and then the chain index and step, the message tag, or the tree node number, so no two hashes of one key, of two keys, or of two slots share a prefix.
2. The SEED is secret and the device follows the wallet rules above, so each one-time key signs at most one message.

**The randomizer `C` comes from the secret seed.** The signer computes 12 bytes as `H(I || u32(q) || u16(0xFFFD) || u8(0xFF) || SEED || message)` and appends a 4-byte counter, which it increments until the 32 four-bit digits of `Q = H(I || u32(q) || u16(D_MESG) || C || message)` sum to the target (292 for the ratchet). No one without the SEED can compute `C` for a message before the signature is released. This is needed: if `C` came from a public counter, an attacker could search offline for two transactions `m` and `m'` that give the same `Q` under the same `C`, have the signer sign `m`, and reuse the signature for `m'`. That is a collision on a 128-bit value, about 2^64 hash evaluations.

**Forgery from one signature.** The verifier completes chain `i` from the revealed position `d_i` to 15. To forge on a new message, an attacker needs one of the following:
- A pair `(C', m')` whose digits `d'` satisfy `d'_i ≥ d_i` for every `i`, so that it can push every chain forward. Both digit vectors sum to the same target, so `d' = d`, which means `Q' = Q` on all 128 bits: a second preimage of a fixed 16-byte value under a prefix the attacker cannot change.
- A preimage of a revealed chain value, to step a chain backward.
- A second preimage of a one-time public key, a leaf or an interior node on the authentication path.

Each hash query tests one prefix against one target. Under assumption 1, an attacker making `t` hash queries succeeds with probability about `t / 2^128` per target it aims at, and a quantum attacker needs about 2^64 queries with Grover's algorithm. Two signatures under one key break this argument: the attacker learns every chain at `min(d¹_i, d²_i)` and can then sign any message whose digits stay above those minima.

**What is not proved.** Kudinov, Hülsing, Ronen and Yogev analyse WOTS+C in the tweakable hash framework of SPHINCS+, where the hash is modelled as a tweakable hash function with assumed security properties. The LMS proofs (Katz, in the random oracle model, and Fluhrer, with the compression function as the random oracle) cover RFC 8554's LM-OTS with its checksum. Neither proof has been carried over to this instantiation: RFC 8554 prefixes as the tweak, BLAKE2s-256 truncated to 16 bytes as the hash, and the WOTS+C encoding in place of the checksum. NIST approves 16-byte hashes in SLH-DSA-128 (FIPS 205) only with SHA-2 or SHAKE and a public seed in every hash input, and approves LMS (SP 800-208) only with n = 24 or 32.

**Sources.**
- D. McGrew, M. Curcio, S. Fluhrer, [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554), Leighton-Micali Hash-Based Signatures, 2019.
- J. Katz, Analysis of a Proposed Hash-Based Signature Standard, SSR 2016, LNCS 10074, pp. 261-273.
- S. Fluhrer, [Further Analysis of a Proposed Hash-Based Signature Standard](https://eprint.iacr.org/2017/553), ePrint 2017/553.
- M. Kudinov, A. Hülsing, E. Ronen, E. Yogev, [SPHINCS+C: Compressing SPHINCS+ With (Almost) No Cost](https://eprint.iacr.org/2022/778), ePrint 2022/778.
- D. J. Bernstein, A. Hülsing, S. Kölbl, R. Niederhagen, J. Rijneveld, P. Schwabe, [The SPHINCS+ Signature Framework](https://eprint.iacr.org/2019/1086), CCS 2019.
- NIST [FIPS 205](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf) (SLH-DSA) and [SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf) (stateful hash-based signatures).
