# The protocol, for a reviewer

This page covers the two accounts in this repository that matter. For each one it states what the chain stores, what a transaction carries, which bytes get hashed, and every check, in the order the code runs them. It then explains why a one-time key never signs twice and why a forgery needs a hash break. Last come the open questions. Every claim links to the code and to the test that checks it. Reading it should take about 20 minutes.

The two accounts:

- **The BLAKE2s ratchet** ([`RatchetBlake2sAccount`](pq-accounts/contracts/src/accounts/ratchet_blake2s.cairo)). It is the cheap one: 3.63M L2 gas to validate and a 38-felt signature, and it is deployable. Its hash and one-time encoding are not standard.
- **The ground ratchet** ([`StdRatchetW1GroundAccount`](crates/bench_targets/src/lms_std.cairo)). It is the fully standard one, with NIST SP 800-208 LMS signatures. It costs at most 22.26M with a 213-felt signature, and it is a benchmark account.

## The idea they share

A one-time hash signature key is safe for exactly one message. A second message under the same key lets an attacker forge. So the whole design is about making sure no key signs twice.

1. The account stores the public key of the current **slot**, a small Merkle tree of one-time keys.
2. Every transaction is signed by one key of that slot. The signed message also contains the public key of the **next** slot.
3. The account checks the signature against the stored key, then overwrites the stored key with the next one.

```
storage: key(slot n) ── tx n, signed under slot n, names key(slot n+1) ──▶ storage: key(slot n+1)
```

After step 3, no key of slot `n` matches storage any more, so the account can never accept one again. The chain itself keeps the counter that a stateful scheme needs. The other keys in a slot exist only so that the device can re-sign the same transaction, for a fee bump for example, with a fresh key. The device must count which keys of the current slot it has released. Storage is written in `__validate__`, and a devnet test confirmed that this write stays even when `__execute__` reverts.

## 1. The BLAKE2s ratchet

**Storage.**
- `id`: the 16-byte identifier `I`. Its first 32-bit word is the epoch.
- `state`: the current slot's root (16 bytes) and the slot number, packed into one felt.
- The backup key: an SLH-DSA-128s BLAKE2s public key, 2 felts.

**Keys.** Every slot sits inside one virtual LMS tree of height 31 under `I`.
- Key `j` (0 to 7) of slot `n` is leaf `q = 8n + j`, which is tree node `2^31 + q`.
- The slot root is node `2^28 + n`, so a signature carries a 3-node path.
- Every hash uses an RFC 8554 byte string with a distinct `I || u32(q)` or node prefix. The hash is BLAKE2s-256 truncated to 16 bytes.

**One-time keys: WOTS+C.** A key has 32 chains of length 15 (4-bit digits).
- The message representative is `Q = H(I || u32(q) || u16(0x8181) || C || message)`.
- Its 32 digits must sum to exactly 292.
- The signer gets `C` by taking 12 bytes of `H(I || u32(q) || u16(0xFFFD) || u8(0xFF) || SEED || message)`, which come from its secret, and appending a 4-byte counter. It increments the counter until the digits sum to 292.
- The verifier completes every chain to the top: 480 − 292 = 188 hash steps, always.

**Transaction signature (38 felts):** `[next_root, j, C, y[0..32], path[0..3]]`. The signed message is the transaction hash followed by `next_root`.

**What `__validate__` checks, in order** ([`validate_ratchet`](crates/hss/src/ratchet.cairo), line 67):
1. The signature is exactly 38 felts.
2. The slot is below `2^28 − 1`, so the ratchet is neither used up nor retired.
3. `next_root` is a 16-byte value.
4. `j < 8`.
5. Every value decodes.
6. The recomputed slot root equals the stored root (line 100).
7. The account then stores `(next_root, slot + 1)`.

`__validate_declare__` and `__validate_deploy__` run the same check and the same write. So every transaction type that uses a nonce moves the slot.

**The backup key.**
- Its signature is `[2, SLH-DSA signature]`, 492 felts.
- `__validate__` accepts it only for a transaction whose single call is the account's own `rotate_ratchet` ([line 182](pq-accounts/contracts/src/accounts/ratchet_blake2s.cairo)).
- Validate then marks the ratchet retired (line 191).
- `rotate_ratchet` accepts only a retired ratchet (line 153), and the new epoch must be strictly higher ([`check_rotation`](crates/hss/src/ratchet.cairo), line 121). It installs `(I', root')` at slot 0.
- Off-chain messages use `[3, SLH-DSA signature]` over `poseidon('RATCHET_OFFCHAIN_MESSAGE_V1', chain_id, account, hash)`, only in `is_valid_signature`. So off-chain signing never spends a one-time key.

**Rules for the device that the account cannot check.**
- Read the slot from the chain.
- Keep one counter per slot, not per nonce, and save it before releasing a signature.
- Derive each epoch's keys from the seed, the chain id, the account and the epoch.
- After a restore from seed, never sign with the ratchet. Rotate with the backup key instead.

The full reasoning for these rules is in [crates/hss/README.md](crates/hss/README.md).

## 2. The ground ratchet (fully SP 800-208)

**Storage.** The current slot's LMS public key `(I, T[1])` and the chain-step cap, which is set at deployment.

**Keys.** Each slot is one complete LMS key pair: LMS_SHAKE_M24_H5 (typecode 0x14, 32 leaves) with LMOTS_SHAKE_N24_W1 (typecode 0x0D, 200 chains of length 1). Every slot has its own `I` and SEED. The hash is SHAKE256 with 24-byte outputs, computed with Starknet's keccak syscall.

**Signed message (88 bytes):**

```
LE32(tx_hash) || u32(0x14) || u32(0x0D) || I' (16) || T'[1] (24) || G (8)
```

This is the transaction hash, then the next slot's LMS public key in its RFC 8554 encoding, then `G`, 8 bytes that the signer picks.

**Hashes the account computes.** These are RFC 8554 byte strings, unchanged.

| Hash | Input | Bytes | SHAKE blocks |
|---|---|--:|--:|
| `Q` | `I ‖ u32(q) ‖ u16(0x8181) ‖ C ‖ message` | 134 | 1 |
| chain step `i` (only for digit 0) | `I ‖ u32(q) ‖ u16(i) ‖ u8(0) ‖ y[i]` | 47 | 1 |
| OTS public key `K` | `I ‖ u32(q) ‖ u16(0x8080) ‖ z[0] ‖ … ‖ z[199]` | 4,822 | 36 |
| leaf | `I ‖ u32(q + 32) ‖ u16(0x8282) ‖ K` | 46 | 1 |
| path node (5 of them) | `I ‖ u32(r) ‖ u16(0x8383) ‖ left ‖ right` | 70 | 1 |

**Transaction signature (213 felts):**

```
[I', T'[1], G, q, ots_type, C, h0, F[0..200], lms_type, path[0..5]]
```

The 4,800 bytes `Y = y[0] ‖ … ‖ y[199]` travel as `h0 = Y[0..2]` and `F[k] = Y[2 + 24k .. 26 + 24k]`, each read as a little-endian integer. That is the lane alignment of the `K` input, so a revealed chain end goes into the hash with no shifting. The mapping is one-to-one, and the account rejects a felt that is out of range.

**What `validate` checks, in order** ([`validate_ground`](crates/lms/src/ground.cairo), line 466, and `ground_root`, line 407):
1. The signature is exactly 213 felts.
2. `G < 2^64`, `q < 32`, `ots_type = 0x0D`, `C < 2^192`, `lms_type = 0x14`, `I' < 2^128` and `T'[1] < 2^192`.
3. The account computes `Q` and counts the chain steps: the zero bits of `Q` (192 bits) plus the zero bits of its checksum, which for W1 is that same zero count, as one byte. If the count is above the cap, it rejects with "too many chain steps" (line 434), before any chain runs.
4. `h0 < 2^16`, each `F[k] < 2^192`, and `F[199] < 2^176`.
5. The account goes through the 200 values. A digit of 1 means the value is already the chain end; a digit of 0 means one hash.
6. It computes `K`, the leaf and the 5 path nodes, and checks that the root equals the stored `T[1]` (line 497).
7. The account then stores `(I', T'[1])`.

**The counter `G`.**
- A W1 verifier hashes once per zero bit of `Q` and its checksum. So the signer tries `G = 0, 1, 2, …`, hashing only public values, and signs once, with the one-time key, the first message whose `Q` is under the cap.
- `C` stays one draw from the device's random bit generator, which SP 800-208 §6.1 asks for.
- The grind needs `C` before it starts, so it runs inside the signing device.
- At cap 65 it takes about 916,000 tries on average, about 1.25 s in pure Python on a laptop.

**Why this counts as standard.**
- The signature and its check are RFC 8554 Algorithms 4b and 6a for SP 800-208 parameter sets. pyhsslms, an independent library, verifies all 11 test signatures from the exact felts the account receives ([`scripts/ground_crosscheck.py`](scripts/ground_crosscheck.py)).
- The next key in the message, the counter and the cap are account rules that sit outside the signature. The standard leaves the message and key distribution to the application.

## Why no key signs twice

- **On chain.** The stored key changes on every accepted transaction. So a replayed signature, another key of a spent slot, or a key of an old epoch fails as "invalid signature", because it no longer matches storage.
- **On the device.** The per-slot counter, saved before a signature is released, keeps a fee bump from reusing a key. A restored device rotates instead of signing. The account cannot check this part.
- **When execute reverts.** The write happens in `__validate__`, so a transaction that uses a nonce always moves the state, even if its calls revert.

## Why a forgery needs a hash break

Both encodings force any forgery back onto the same `Q`. A forger who holds one signature on `Q` can only push chains forward, so they need a `Q'` whose every digit is at least the digit of `Q`.

- In WOTS+C both digit vectors sum to 292, so `Q' = Q`.
- In W1 the checksum works the same way. `Q'` cannot have more zero bits than `Q`, and the checksum condition stops it having fewer, so again `Q' = Q`.

So a forgery needs a second preimage of a fixed hash value under a prefix the forger cannot change: 2^128 work for the 16-byte BLAKE2s value, and 2^192 for the 24-byte SHAKE value. Grover's algorithm square-roots both. Grinding `C` or `G` does not change this, because the grind uses no secret and the forger still has to hit the one `Q` that was signed.

## Claim, code and test

| Claim | Where | Test |
|---|---|---|
| A replayed signature or a spent slot's key is rejected | ground: validate writes `(I', T'[1])` | `test_ground_rejects_replay`, `test_ground_rejects_spent_slot_leaf` |
| The cap is checked before any chain step | [`ground.cairo`](crates/lms/src/ground.cairo) line 434 | `test_ground_rejects_over_the_cap` (it costs 0.9M), `test_ground_rejects_one_below_the_cap`; deleting the check fails both |
| Over-cap signatures are still valid LMS | | `test_ground_over_the_cap_is_a_valid_signature` |
| Accepted signatures are plain SP 800-208 LMS | | `scripts/ground_crosscheck.py` (pyhsslms) |
| The next key and `G` cannot be swapped | they are in the signed message | `test_ground_rejects_changed_next_key`, `test_ground_rejects_changed_g` |
| Out-of-range felts are rejected | `value` and `validate_ground` | `test_ground_rejects_wide_g`, `_wide_h0`, `_wide_value`, `_wide_last_value` |
| Every validated transaction type moves the slot | `validate_transaction` | `test_validate_declare_runs_the_same_check_and_write`, `test_validate_deploy_spends_slot_zero` |
| A fee bump is fine; the slot is dead once one lands | | `test_resign_same_slot_with_next_key`, `test_resign_rejected_after_other_key_landed` |
| The backup key can only rotate | line 182 | `test_backup_rejects_other_call`, `_two_calls`, `_other_target` |
| A reverted rotation still kills the old slot | line 191 | `test_ratchet_rejects_old_slot_after_reverted_rotation` |
| One-time keys cannot rotate | line 153 | `test_ratchet_key_cannot_rotate`, `test_rotate_requires_retired_ratchet` |
| Old-epoch keys are dead after a rotation | `check_rotation` | `test_old_epoch_signature_rejected_after_rotation` |
| A message signature is not a transaction signature | domain digest and tag | `test_message_signature_is_not_a_transaction_signature` |

The `test_ground_*` tests are in `crates/bench_targets/tests/validate_lms_ground.cairo`. `test_ratchet_*` are in `crates/bench_targets/tests/validate_ratchet.cairo` and run on the benchmark `RatchetAccount`, which shares the ratchet logic. The rest are in `pq-accounts/contracts/tests/ratchet_account.cairo` and run on the deployable account.

## Questions we would most like a reviewer to answer

1. **WOTS+C with BLAKE2s truncated to 16 bytes.** Is it sound when RFC 8554 prefixes act as the tweak? No published proof covers this exact instantiation.
2. **The counter `G` under SP 800-208 §6.1.** Is it acceptable? Our reading is that §6.1 constrains how `C` is generated and leaves the message to the application.
3. **Key reuse.** Do the per-slot device counter and the write in validate close every reuse path, including fee bumps, a reverted rotation, and declare and deploy transactions?
4. **The 16-byte target.** Is a 128-bit second-preimage target, 2^64 under Grover, enough for an account that lives for years?

## Reproduce

```bash
make test                                    # all Cairo tests in the workspace
(cd pq-accounts/contracts && snforge test)   # the deployable account
python3 scripts/check_efficiency.py          # every gas figure against the pinned baseline
pip install pyhsslms==2.0.1 && python3 scripts/ground_crosscheck.py
```
