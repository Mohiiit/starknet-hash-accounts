# Benchmark accounts

**Component:** the account harness for the in-`__validate__` scenario: one deployable
account contract per verifier.
**Status:** measured (ECDSA-STARK and the five Falcon-512 variants); other PQ verifiers'
accounts land as their schemes are implemented.

Unlike the verifier crates (one scheme each), this crate collects **one account contract
per verifier**, each in its own module. An account wraps its scheme the way a Starknet
account would: `validate()` reads the transaction hash and signature from the transaction
info, loads the stored public key, and runs the scheme's `verify`. Measuring a
deploy-and-call of it (minus a deploy-only baseline) captures the realistic validation
cost (dispatch, signature deserialization, and the key's storage read) on top of bare
verification, and building the contracts yields each scheme's contract-class size.

All accounts expose the same `IValidateBench` interface, defined at the crate root.

```
src/
  lib.cairo          # IValidateBench + one module per verifier account
  ecdsa_stark.cairo  # EcdsaStarkAccount (classical control)
  falcon_512.cairo   # Falcon512Account (hint) + Falcon512DirectAccount (direct)
                     #   + Falcon512ShakeAccount (SHAKE-256) + Falcon512PoseidonAccount
                     #   + Falcon512ShakeDirectAccount (SHAKE-256 direct)
  lms_std.cairo      # StdRatchetW1/W2/W4Account + StdHssW1Account (NIST SP 800-208
                     #   SHAKE256/192 LMS, verified by pqbench_lms)
```

## Current efficiency

One row per verifier account. The 100M-L2-gas / 1M-step validation cap is the deployability
threshold, and every account fits it: the BLAKE2s, direct, and Poseidon Falcon accounts with
wide margin, and the two SHAKE-256 accounts (hint and direct) — whose pure-Cairo SHAKE-256
hash-to-point dominates their cost — at 51.7–61.9% of the gas cap and 32.7–42.8% of the
step cap.

| Account | Measurement | L2 gas | Steps |
|---|---|--:|--:|
| `EcdsaStarkAccount` | inside `__validate__` | 160,795 | 1,437 |
| `Falcon512Account` (hint) | inside `__validate__` | 14,380,100 | 119,124 |
| `Falcon512DirectAccount` (direct) | inside `__validate__` | 24,525,310 | 219,565 |
| `Falcon512PoseidonAccount` (Poseidon) | inside `__validate__` | 13,615,909 | 111,950 |
| `Falcon512ShakeAccount` (SHAKE-256) | inside `__validate__` | 51,733,728 | 327,157 |
| `Falcon512ShakeDirectAccount` (SHAKE-256 direct) | inside `__validate__` | 61,878,938 | 427,598 |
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
| `RatchetAccount` | backup-key rotation (SLH-DSA-128s BLAKE2s), inside `validate` | 31,914,244 | 209,677 |
| `StdRatchetW1Account` | LMOTS_SHAKE_N24_W1 ratchet transaction, C ground, inside `validate` | 25,278,715 | 74,647 |
| `StdRatchetW1Account` | LMOTS_SHAKE_N24_W1 ratchet transaction, low-step fixture, inside `validate` | 28,262,920 | 81,217 |
| `StdRatchetW1Account` | LMOTS_SHAKE_N24_W1 ratchet transaction, inside `validate` | 28,660,814 | 82,093 |
| `StdHssW1Account` | HSS normal, second fixture, inside `validate` | 28,828,851 | 82,225 |
| `StdHssW1Account` | HSS normal, inside `validate` | 30,221,480 | 85,291 |
| `StdRatchetW1Account` | LMOTS_SHAKE_N24_W1 ratchet transaction, second fixture, inside `validate` | 31,247,125 | 87,787 |
| `StdRatchetW2Account` | LMOTS_SHAKE_N24_W2 ratchet transaction, low-step fixture, inside `validate` | 31,997,208 | 80,872 |
| `StdRatchetW2Account` | LMOTS_SHAKE_N24_W2 ratchet transaction, inside `validate` | 32,031,498 | 81,196 |
| `StdRatchetW1Account` | LMOTS_SHAKE_N24_W1 ratchet transaction, high-step fixture, inside `validate` | 34,230,390 | 94,349 |
| `StdRatchetW2Account` | LMOTS_SHAKE_N24_W2 ratchet transaction, high-step fixture, inside `validate` | 41,440,924 | 100,896 |
| `StdHssW1Account` | HSS switch, inside `validate` | 59,414,555 | 167,834 |
| `StdHssW1Account` | HSS switch, second fixture, inside `validate` | 62,400,140 | 174,416 |
| `StdRatchetW4Account` | LMOTS_SHAKE_N24_W4 ratchet transaction, low-step fixture, inside `validate` | 66,190,734 | 147,035 |
| `StdRatchetW4Account` | LMOTS_SHAKE_N24_W4 ratchet transaction, inside `validate` | 83,757,814 | 183,259 |
| `StdRatchetW4Account` | LMOTS_SHAKE_N24_W4 ratchet transaction, high-step fixture, inside `validate` | 89,614,794 | 195,347 |
