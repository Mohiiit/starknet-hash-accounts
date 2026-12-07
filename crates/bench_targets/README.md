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
| `HssWotsc2H8Account` | normal signature, inside `validate` | 3,253,630 | 26,162 |
| `HssWotsc2H10Account` | normal signature (second fixture), inside `validate` | 3,309,378 | 26,560 |
| `HssWotsc2H10Account` | normal signature, inside `validate` | 3,309,378 | 26,560 |
| `HssWotsc4H10B6Account` | normal signature (second fixture), inside `validate` | 3,582,422 | 26,406 |
| `HssWotsc4H10B6Account` | normal signature, inside `validate` | 3,593,342 | 26,506 |
| `RatchetAccount` | ratchet transaction, slot 1, inside `validate` | 3,615,392 | 26,599 |
| `RatchetAccount` | ratchet transaction, slot 0, inside `validate` | 3,620,852 | 26,649 |
| `HssLmots2H10Account` | normal signature, inside `validate` | 3,856,216 | 30,371 |
| `HssWotsc4H10Account` | normal signature, inside `validate` | 3,962,984 | 29,272 |
| `HssLmots4H10Account` | normal signature, inside `validate` | 4,328,892 | 31,557 |
| `HssLmots4H10Account` | normal signature (second fixture), inside `validate` | 4,689,672 | 33,917 |
| `HssWotsc2H8Account` | subtree switch, inside `validate` | 6,423,990 | 51,514 |
| `HssWotsc2H10Account` | subtree switch, inside `validate` | 6,546,406 | 52,410 |
| `HssWotsc4H10B6Account` | subtree switch, inside `validate` | 7,231,290 | 53,148 |
| `HssLmots2H10Account` | subtree switch, inside `validate` | 7,667,466 | 60,094 |
| `HssWotsc4H10Account` | subtree switch, inside `validate` | 7,815,398 | 57,484 |
| `HssLmots4H10Account` | subtree switch, inside `validate` | 9,279,694 | 66,874 |
| `HssWotsc4H10Account` | backup-key rotation (SLH-DSA-128s BLAKE2s), inside `validate` | 40,358,406 | 293,764 |
| `RatchetAccount` | backup-key rotation (SLH-DSA-128s BLAKE2s), inside `validate` | 40,359,536 | 293,774 |
