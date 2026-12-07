# pqbench_hss

**Scheme:** LMS / HSS (RFC 8554 structure) with BLAKE2s truncated to n = 16 bytes and WOTS+C one-time keys, stateful hash-based, not standardized (NIST SP 800-208 approves LMS only with n = 24 or 32 and SHA-256 or SHAKE256).
**Status:** measured.

The crate verifies stateful hash-based signatures for a Starknet account. Every hash input is the RFC 8554 byte string; only the hash function differs from LMS_SHA256. Two one-time encodings share one verifier: the RFC 8554 checksum (LM-OTS) and WOTS+C, where the signer grinds the randomizer until the digits of the message representative sum to a fixed target (Kudinov, Hulsing, Ronen and Yogev, SPHINCS+C, ePrint 2022/778).

Two account designs use it ([`src/account.cairo`](src/account.cairo), [`src/ratchet.cairo`](src/ratchet.cairo)):

- **HSS with a cached bottom key.** A two-level key; the account stores the verified bottom-tree key and the lowest leaf index it still accepts. A normal signature is one LMS signature under the cached key; a switch signature also carries the top tree's signature on a new bottom key.
- **Ratchet.** The account stores the root of the current slot of 8 one-time keys; each signature spends one key and signs the root of the next slot, which the account then stores.

Both are deployed in [`pqbench_targets`](../bench_targets) with a stateless SLH-DSA-128s BLAKE2s backup key that can only rotate the stateful key.

Correctness: the Python reference [`scripts/hss_ref.py`](../../scripts/hss_ref.py) is validated against the RFC 8554 Appendix F test vectors (SHA-256, n = 32) and generates every fixture ([`scripts/gen_hss_fixture.py`](../../scripts/gen_hss_fixture.py), [`scripts/gen_ratchet_fixture.py`](../../scripts/gen_ratchet_fixture.py)). The Cairo rejection suite is in [`crates/bench_targets/tests`](../bench_targets/tests).

## Current efficiency

| Account | Measurement | L2 gas | Steps |
|---|---|--:|--:|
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
