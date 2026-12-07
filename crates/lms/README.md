# pqbench_lms

**Scheme:** LMS / HSS (RFC 8554) with the NIST SP 800-208 SHAKE256/192 parameter sets, stateful hash-based, standardized (NIST SP 800-208; the sets are also in RFC 9858).
**Status:** measured.

The crate verifies standard LMS signatures for a Starknet account. Every hash is SHAKE256 with a 24-byte output of the RFC 8554 byte string, and the one-time signatures use the RFC 8554 checksum, so the verifier accepts exactly the signatures any SP 800-208 implementation produces for these sets:

| Set | Typecode | Used by |
|---|---|---|
| LMOTS_SHAKE_N24_W1 / W2 / W4 | 0x0D / 0x0E / 0x0F | ratchet accounts (W1, W2, W4); HSS account (W1) |
| LMS_SHAKE_M24_H5 | 0x14 | every ratchet slot; HSS bottom trees |
| LMS_SHAKE_M24_H10 | 0x15 | HSS top tree |

SHAKE256 runs over the Starknet keccak syscall ([`src/shake.cairo`](src/shake.cairo)): the syscall absorbs whole 136-byte blocks that the caller has padded, so padding with SHAKE's `0x1F ... 0x80` gives SHAKE256, and its first three lanes are the 24-byte output.

Two account designs use it, both deployed in [`pqbench_targets`](../bench_targets) ([`src/lms_std.cairo`](../bench_targets/src/lms_std.cairo)):

- **Ratchet** ([`src/ratchet.cairo`](src/ratchet.cairo)). The account stores one LMS public key `(I, T[1])`, the current slot. Each transaction is one standard LMS signature by the slot on `tx_hash || next LMS public key`; the account checks it and stores the next key. A slot is a complete LMS_SHAKE_M24_H5 key pair, so up to 32 re-signs of one transaction slot are possible.
- **HSS with a cached bottom key** ([`src/hss.cairo`](src/hss.cairo)). A two-level HSS key (top H10, bottom H5). A switch carries the full HSS signature (`Nspk = 1`); the account caches the verified bottom key, so a normal transaction carries one bottom LMS signature.

The signature travels as felts, one RFC 8554 field per felt ([`src/lms.cairo`](src/lms.cairo) documents the mapping): `[q, ots_type, C, y[0..p], lms_type, path[0..h]]`. The account checks both typecodes, the leaf range and every value range, so the byte string it hashes is exactly the RFC 8554 signature.

Correctness:

- The Python reference [`scripts/hss_ref.py`](../../scripts/hss_ref.py) passes every published LMS test vector it can reach ([`scripts/lms_vectors.py`](../../scripts/lms_vectors.py)): RFC 8554 Appendix F; RFC 9858 Appendix A, including the SHAKE256/192 case (LMS_SHAKE_M24_H5 with LMOTS_SHAKE_N24_W8) with key regeneration from SEED; and the NIST ACVP LMS samples (SHA-256/192, W1 and W2, H5 and H10). No published vector covers LMOTS_SHAKE_N24_W1, W2 or W4.
- For those sets, [`scripts/lms_crosscheck.py`](../../scripts/lms_crosscheck.py) checks the reference against an independent implementation, [pyhsslms](https://github.com/russhousley/pyhsslms) 2.0.1, in both directions: the same public keys from the same SEED and `I`, each side's signatures accepted by the other, and HSS signatures from pyhsslms accepted.
- The reference generates every fixture ([`scripts/gen_lms_fixture.py`](../../scripts/gen_lms_fixture.py)). The SHAKE256 known-answer tests are in [`src/shake.cairo`](src/shake.cairo); the account tests and rejection suite are in [`crates/bench_targets/tests/validate_lms_std.cairo`](../bench_targets/tests/validate_lms_std.cairo).

## Current efficiency

| Entry | Measurement | L2 gas | Steps |
|---|---|--:|--:|
| `shake192_1block` | SHAKE256/192 of a one-block input | 216,417 | 691 |
| `shake192_36block` | SHAKE256/192 of a 36-block input | 6,221,202 | 10,482 |
| `sha256_1block` | one `sha256_process_block` (for comparison) | 850,475 | 1,956 |
| `sha256_2block` | two `sha256_process_block` calls | 1,705,790 | 3,953 |
| `validate_std_ratchet_w1_ground` | ratchet W1, C ground for 72 chain steps, inside `validate` | 25,278,715 | 74,647 |
| `validate_std_ratchet_w1_lo` | ratchet W1, 87 chain steps | 28,262,920 | 81,217 |
| `validate_std_ratchet_w1` | ratchet W1, 89 chain steps | 28,660,814 | 82,093 |
| `validate_std_ratchet_w1_second` | ratchet W1, slot 1, 102 chain steps | 31,247,125 | 87,787 |
| `validate_std_ratchet_w1_hi` | ratchet W1, 117 chain steps | 34,230,390 | 94,349 |
| `validate_std_ratchet_w2_lo` | ratchet W2, 129 chain steps | 31,997,208 | 80,872 |
| `validate_std_ratchet_w2` | ratchet W2, 129 chain steps | 32,031,498 | 81,196 |
| `validate_std_ratchet_w2_hi` | ratchet W2, 177 chain steps | 41,440,924 | 100,896 |
| `validate_std_ratchet_w4_lo` | ratchet W4, 315 chain steps | 66,190,734 | 147,035 |
| `validate_std_ratchet_w4` | ratchet W4, 405 chain steps | 83,757,814 | 183,259 |
| `validate_std_ratchet_w4_hi` | ratchet W4, 435 chain steps | 89,614,794 | 195,347 |
| `validate_std_hss_w1_normal_second` | HSS normal, 90 chain steps | 28,828,851 | 82,225 |
| `validate_std_hss_w1_normal` | HSS normal, 97 chain steps | 30,221,480 | 85,291 |
| `validate_std_hss_w1_switch` | HSS switch, 94 + 90 chain steps | 59,414,555 | 167,834 |
| `validate_std_hss_w1_switch_second` | HSS switch, 96 + 103 chain steps | 62,400,140 | 174,416 |

Every ratchet figure includes two storage writes (the next `I` and `T[1]`); every HSS normal figure one (`next_index`), and a switch three.

**Gas band.** Validate gas is linear in the number of chain steps, one SHAKE block each. For the W1 ratchet the measured slope is 198,916 L2 gas per step and the intercept 10,957,257. A W1 signature needs between 8 and 198 chain steps whatever the message, so every possible W1 ratchet signature costs between 12.5M and 50.3M; the mean over random `Q` is 100.0 steps (30.8M), and fewer than one signature in 2^40 needs more than 150 steps (40.8M). The top of the band is derived from the measured slope, not measured on a signature. For W2 the band reaches 65.6M at 300 steps (mean 36.7M). [`scripts/lms_cost_model.py`](../../scripts/lms_cost_model.py) gives the block counts for every SP 800-208 n = 24 set.

## Sources

- D. McGrew, M. Curcio, S. Fluhrer, [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554), Leighton-Micali Hash-Based Signatures, 2019.
- S. Fluhrer, Q. Dang, [RFC 9858](https://www.rfc-editor.org/rfc/rfc9858), Additional Parameter Sets for HSS/LMS Hash-Based Signatures, 2025.
- NIST [SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf), Recommendation for Stateful Hash-Based Signature Schemes, 2020.
- NIST [FIPS 202](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf), SHA-3 Standard (SHAKE256).
- NIST [ACVP-Server](https://github.com/usnistgov/ACVP-Server) LMS sample vectors (vendored in [`reference/lms`](../../reference/lms)).
