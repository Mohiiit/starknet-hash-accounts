# PQ verifier benchmark summary

_Generated 2026-12-07 16:39._

| Scheme | L2 gas | % gas cap | Steps | % step cap | Sig+PK felts | Fits caps |
|---|--:|--:|--:|--:|--:|:--:|
| ECDSA-STARK (baseline) | 30,855 | 0.0309% | 152 | 0.0152% | 3 | yes |
| Falcon-512 (FN-DSA) | 12,809,640 | 12.8096% | 104,854 | 10.4854% | 89 | yes |
| Falcon-512 direct (no hint) | 23,005,760 | 23.0058% | 205,781 | 20.5781% | 60 | yes |
| Falcon-512 SHAKE-256 (standard) | 50,163,668 | 50.1637% | 312,892 | 31.2892% | 89 | yes |
| Falcon-512 SHAKE-256 direct (standard, no hint) | 60,359,788 | 60.3598% | 413,819 | 41.3819% | 60 | yes |
| Falcon-512 Poseidon (native) | 12,045,449 | 12.0454% | 97,681 | 9.7681% | 89 | yes |
| SLH-DSA-SHA2-128s (standard) | 1,893,919,415 | 1893.9194% | 4,493,731 | 449.3731% | 493 | no |
| SLH-DSA-128s BLAKE2s (non-standard) | 31,679,494 | 31.6795% | 207,363 | 20.7363% | 493 | yes |
| SLH-DSA-128f BLAKE2s (non-standard) | 85,697,138 | 85.6971% | 549,210 | 54.921% | 1070 | yes |
| SLH-DSA-128s Poseidon felt-native (non-standard) | 10,882,046 | 10.882% | 92,921 | 9.2921% | 493 | yes |
| SLH-DSA-SHA2-128-24 (NIST SP 800-230 ipd, 2^24 signatures per key) | 259,375,320 | 259.3753% | 643,732 | 64.3732% | 243 | no |
| SLH-DSA-128-24 BLAKE2s (non-standard hash, 2^24 signatures per key) | 7,519,398 | 7.5194% | 56,050 | 5.605% | 243 | yes |
| SLH-DSA-128-24 Poseidon felt-native (non-standard hash, 2^24 signatures per key) | 2,402,520 | 2.4025% | 21,219 | 2.1219% | 243 | yes |

## Pending implementation

- **ML-DSA-44 (Dilithium)** (lattice (module)) — Finalized; robust signing. Expected SHAKE-dominated cost in Cairo.
- **Poseidon-WOTS+ (hash-based)** (hash-based (non-standard)) — Cheapest Cairo compute; needs research-grade security analysis. Large signature.
