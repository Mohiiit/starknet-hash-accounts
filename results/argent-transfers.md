# Argent signed transfers

2026-12-11 UTC · Isolated Madara run

Madara image `ghcr.io/madara-alliance/madara:manual-945c3f7@sha256:c482cfa5a4fc5d15c21e33deea6a94178700fa162b2d9159a35d5aef65768729`.

Each account sent three signed INVOKE v3 transfers of one STRK base unit. Gas, steps and felts are arithmetic means. Steps cover the account validation frame.

The ratchet campaign generated and verified nine whole-block STWO proofs.

| Account | Validation Sierra gas | Validation steps | Signature felts |
|---|---:|---:|---:|
| Argent · Stark ECDSA | 255,085 | 1,114 | 2 |
| BLAKE2s / WOTS+C | 4,065,173 | 26,749 | 42 |
| LMS ground · cap 65 | 22,887,361 | 27,644 | 217 |

[Transfer observations](argent-ratchets.json)

## Whole-block STWO generation

STWO seconds are the median measured `prove_cairo` generation span over three verified one-transfer blocks. SNOS execution, setup and proof verification run outside that span. SNOS transaction steps include validation, transfer execution and fees. Baseline multiples use the unchanged Argent measurement from that proof run.

| Account | STWO seconds | Relative to Argent | Mean SNOS transaction steps | Median SNOS seconds |
|---|---:|---:|---:|---:|
| Argent · Stark ECDSA | 27.88 | 1.00× | 9,790 | 2.13 |
| BLAKE2s / WOTS+C | 27.74 | 1.00× | 37,804 | 1.99 |
| LMS ground · cap 65 | 29.79 | 1.07× | 77,795 | 2.10 |

## Earlier Argent campaigns

These figures come from the pinned December 8 and 9 campaigns. Each row summarizes three signed inputs. Rejected inputs were measured by uncapped validation replay. Only admitted one-transfer blocks have a proof time.

The selected 18 signed inputs from six December 8 accounts were replayed in both metering modes in this run. Gas, raw steps and signature length matched the archived observations for each transaction. The historical STWO column retains its original timing. [Per-input replay observations](argent-history-replay.json)

| Campaign | Account | Accepted | Sierra gas | Validation steps | Signature felts | STWO seconds |
|---|---|---:|---:|---:|---:|---:|
| dec08 | Argent Stark ECDSA | 3/3 | 255,085 | 1,114 | 2 | 27.07 |
| dec08 | Leaf WOTS+ Poseidon | 3/3 | 3,370,695 | 27,245 | 82 | 27.73 |
| dec08 | leanXMSS Keccak | 3/3 | 21,694,120 | 30,213 | 56 | 28.59 |
| dec08 | leanXMSS BLAKE2s | 3/3 | 7,895,540 | 57,554 | 56 | 27.60 |
| dec08 | leanXMSS Poseidon | 3/3 | 4,070,503 | 34,290 | 56 | 27.08 |
| dec08 | leanXMSS SHAKE256 | 3/3 | 21,676,230 | 30,046 | 56 | 28.42 |
| dec08 | leanXMSS SHA3-256 | 3/3 | 21,676,230 | 30,046 | 56 | 28.30 |
| dec08 | leanSPHINCS Keccak | 3/3 | 99,157,433 | 48,267 | 259 | 38.76 |
| dec08 | leanSPHINCS BLAKE2s | 3/3 | 12,450,641 | 80,775 | 259 | 29.22 |
| dec08 | leanSPHINCS Poseidon | 3/3 | 5,557,243 | 42,458 | 259 | 29.30 |
| dec08 | leanSPHINCS SHAKE256 | 3/3 | 99,156,553 | 48,258 | 259 | 38.96 |
| dec08 | SPHINCS+C BLAKE2s | 3/3 | 96,862,134 | 410,592 | 490 | 28.91 |
| dec08 | SPHINCS+C Poseidon | 3/3 | 50,740,649 | 279,731 | 490 | 33.68 |
| dec08 | LMS SHAKE M32 W2 | 3/3 | 58,437,558 | 129,494 | 300 | 30.65 |
| dec08 | LMS SHAKE M32 W2 packed | 3/3 | 58,138,001 | 127,487 | 156 | 30.88 |
| dec08 | LMS SHAKE M24 W2 | 3/3 | 47,054,084 | 94,264 | 123 | 29.92 |
| dec08 | LMS SHAKE M24 W2 packed | 3/3 | 42,824,007 | 92,623 | 94 | 29.62 |
| dec08 | HSS SHAKE M24 W2 H5 + H10 | 3/3 | 81,593,932 | 168,655 | 239 | 32.88 |
| dec08 | LMS BLAKE2s M32 W2 | 3/3 | 8,401,765 | 63,182 | 297 | 26.93 |
| dec08 | LMS BLAKE2s M32 W4 | 3/3 | 8,505,155 | 59,076 | 165 | 27.28 |
| dec08 | LMS BLAKE2s M32 W8 | 3/3 | 41,034,551 | 263,651 | 99 | 27.94 |
| dec08 | Falcon-512 SHAKE stored public key | 3/3 | 24,342,439 | 150,057 | 64 | 29.14 |
| dec08 | Falcon-512 SHAKE inline key | 3/3 | 24,671,103 | 149,623 | 93 | 29.26 |
| dec08 | ML-DSA-44 cached | 3/3 | 45,934,684 | 288,841 | 83 | 30.15 |
| dec08 | SPHINCS-alpha SHAKE-128s | 0/3 | 1,648,509,106 | 2,550,100 | 231 | — |
| dec08 | CAPSS F64 Anemoi default | 0/3 | 7,902,460,803 | 62,288,964 | 531 | — |
| dec08 | MAYO-2 single-key class | 0/3 | 492,205,445 | 2,569,981 | 14 | — |
| dec08 | SPHINCS+C SHAKE-128f | 0/3 | 1,115,505,315 | 1,025,443 | 490 | — |
| dec08 | SPHINCS+C SHAKE-128s | 0/3 | 2,594,536,879 | 2,047,887 | 213 | — |
| dec08 | LMS SHA-256 M32 H10 W8 | 0/3 | 3,936,331,527 | 965,629 | 102 | — |
| dec08 | SLH-DSA-SHAKE-128s | 0/3 | 393,153,193 | 101,683 | 260 | — |
| dec08 | XMSS SHA2 H10 | 0/3 | 2,121,545,215 | 143,695 | 166 | — |
| dec09 | Argent Stark ECDSA | 3/3 | 255,085 | 1,114 | 2 | 29.72 |
| dec09 | Falcon-512 SHAKE stored public key | 3/3 | 24,872,838 | 150,168 | 64 | 32.89 |
| dec09 | leanSPHINCS Poseidon | 3/3 | 5,569,333 | 42,594 | 259 | 32.92 |
| dec09 | StarkWare SPHINCS+ BLAKE2s-128s | 3/3 | 60,708,209 | 458,734 | 260 | 31.90 |
| dec09 | SLH-DSA-SHAKE-128s | 0/3 | 400,575,863 | 103,148 | 260 | — |

## Additional Argent measurements

The image selects one three-input campaign per profile. It prefers the current control and ratchets, then the matched December 8 matrix, the December 9 additions and the earlier builds. Repeated profiles retain their separate measurements below. The cap-75 pilot was admitted and measured through SNOS. Its blocks have no recorded STWO time.

[Per-input supplemental measurements](../benchmarks/argent-ratchets/prior-argent.json) · [Coverage and scope](../benchmarks/argent-ratchets/COVERAGE.md)

| Campaign | Account | Accepted | Sierra gas | Validation steps | Signature felts | STWO seconds |
|---|---|---:|---:|---:|---:|---:|
| dec08-control | Argent Stark ECDSA | 3/3 | 255,085 | 1,114 | 2 | — |
| dec08-integrated | Argent Stark ECDSA | 3/3 | 255,085 | 1,114 | 2 | 27.02 |
| dec08-integrated | Falcon-512 SHAKE stored public key | 3/3 | 25,400,043 | 150,259 | 64 | 29.21 |
| dec08-integrated | Falcon-512 SHAKE inline key | 3/3 | 24,672,463 | 149,642 | 93 | 29.22 |
| dec08-integrated | ML-DSA-44 cached | 3/3 | 45,817,098 | 287,679 | 83 | 30.06 |
| dec08-hash | Argent Stark ECDSA | 3/3 | 255,085 | 1,084 | 2 | 26.92 |
| dec08-hash | Leaf WOTS+ Poseidon | 3/3 | 3,468,525 | 28,055 | 82 | 27.60 |
| dec08-hash | leanXMSS Keccak · wide | 3/3 | 21,168,340 | 25,752 | 104 | 28.32 |
| dec08-hash | leanXMSS BLAKE2s · wide | 3/3 | 7,369,860 | 53,094 | 104 | 27.26 |
| dec08-hash | leanXMSS Keccak | 3/3 | 21,694,120 | 30,213 | 56 | 28.32 |
| dec08-hash | leanXMSS BLAKE2s | 3/3 | 7,895,540 | 57,553 | 56 | 27.58 |
| dec08-hash | leanSPHINCS Keccak · wide (fast) | 3/3 | 98,560,947 | 43,758 | 493 | 38.64 |
| dec08-hash | leanSPHINCS BLAKE2s · wide (fast) | 3/3 | 11,758,321 | 74,988 | 493 | 28.82 |
| dec08-hash | leanSPHINCS Keccak | 3/3 | 99,156,067 | 48,252 | 259 | 38.42 |
| dec08-hash | leanSPHINCS BLAKE2s | 3/3 | 12,451,638 | 80,784 | 259 | 28.94 |
| dec08-hash | leanSPHINCS BLAKE2s · wide5 | 3/3 | 12,824,281 | 85,357 | 490 | 28.87 |
| dec08-hash | leanSPHINCS BLAKE2s · compact v1 | 3/3 | 13,367,508 | 89,652 | 256 | 29.02 |
| dec08-hash | SLH-DSA-SHAKE-128-24 · limited-use draft | 3/3 | 66,148,194 | 106,609 | 131 | 33.15 |
| dec08-hash | leanSPHINCS BLAKE2s · initial | 3/3 | 43,155,499 | 324,791 | 256 | 28.08 |
| dec08-hash | leanSPHINCS BLAKE2s · wide3 | 3/3 | 13,641,161 | 91,901 | 490 | 27.49 |
| dec08-hash | LMS SHA-256 M32 H10 W8 | 0/3 | 3,936,331,527 | 965,629 | 102 | — |
| dec08-hash | SLH-DSA-SHAKE-128s | 0/3 | 396,863,826 | 102,407 | 260 | — |
| dec08-hash | leanSPHINCS Keccak · initial | 0/3 | 118,991,263 | 209,824 | 256 | — |
| dec08-hash | leanSPHINCS Keccak · wide5 | 0/3 | 99,646,853 | 54,332 | 490 | — |
| dec08-hash | leanSPHINCS Keccak · compact v1 | 0/3 | 100,197,193 | 58,694 | 256 | — |
| dec08-hash | leanSPHINCS Keccak · compact v2 | 0/3 | 99,953,337 | 56,232 | 256 | — |
| dec08-hash | XMSS SHA2 H10 | 0/3 | 2,189,298,895 | 147,235 | 166 | — |
| dec08-expansion | Argent Stark ECDSA | 3/3 | 255,085 | 1,114 | 2 | 26.68 |
| dec08-expansion | leanXMSS Poseidon | 3/3 | 4,070,503 | 34,289 | 56 | 27.15 |
| dec08-expansion | leanXMSS SHAKE256 | 3/3 | 21,676,230 | 30,046 | 56 | 28.18 |
| dec08-expansion | leanXMSS SHA3-256 | 3/3 | 21,676,230 | 30,046 | 56 | 28.19 |
| dec08-expansion | leanSPHINCS Poseidon | 3/3 | 5,568,699 | 42,586 | 259 | 29.69 |
| dec08-expansion | leanSPHINCS SHAKE256 | 3/3 | 99,153,123 | 48,221 | 259 | 39.29 |
| dec08-expansion | LMS BLAKE2s M32 W2 | 3/3 | 8,438,861 | 63,418 | 297 | 27.15 |
| dec08-expansion | LMS BLAKE2s M32 W4 | 3/3 | 8,876,115 | 61,436 | 165 | 27.39 |
| dec08-expansion | LMS BLAKE2s M32 W8 | 3/3 | 44,976,001 | 288,726 | 99 | 27.70 |
| dec08-expansion | LMS SHAKE M32 W2 | 3/3 | 57,203,976 | 128,294 | 300 | 31.23 |
| dec08-expansion | LMS SHAKE M24 W2 | 3/3 | 43,575,595 | 91,017 | 123 | 29.37 |
| dec11-pilot | LMS ground ratchet · cap 75 pilot | 3/3 | 24,839,931 | 28,894 | 217 | — |
