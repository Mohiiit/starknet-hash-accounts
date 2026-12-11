# ArgentAccount benchmark coverage

The December 8, 9 and 11 isolated experiments contain **49 account configurations and 237 distinct signed inputs**. Of the 49 configurations, 37 admitted transfers (including unchanged Argent) and 12 failed admission. Of the 237 inputs, 189 were admitted, 48 were rejected and 183 have measured whole-block STWO proof times. The six admitted inputs without proof timings are the first three unchanged-Argent characterization transfers and the three LMS cap-75 pilot transfers.

The [comparison image](../../results/argent-transfers.png) shows each configuration once. The [report](../../results/argent-transfers.md) and per-input records preserve the individual campaigns. State transitions, verifier build, encoding and LMS grinding cap distinguish variants. A larger gas budget in a local replay measures a rejected validation. It cannot produce a block or a proof time for that signed input.

| Isolated campaign | Distinct inputs | Admitted | Rejected | Timed block proofs | Evidence |
|---|---:|---:|---:|---:|---|
| First Argent control | 3 | 3 | 0 | 0 | [Earlier observations](prior-argent.json) |
| First integrated Argent, Falcon and ML-DSA run | 12 | 12 | 0 | 12 | [Earlier observations](prior-argent.json) |
| Earlier hash verifiers, including wide and compact encodings | 66 | 45 | 21 | 45 | [Earlier observations](prior-argent.json) |
| Hash and LMS expansion | 33 | 33 | 0 | 33 | [Earlier observations](prior-argent.json) |
| December 8 matched matrix | 96 | 72 | 24 | 72 | [Pinned per-input CSV](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/results/samples.csv) |
| December 9 BLAKE2s follow-up | 15 | 12 | 3 | 12 | [Pinned per-input CSV](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/results/samples.csv) |
| December 11 LMS ground pilot, cap 75 | 3 | 3 | 0 | 0 | [Earlier observations](prior-argent.json) |
| December 11 matched Argent, WOTS+C and LMS cap 65 | 9 | 9 | 0 | 9 | [Original proof measurements](https://github.com/Mohiiit/starknet-hash-accounts/blob/ee813daa794f0a966df0f1cc2bd5f4aff52141e8/benchmarks/argent-ratchets/reference.json) |
| **Total** | **237** | **189** | **48** | **183** | |

The [117 supplemental observations](prior-argent.json) are paired with a [compressed bundle of their signed INVOKE v3 inputs](prior-signed-invokes.json.gz). The bundle contains 96 accepted transaction records and 21 rejected submissions reconstructed from the signed inputs and resource bounds. All 117 transaction hashes were recomputed. For the 90 timed supplemental proofs, the published digests were checked against the serialized proofs. The complete raw proof binaries are retained separately.

Counts use unique transaction hashes. Nine lattice transfers reappeared in the earlier hash-verifier report and count once in the first integrated run. All 117 supplemental inputs have measured raw validation steps. The first 12 integrated inputs were replayed against their original compiled account classes and constructors. All 12 replay gas figures matched the live traces. The compressed bundle includes their replay fixtures. SNOS transaction steps also cover execution and fee processing. Missing metrics are left blank in JSON or marked with a dash in the report.

## Cairo sources and reproduction

The pinned companion contains the original Argent account variants, compiled fixtures for the matched campaigns and the verifier sources for the earlier layouts. Its earlier class map records Sierra and CASM digests for 13 additional verifier classes. The two Argent ratchet adapters, signer and replay procedure live in this repository. The historical cap-75 source is pinned separately from the 65-step configuration. [Argent account builds](https://github.com/Mohiiit/cairo-signature-benchmarks/tree/c543485c7e306f4b9b253996bd6c210a546e25c9/contracts/accounts-and-lattice) · [Earlier verifier class map](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/contracts/hash/earlier-class-map.json) · [Cairo rebuild guide](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/contracts/hash/README.md) · [Ratchet adapters](../ratchets/) · [Cap-75 source](https://github.com/Mohiiit/starknet-hash-accounts/tree/2e828ad8108322a733421bfd47dc488fca7a2845/benchmarks/ratchets)

## Hosted validation runs

At the inventory cutoff (December 11, before this chart update), four successful hosted runs contributed **42 additional distinct transaction hashes**. They measured validation and added no new signature configurations or proof timings. Future CI runs continue to publish fresh transfers. The historical inputs replayed during CI retain their original transaction hashes and count once.

| Run | Fresh inputs | Outcomes | Published evidence |
|---|---:|---|---|
| [Companion run 48266861003](https://github.com/Mohiiit/cairo-signature-benchmarks/actions/runs/48266861003) | 15 | 12 admitted, 3 rejected | [Per-input report](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/results/runs/48266861003-1.md) |
| [Fork run 48705307895](https://github.com/Mohiiit/starknet-hash-accounts/actions/runs/48705307895) | 9 | All admitted, LMS cap 75 | [Observations](hosted/48705307895.json) |
| [Fork run 48705868171](https://github.com/Mohiiit/starknet-hash-accounts/actions/runs/48705868171) | 9 | All admitted, LMS cap 65 | [Observations](hosted/48705868171.json) |
| [Fork run 48705983060](https://github.com/Mohiiit/starknet-hash-accounts/actions/runs/48705983060) | 9 | All admitted, LMS cap 65 | [Observations](hosted/48705983060.json) |

## Other experiments

Standalone Falcon hash variants, ML-DSA-65, partial FAEST and SQIsign kernels, direct verifier calls, signer timings and leanVM consensus workloads use different entrypoints. Their measurements are available separately. [Earlier implementation experiments](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/results/earlier-experiments.md) · [Account and consensus guide](../README.md)
