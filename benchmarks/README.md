# Account and consensus benchmarks

| Workload | What a measurement covers | Entry point |
|---|---|---|
| Ratchet and LMS accounts in this repository | Validation with a signed fixture minus its setup-only control. Separate snforge runs measure L2 gas and Cairo steps. | `make check-eff` |
| ArgentAccount 0.5.0 | The account validates a recorded signed STRK transfer. The offline replay checks entrypoint Sierra gas and raw validation steps against the archived sample. | `make bench-argent ARGENT_CAMPAIGN=dec08 ARGENT_SCHEME=sp` |
| GRANDPA justification | A leanVM guest checks leanXMSS-signed precommits, signer membership, quorum and ancestry against the supplied authority set. | `make bench-grandpa` |
| BABE header range | A leanVM guest checks linked headers, author assignments, hash-based VRF openings and leanXMSS seals within a supplied epoch. | `make bench-babe` |

The first two workloads exercise Cairo accounts with different metering boundaries. The consensus guests use different statements, input sizes and VM instructions. Sierra gas, raw Cairo steps, leanVM cycles and prover wall time each have their own unit.

## Reproduce

For the account harness, use the repository toolchain and run `make check-eff`. For the three companion targets, initialize the desired submodule. The Git revision recorded by this repository pins the sources, fixtures and published reports together.

```sh
git submodule update --init benchmarks/argent
make bench-argent ARGENT_CAMPAIGN=dec08 ARGENT_SCHEME=sp
python3 benchmarks/argent/offline/replay.py dec08 --list
```

The Argent replay uses Python 3.10+, Scarb 2.18.0, snforge 0.59.0 and Universal Sierra Compiler 2.9.0. The command runs the three archived samples for the selected account. The archive covers 111 signed inputs across two campaigns and includes Cairo sources, compiled account classes, admission outcomes, per-input data and the SNOS/STWO reproduction instructions. [Contract and fixture index](https://github.com/Mohiiit/cairo-signature-benchmarks/tree/c543485c7e306f4b9b253996bd6c210a546e25c9)

```sh
git submodule update --init benchmarks/avail
RUSTUP_TOOLCHAIN=1.100.1 make bench-grandpa
RUSTUP_TOOLCHAIN=1.100.1 make bench-babe
```

Use a Rust toolchain with stable unsigned integer bit isolation; Rust 1.100.1 was used for the reproduction below. The targets run the locked Avail host in release benchmark mode with native CPU features. Avail's harness proves and verifies the fixtures, then the wrapper checks the complete set of cycle counts against Avail's recorded output. Timings and proof sizes are printed for each case. The two submodules retain their own licenses and build independently of the Cairo workspace.

## Cairo account measurements

Scarb 2.18.0 and snforge 0.59.0 reproduced all 62 native gas/step pairs. Selected validation results include the second ratchet spend, the recovery path and the ground ratchet's accepted cap edge. [Paired fixtures and pinned measurements](../efficiency_baseline.json)

| Native account fixture | Paired L2 gas | Paired Cairo steps |
|---|---:|---:|
| BLAKE2s WOTS+C ratchet, first spend | 3,627,282 | 26,709 |
| BLAKE2s WOTS+C ratchet, second spend | 3,632,742 | 26,759 |
| Ratchet backup authorization | 31,914,244 | 209,677 |
| Standard LMS SHAKE256/192 ratchet, W1 | 28,569,164 | 81,407 |
| Ground LMS SHAKE256/192 ratchet | 21,669,715 | 54,645 |
| Ground LMS cap-edge fixture | 22,255,486 | 55,863 |

The BLAKE2s ratchet advances a one-time WOTS+C key on each spend. The ground LMS ratchet moves work to the signer: it searches a message counter to cap the number of chain steps the account accepts. These validation measurements exclude signer search time. [Protocol descriptions](../PROTOCOL.md)

For the Argent comparison, the first signed input of each of these December 8 fixtures was re-executed in both metering modes. The historical campaign also records separate whole-block proof measurements. [All Cairo account samples](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/results/samples.csv)

| Argent validation fixture | Sierra gas | Raw validation steps |
|---|---:|---:|
| Stark ECDSA control | 255,085 | 1,114 |
| Stateful leanXMSS Poseidon | 4,070,570 | 34,290 |
| Stateless leanSPHINCS Poseidon | 5,562,126 | 42,521 |
| Falcon-512 SHAKE, stored key | 24,341,339 | 150,023 |
| ML-DSA-44, cached key | 45,771,581 | 287,254 |

## leanVM reproduction

Both sets of benches use leanVM `7ae421f`, the experimental prover at log inverse rate 2, and synthetic inputs. The reference machine was an M1 Max with 32 GB. The repeat used an M3 Pro with 18 GiB on macOS. Each timing below is from one benchmark invocation per guest on the repeat host. The host benchmark averages ten verification calls per case. Clock time varies with load and memory pressure. All 11 cases matched the reference cycles and proof byte lengths.

[Avail's published GRANDPA measurements](https://github.com/availproject/pqc-bench/blob/6cdc5c5695ad2c8300a1e9a608fa269418f98aac/bench/leanvm-lean-xmss-vectorx.md) · [Avail's published BABE measurements](https://github.com/availproject/pqc-bench/blob/6cdc5c5695ad2c8300a1e9a608fa269418f98aac/bench/leanvm-lean-xmss-babe.md)

### GRANDPA

| Authorities / signers / vote | Cycles | Proof bytes | Reference prove | Repeat prove | Repeat verify |
|---|---:|---:|---:|---:|---:|
| 100 / 67 / target | 44,331 | 168,008 | 0.143 s | 0.156 s | 3.90 ms |
| 100 / 67 / grandchild | 57,901 | 157,648 | 0.170 s | 0.124 s | 4.24 ms |
| 600 / 401 / target | 235,177 | 189,880 | 0.633 s | 0.498 s | 6.24 ms |
| 600 / 401 / grandchild | 312,229 | 196,560 | 0.644 s | 0.411 s | 4.48 ms |
| 1200 / 801 / target | 463,759 | 198,816 | 1.195 s | 0.942 s | 4.54 ms |
| 1200 / 801 / grandchild | 616,923 | 204,128 | 1.193 s | 0.884 s | 4.84 ms |

### BABE

| Authorities / headers / extension bytes | Cycles | Proof bytes | Reference prove | Repeat prove | Repeat verify |
|---|---:|---:|---:|---:|---:|
| 1200 / 1 / 139 | 81,526 | 155,144 | 0.130 s | 0.079 s | 5.19 ms |
| 1200 / 16 / 139 | 744,109 | 186,840 | 0.790 s | 0.610 s | 5.46 ms |
| 1200 / 64 / 139 | 2,871,741 | 206,296 | 2.895 s | 4.980 s | 6.55 ms |
| 1200 / 1 / 24624 | 498,256 | 193,376 | 0.487 s | 0.359 s | 4.75 ms |
| 1200 / 16 / 24624 | 7,411,715 | 228,488 | 5.890 s | 15.536 s | 40.81 ms |

The GRANDPA fixture verifies leanXMSS in place of deployed Ed25519 and hashes ancestry headers with Keccak-256. The BABE fixture replaces sr25519 seals and the schnorrkel VRF, uses Keccak-256 header hashes, and assumes an externally established epoch commitment. Avail's deployed header hash is BLAKE2b-256. The results measure these modified guests; deployed-chain compatibility, epoch changes, fork choice and state execution require separate evidence. [Upstream comparison with Avail's consensus rules](https://github.com/availproject/pqc-bench/blob/6cdc5c5695ad2c8300a1e9a608fa269418f98aac/signatures/lean-xmss/README.md#compared-with-avails-grandpa)

## Continuous signed-transfer reports

Each branch push and pull request runs the native Cairo tests and paired efficiency checks. A separate job starts a disposable Madara node on a GitHub-hosted Linux runner and submits three signed transfers per Argent account. Its run summary includes the validation table. The **argent-readme-preview** artifact contains the rendered PNG, proposed README, Markdown report and underlying transfer observations. The job also replays all 18 archived signed inputs shown in the image’s historical panel in Sierra-gas and raw-step modes, then compares every transaction hash, measurement and signature length with the pinned archive. The December STWO timings stay attached to their original blocks. The report indexes the full earlier campaigns.

A successful push to the repository's default branch publishes the generated files together under `results/` and updates the README. The publisher needs permission to write repository contents and must be allowed by the branch rules. Other branches receive a downloadable preview.

The standard runner measures validation gas, validation steps and signature felts. When available, a separately dated proof panel shows the last retained whole-block STWO campaign and its own unchanged Argent control. The image and account/verifier class hashes must match before those reference timings appear. Each successful default-branch proof run replaces the retained evidence used by subsequent previews. To collect fresh SNOS/STWO evidence on default-branch pushes and manual default-branch runs, configure these repository Actions variables on a dedicated, ephemeral Linux x86-64 runner image with Docker, six proving threads and at least 48 GiB available to the prover:

| Variable | Value |
|---|---|
| `ARGENT_PROVER_RUNNER` | Configured high-memory runner label. Use a GitHub-hosted larger runner with a custom image for a public repository. |
| `ARGENT_GENERATE_PIE` | Absolute path to the pinned SNOS `generate-pie` executable on that image. |
| `ARGENT_PROVING_SRC` | Build directory containing the pinned release-mode STWO prover and verifier. |

Build the binaries into the runner image using the [pinned public SNOS/STWO instructions](https://github.com/Mohiiit/cairo-signature-benchmarks/blob/c543485c7e306f4b9b253996bd6c210a546e25c9/reproduction/README.md). Fresh proof timings appear only after all nine proofs verify. Fork pull requests use the ordinary GitHub-hosted runner and a read-only job.
