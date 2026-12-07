# Hash-based accounts for Starknet (research fork)

This is a research fork of OpenZeppelin's [cairo-pq-verifiers](https://github.com/OpenZeppelin/cairo-pq-verifiers). It adds hash-based signature verifiers and accounts and measures them with the same paired harness that the upstream repo uses for Falcon-512. It is experimental and unaudited, and it is not a StarkWare or OpenZeppelin product. It was built through autoresearch with AI agents and checked by separate agent reviews. No cryptographer has reviewed it yet.

## Results

All figures are L2 gas inside an account's `__validate__`, from `scripts/run_bench.py`. The validation cap is 100,000,000 L2 gas.

| Account | Validate L2 gas | Signature | Public key | Basis |
|---|--:|--:|--:|---|
| **Ratchet** (one WOTS+C key per transaction, next slot root held by the account) | **3,621,822** | 38 felts, 604 B | 2 felts | RFC 8554 / SP 800-208 layout, with BLAKE2s, n=16 and WOTS+C |
| HSS with the verified bottom key cached in the account | 3,594,232, plus 7,232,580 for the switch every 64 transactions | 41 felts, 636 B | 2 felts | same |
| Falcon-512, Poseidon hash-to-point (upstream) | 13,615,909 | 60 felts | 29 felts | FIPS 206 draft, hash-to-point swapped |
| Falcon-512, BLAKE2s hint (upstream) | 14,380,100 | 60 felts | 29 felts | FIPS 206 draft, hash-to-point swapped |
| Falcon-512, SHAKE-256 (upstream) | 51,733,728 | 60 felts | 29 felts | FIPS 206 draft |
| SLH-DSA-128s, BLAKE2s | 31,827,204 | 491 felts, 7,856 B | 2 felts | FIPS 205 structure, hash swapped |
| SLH-DSA-128f, BLAKE2s | 85,844,848 | 1,068 felts, 17,088 B | 2 felts | FIPS 205 structure, hash swapped |
| SLH-DSA 128-24, BLAKE2s | 7,668,428 | 241 felts, 3,856 B | 2 felts | SP 800-230 draft parameters, hash swapped, at most 2^24 signatures per key |
| SLH-DSA 128-24, Poseidon | 2,551,550 | 241 felts | 2 felts | SP 800-230 draft parameters, felt-native Poseidon, at most 2^24 signatures per key |
| SLH-DSA-SHA2-128s (FIPS 205 as published) | 1,894,066,225 | 491 felts | 2 felts | FIPS 205 |

The standard SHA-2 SLH-DSA cannot fit under the cap. Almost all of its cost is the price of Starknet's `sha256_process_block` syscall.

## The ratchet account

- **Keys.** Each transaction is signed with one WOTS+C one-time key: BLAKE2s truncated to 16 bytes, 32 four-bit chains, and a signer-ground counter that fixes the digit sum at 292.
- **Slots.** Keys come in slots of 8. Slot n serves the account's n-th transaction, and its 8 keys let the signer re-sign the same nonce (a fee bump, for example) without reusing a key.
- **What is signed.** The signature covers the transaction hash together with the root of the next slot.
- **What the account checks.** `__validate__` checks the signature against the stored slot root and then stores the next root. A key from an earlier slot is never accepted again.
- **Backup key.** A stateless SLH-DSA-128s BLAKE2s key (31,868,074 L2 gas to validate) can sign only a transaction whose single call is the account's rotate function. It is meant for restoring from a seed: a restored device has lost its state, so it rotates to a fresh ratchet. Blockstream's SHRINCS uses the same split between a stateful daily key and a stateless fallback.
- **Revert behaviour.** On a local devnet, a storage write in `__validate__` was confirmed to persist when `__execute__` reverts.

Details and the one-time-key safety argument are in [crates/hss/README.md](crates/hss/README.md).

## Tests and reference code

- **LMS/HSS reference.** `scripts/hss_ref.py` reproduces the RFC 8554 Appendix F test vectors byte for byte with SHA-256, and then swaps in BLAKE2s.
- **SLH-DSA reference.** The code in [reference/slh_dsa/](reference/slh_dsa/) passes the NIST ACVP SLH-DSA vectors for SHA2-128s and SHA2-128f, and the SP 800-230 SHA2-128-24 sigVer vectors. Run `fetch_acvp.sh` first; it downloads the two large vector files, which are not committed.
- **Cairo tests.** They cover genuine signatures and the rejection of changed signature fields, wrong messages, wrong keys, reused or out-of-slot keys, the WOTS+C digit-sum check, and misuse of the backup key. Run them with `make test`, and the benchmarks with `python3 scripts/run_bench.py`.

## Not yet done

- **Standards.** BLAKE2s at n=16 and the WOTS+C encoding are outside SP 800-208, and the SLH-DSA BLAKE2s and Poseidon variants are outside FIPS 205. A cryptographer has to review them.
- **Accounts.** The ratchet and HSS contracts are benchmark accounts. They are not full SNIP-6 accounts and have no off-chain signature check.
- **Device signing.** There is no hardware-wallet app, and no device signing times have been measured.
- **Scope.** This work covers the signature check an account runs.

Credits: OpenZeppelin for the upstream repository and harness (MIT), RFC 8554 and NIST SP 800-208 for LMS/HSS, Hülsing, Kudinov, Ronen and Yogev for SPHINCS+C/WOTS+C, Blockstream's SHRINCS for the stateful-plus-fallback design, and nconsigny's SPHINCS- for an external SHA2-128-24 test vector.

---

# PQ verifiers for Starknet accounts

[![CI](https://img.shields.io/github/actions/workflow/status/OpenZeppelin/cairo-pq-verifiers/efficiency.yml?branch=main&label=CI)](https://github.com/OpenZeppelin/cairo-pq-verifiers/actions/workflows/efficiency.yml)

_Comparing candidate post-quantum signature verifiers for a Starknet account by their
verification cost._

> [!WARNING]
> **Experimental and unaudited.** This repository is intended for research and benchmarking. The verifiers and account contracts have not undergone an independent security audit. This software is provided on an “as is” and “as available” basis, without warranties or liability for any losses incurred through its use.

## Why

Starknet's STARK proofs are post-quantum. The ECDSA signatures that authorize account
transactions are not, and Shor's algorithm could forge them. Because Starknet accounts are
smart contracts (account abstraction), a post-quantum account can ship today by swapping the
check inside `__validate__`, provided that verification fits Starknet's validation limits.
This repo measures which schemes fit, and which is cheapest — and ships deployable
post-quantum accounts you can try today (see below).

## What we measure

For each scheme, the cost of verifying one signature, both alone and inside a real
`__validate__`: L2 gas, Cairo steps, signature and key size, contract class size, and where
the steps go.

Validation is capped at 1,000,000 steps and 100,000,000 L2 gas (blockifier v0.13.4;
both unchanged as of Starknet 0.14.3), so a verifier has to fit under both.

These are resource measurements — steps and builtins priced with the protocol gas table.
Transaction **fees** meter L2 gas differently for Sierra ≥ 1.7 classes and run between
about 1.7× and 2.7× these values, depending on the variant. The CLI prints live receipt
gas; the fee meter and devnet-measured receipts per scheme are documented in
[`pq-accounts/USAGE.md`](pq-accounts/USAGE.md#what-transactions-cost).

## Snapshot

Current efficiency of every measured entry, per crate (the values pinned in
[`efficiency_baseline.json`](efficiency_baseline.json); caps are 100,000,000 L2 gas and
1,000,000 steps):

| Crate | Measurement | L2 gas | Steps | % of gas cap |
|---|---|--:|--:|--:|
| [`ecdsa_stark`](crates/ecdsa_stark) | verify (classical control) | 30,855 | 152 | 0.03% |
| [`falcon_512`](crates/falcon_512) | verify, hint variant (BLAKE2s) | 12,809,640 | 104,854 | 12.8% |
| [`falcon_512`](crates/falcon_512) | verify, direct variant (BLAKE2s) | 23,005,760 | 205,781 | 23.0% |
| [`falcon_512`](crates/falcon_512) | verify, Poseidon variant (native) | 12,045,449 | 97,681 | 12.0% |
| [`falcon_512`](crates/falcon_512) | verify, SHAKE-256 variant (standard) | 50,163,668 | 312,892 | 50.2% |
| [`falcon_512`](crates/falcon_512) | verify, SHAKE-256 direct variant (standard) | 60,359,788 | 413,819 | 60.4% |
| [`bench_targets`](crates/bench_targets) | ECDSA-STARK account, inside `__validate__` | 160,795 | 1,437 | 0.16% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 hint account, inside `__validate__` | 14,380,100 | 119,124 | 14.4% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 direct account, inside `__validate__` | 24,525,310 | 219,565 | 24.5% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 Poseidon account, inside `__validate__` | 13,615,909 | 111,950 | 13.6% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 SHAKE-256 account, inside `__validate__` | 51,733,728 | 327,157 | 51.7% |
| [`bench_targets`](crates/bench_targets) | Falcon-512 SHAKE-256 direct account, inside `__validate__` | 61,878,938 | 427,598 | 61.9% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 8/8, normal, inside `validate` | 3,253,630 | 26,162 | 3.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 10/10, normal (second fixture), inside `validate` | 3,309,378 | 26,560 | 3.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 10/10, normal, inside `validate` | 3,309,378 | 26,560 | 3.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit, heights 10/6, normal (second fixture), inside `validate` | 3,582,422 | 26,406 | 3.6% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit, heights 10/6, normal, inside `validate` | 3,593,342 | 26,506 | 3.6% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | Ratchet account, slot 1, inside `validate` | 3,615,392 | 26,599 | 3.6% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | Ratchet account (WOTS+C, BLAKE2s), slot 0, inside `validate` | 3,620,852 | 26,649 | 3.6% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=2, heights 10/10, normal, inside `validate` | 3,856,216 | 30,371 | 3.9% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit z=2, heights 10/10, normal, inside `validate` | 3,962,984 | 29,272 | 4.0% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=4, heights 10/10, normal, inside `validate` | 4,328,892 | 31,557 | 4.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=4, heights 10/10, normal (second fixture), inside `validate` | 4,689,672 | 33,917 | 4.7% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 8/8, subtree switch, inside `validate` | 6,423,990 | 51,514 | 6.4% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 2-bit, heights 10/10, subtree switch, inside `validate` | 6,546,406 | 52,410 | 6.5% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit, heights 10/6, subtree switch, inside `validate` | 7,231,290 | 53,148 | 7.2% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=2, heights 10/10, subtree switch, inside `validate` | 7,667,466 | 60,094 | 7.7% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS WOTS+C 4-bit z=2, heights 10/10, subtree switch, inside `validate` | 7,815,398 | 57,484 | 7.8% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS LM-OTS w=4, heights 10/10, subtree switch, inside `validate` | 9,279,694 | 66,874 | 9.3% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | HSS account, backup-key rotation, inside `validate` | 40,358,406 | 293,764 | 40.4% |
| [`bench_targets`](crates/bench_targets) / [`hss`](crates/hss) | Ratchet account, backup-key rotation, inside `validate` | 40,359,536 | 293,774 | 40.4% |
| [`ntt`](crates/ntt) | forward 512-point transform | 8,895,740 | 81,826 | 8.9% |
| [`ntt`](crates/ntt) | forward transform, unreduced output | 7,832,270 | 73,587 | 7.8% |
| [`ntt`](crates/ntt) | generated Falcon-512 transform, felt input | 2,137,010 | 15,635 | 2.1% |
| [`ntt`](crates/ntt) | generated Falcon-512 transform, `u16` input | 2,137,010 | 15,635 | 2.1% |
| [`ntt`](crates/ntt) | forward + inverse roundtrip | 22,725,980 | 211,044 | 22.7% |
| [`ml_dsa_44`](crates/ml_dsa_44) | verify | stub (not yet measured) | — | — |
| [`poseidon_wots`](crates/poseidon_wots) | verify | stub (not yet measured) | — | — |

ECDSA-STARK is the classical scheme in use today, a cost reference rather than a PQ
candidate. Falcon-512 is the first PQ verifier measured, in five variants that share one
NTT-domain public key and a canonical 29-felt base-Q encoding. Packed coefficients are
validated and decoded directly to `u16`. The hint variants use two generated, fully unrolled
Falcon-512 forward transforms from the shared [`ntt`](crates/ntt) crate, followed by a fused
pointwise hint check and norm pass. The two direct variants (`falcon_512_direct`,
`falcon_512_shake_direct`) instead compute `INTT(NTT(s1) ∘ h_ntt)`, using the generated
forward transform and the generic inverse engine. They trade a more expensive inverse
transform for almost half the signature calldata (31 vs 60 felts) and no signer-supplied
hint. The variants otherwise differ only in the on-chain hash-to-point that binds the
message:

- **BLAKE2s** (hint and direct): a non-standard XOF swap via the `core::blake` builtin.
  Nearly the cheapest, but needs a matching signer.
- **Poseidon**: a native `hades_permutation` squeeze. Message-binding, the cheapest variant
  (marginally below BLAKE2s), and the most STARK-proving-friendly since it uses native field
  arithmetic. Also non-standard.
- **SHAKE-256**: the standard Falcon hash-to-point, interoperable with any compliant signer
  (e.g. falcon.py). The pure-Cairo Keccak-f[1600] (flat unrolled rounds, u128 lanes, lazy
  block squeezing) dominates this backend, so even the standards-compliant variant fits
  both validation caps. Its bare hint verifier uses about 4.2× the gas and 3.2× the steps
  of the native-Poseidon variant. A native
  `keccak_f1600` syscall ([SNIP-32](https://github.com/starknet-io/SNIPs)) would close the
  remaining gap. It comes in hint and direct forms; `falcon_512_shake_direct` carries no
  hint, mirroring a bare FIPS signature most closely, and is the most expensive of the five.

All five use genuine falcon.py-signed fixtures and fit the validation caps — the non-standard
variants with wide margin, and the SHAKE-256 accounts at 51.7–61.9% of the gas cap and
32.7–42.8% of the step cap.

All five derive the message point on-chain from `message_hash`, which binds the signature to
the message. At s2morrow commit `4eff9ab`, its packed Poseidon verifier measures 81,212 steps
with Scarb 2.15.1 and Starknet Foundry 0.55.0, versus 97,681 here with Scarb 2.18.0 and
Starknet Foundry 0.59.0. That comparison is directional, not protocol-equivalent:
[s2morrow](https://github.com/feltroidprime/s2morrow) uses a different Poseidon
absorb-and-extract construction, while this verifier preserves its existing 16-bit-word
rejection stream. The NTT and packing costs here are already comparable to or below
s2morrow's; the remaining gap is concentrated in hash-to-point and the fused verification
core. Each variant also has an account contract measured inside `__validate__`, where the
realistic cost sits just above bare verify (the verifier dominates; dispatch, the 29-slot key
read, and deserialization are small). The remaining PQ verifiers are stubs behind the same
interface.

## Try the accounts

[`pq-accounts/`](pq-accounts) holds deployable SNIP-6 account contracts for every measured
verifier, plus three ways to drive them: a CLI whose devnet quickstart declares, funds,
deploys, and transacts in one command; an MCP server exposing the same operations to LLM
clients; and a local wallet daemon that plugs the accounts into browser dapps (they appear
in Voyager's connect-wallet dialog and sign contract calls with Falcon). The walkthrough
is [`pq-accounts/USAGE.md`](pq-accounts/USAGE.md), including deploying to Sepolia.

## Report

`make report` regenerates these from the latest run:

```
results/report.html      # standalone HTML: sortable table, charts, profiler attribution
results/summary.md       # text summary
results/results.json     # raw data plus metadata
```

## Run

The toolchain is pinned in `.tool-versions` (Scarb 2.18.0, Starknet Foundry 0.59.0,
cairo-profiler 0.16.0, plus starknet-devnet 0.9.0 for the
[`pq-accounts`](pq-accounts/USAGE.md) walkthrough). Install it with
[asdf](https://asdf-vm.com) or [starkup](https://github.com/software-mansion/starkup).

```bash
make all        # measure, profile, then render the report
make test       # run the test suite
make check-eff  # efficiency ratchet: fail if any tracked cost regressed
make ratchet    # lock measured improvements into efficiency_baseline.json
```

Efficiency is a one-way ratchet: `efficiency_baseline.json` pins the cost of every
tracked benchmark pair (L2 gas and steps), CI fails any change that raises a number,
and improvements are committed via `make ratchet`.

## Schemes

| Crate | Scheme | Family | Standardization |
|---|---|---|---|
| [`ecdsa_stark`](crates/ecdsa_stark) | ECDSA-STARK | classical EC (control) | none |
| [`falcon_512`](crates/falcon_512) | Falcon-512 (FN-DSA); BLAKE2s hint+direct, SHAKE-256 hint+direct, Poseidon variants | lattice (NTRU) | draft, FIPS 206 (standard SHAKE-256; non-standard BLAKE2s / Poseidon) |
| [`ml_dsa_44`](crates/ml_dsa_44) | ML-DSA-44 (Dilithium) | lattice (module) | final, FIPS 204 |
| [`poseidon_wots`](crates/poseidon_wots) | Poseidon-WOTS+ | hashing | not standardized |
| [`hss`](crates/hss) | LMS / HSS with BLAKE2s (n = 16) and WOTS+C; HSS and ratchet accounts | hashing, stateful | not standardized (SP 800-208 approves n = 24 / 32 with SHA-256 or SHAKE256 only) |

## Method

Every scheme implements the one interface in
[`crates/bench_interface`](crates/bench_interface); each cost is the measured test minus a
baseline test that builds the same inputs but omits the verify call. Bare verify covers the
function alone. The validate scenario deploys an account mock from
[`crates/bench_targets`](crates/bench_targets) and calls it, which adds dispatch,
signature deserialization, and a storage read. Numbers come from Starknet Foundry (gas,
steps, builtins), a release build (class size), and cairo-profiler (attribution by
function).

## Layout

```
crates/
  bench_interface/   # the common PqSignatureVerifier interface plus cap constants
  ecdsa_stark/       # one crate per scheme (see each crate's README)
  falcon_512/
  ml_dsa_44/
  poseidon_wots/
  ntt/               # generic NTT engine + generated Falcon-512 forward path
  bench_targets/     # one account contract per verifier, for the validate scenario
scripts/             # run_bench.py, profile.py, gen_report.py, check_efficiency.py
schemes.json         # the scheme registry
efficiency_baseline.json  # the efficiency ratchet (CI-enforced)
results/             # generated report plus committed snapshot
pq-accounts/         # deployable accounts + CLI, MCP server, browser wallet (USAGE.md)
```

Adding a scheme is documented in [`AGENTS.md`](AGENTS.md).

## References

- Falcon / FN-DSA: [spec](https://falcon-sign.info/falcon.pdf) ·
  [NIST PQC](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [ML-DSA / FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf) ·
  [SLH-DSA / FIPS 205](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf)
- Reference Falcon wallet on Starknet: [s2morrow](https://github.com/feltroidprime/s2morrow)
- Starknet [fees](https://docs.starknet.io/learn/protocol/fees) ·
  [accounts](https://docs.starknet.io/learn/protocol/accounts)

## License

MIT. See [LICENSE](LICENSE).
