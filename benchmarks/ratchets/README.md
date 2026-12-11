# Argent ratchet account experiment

The two accounts run an ArgentAccount 0.5.0 one-owner STRK transfer with Sam's WOTS+C/BLAKE2s or ground LMS verifier installed. Each signature authenticates the transaction hash and the key for the next transfer. The signed message, byte encoding and 65-step LMS grinding cap follow the parent repository's verifiers.

| Experiment | Native signature | Argent wire | Storage updated on acceptance |
|---|---:|---:|---|
| WOTS+C/BLAKE2s ratchet | 38 felts | 42 felts | Packed next root and slot |
| Ground LMS, SHAKE256/192 H5 W1 | 213 felts | 217 felts | Next identifier and root |

The four Argent felts encode the signer count, signer type, owner commitment and signature length. The constructor commits to the initial identifier and root, installs the verifier class and disables classical signing for this experimental account. It uses one hash owner and no guardian. A normal transfer passes through Argent's call and owner checks, reentrancy guard, multicall execution and event emission. The signature check reads the current key. An account validation hook writes the authenticated successor for invoke, declare and deploy-account transactions. Message verification has no state-transition hook. The experiment measures invoke transfers; recovery, backup rotation and production key custody require separate work.

## Reproduce

Initialize the pinned Argent companion and install its locked JavaScript dependencies. Use Scarb 2.10.1 for Argent and Scarb 2.18.0 for the verifier libraries. The isolated benchmark runner builds both packages and submits the transfers. [Full campaign instructions](../argent-ratchets/README.md)

For a standalone build:

```sh
git submodule update --init benchmarks/argent
npm ci --prefix benchmarks/argent/contracts/accounts-and-lattice/tools
SCARB210=/opt/scarb-2.10.1/bin/scarb SCARB218=/opt/scarb-2.18.0/bin/scarb \
  python3 benchmarks/ratchets/build.py /tmp/ratchet-artifacts
```

The transfer driver generates fresh private key material in its private run directory. Before releasing each signature, it checks the live public state against its derivation and reserves the slot in a SQLite transaction. A failed submission consumes that local one-time slot. Each accepted receipt must contain one transaction and a one-unit STRK transfer event. The driver checks the on-chain state before and after each transfer and rejects attempts using a spent signature or the legacy signature format. Share the signed cases, traces and measurements only. The signing directory contains private material.

To check a signed input against the built account and library, run the authorization checks with Starknet Foundry 0.59.0, Scarb 2.18.0 and Universal Sierra Compiler 2.9.0 on your path:

```sh
python3 benchmarks/ratchets/check_account.py ground /tmp/ratchet-artifacts /path/to/ground/cases/1.json
```

The checks verify that a signature view preserves the ratchet state, replacing a signed successor fails, successful invoke validation advances the state, and a spent signature fails even with its original transaction hash.

## Ground LMS signer cost on December 11

The signer searches consecutive 64-bit counters starting at zero, then signs once with the first acceptable counter. Candidate counts include the accepted counter. These are signer-side SHAKE256 evaluations. Each reported chain-step count was reconstructed from the public transaction hash, preceding identifier and root, next public key and final counter. The byte-oriented RFC 8554 reference verified all three decoded signatures.

| Isolated block | Chain steps | Counter candidates |
|---:|---:|---:|
| 145 | 64 | 2,419,473 |
| 146 | 65 | 1,312,753 |
| 147 | 65 | 154,061 |

Reproduce the counts with `python3 benchmarks/ratchets/ground_evidence.py /path/to/ground/cases/*.json`.

## Licenses

The Argent-specific patch and the resulting patched Argent source are distributed under the [Argent package's GNU General Public License v3 (GPLv3)](../argent/contracts/accounts-and-lattice/argent/hash/LICENSE). The build applies the patch to the pinned companion's source and retains its license. The verifier adapter uses the [parent repository's license](../../LICENSE).
