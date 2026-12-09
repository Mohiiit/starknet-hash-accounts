# The Poseidon key bank

A key bank is a Merkle tree of one-time signature keys. Each payment uses one key and reveals the path from that key to the tree's root. This page covers a bank built entirely on Starknet's Poseidon. It states what it costs, how it works, what stops a key from being used twice and what does not, and what is still unmeasured. Every number comes from the paired harness of this repository unless the row says otherwise.

Status: NON-STANDARD and unreviewed. These are benchmark accounts with no backup key and no off-chain signatures.

## Result

L2 gas is measured inside `validate` by paired subtraction (`efficiency_baseline.json`). A payment also pays for its signature as calldata. This repository prices that at 5,120 L2 gas per felt, the constant used in every other table here.

| Account | Validate L2 gas | Signature felts | Validate plus calldata | Cairo steps | Poseidon calls |
|---|--:|--:|--:|--:|--:|
| ECDSA (Stark curve), today's accounts | 160,795 | 2 | 171,035 | 1,437 | 0 |
| **Poseidon bank, nonce-tied** (`PBank4NonceAccount`) | **575,201** | **43** | **795,361** | 4,444 | 211 |
| Poseidon bank, indexed (`PBank4IndexAccount`) | 673,721 | 44 | 899,001 | 5,472 | 211 |
| Poseidon bank, 3-bit chains (`PBank3NonceAccount`) | 722,018 | 54 | 998,498 | 6,142 | 148 |
| BLAKE2s bank (HSS, 4-bit WOTS+C, heights 10/10) | 3,963,874 | 43 | 4,184,034 | 29,281 | 0 |
| BLAKE2s ratchet (the deployable account) | 3,627,282 | 38 | 3,821,842 | 26,709 | 0 |
| SLH-DSA 128-24 Poseidon, stateless | 2,551,550 | 241 | 3,785,470 | | |
| SLH-DSA-128s BLAKE2s, stateless | 31,827,204 | 491 | 34,341,124 | | |

- Once every 256 payments, a switch transaction installs the next bank: 1,048,571 L2 gas and 87 felts (`bench_validate_pbank4_switch`). It replaces one normal payment, so spread over 256 payments it adds about 2,700 L2 gas each, calldata included.
- So one payment costs about 0.80M L2 gas with the nonce-tied Poseidon bank, against 0.17M for ECDSA: about 4.7 times ECDSA.
- Like for like, the indexed Poseidon bank (0.90M with calldata) costs 4.7 times less than the indexed BLAKE2s bank of the same shape (4.18M). The nonce-tied form saves a further 0.10M by not writing storage.
- Stateless SLH-DSA 128-24 over Poseidon costs 3.79M with calldata, 4.7 times the nonce-tied bank, and needs no state. It allows at most 2^24 signatures per key.
- The Cairo steps and Poseidon calls are for the whole `validate` of the measured test. A bare verification (`poseidon_wots_verify`) is 411,061 L2 gas, 2,872 steps and 211 Poseidon permutations.

## How it works

The hash is the felt-native Poseidon tweakable hash of [`reference/slh_dsa/POSEIDON_CONSTRUCTION.md`](reference/slh_dsa/POSEIDON_CONSTRUCTION.md), unchanged: the same 123-bit address packed under a 128-bit public seed in the capacity element, and the same F, H and T. Only the one-time encoding and the stateful use differ from FIPS 205.

**Keys.** Two levels of trees under one public key `(seed, top_root)`:

- Bank `b` is layer 0, tree `b`: 1,024 one-time keys.
- The top tree is layer 1, tree 0: 1,024 one-time keys. Its leaf `b` signs bank `b`'s root, once.

**One-time keys: WOTS+C over Poseidon.** A key has 32 chains of 15 steps. One chain step is one Poseidon permutation, `v' = P(v, 0, tweak(chain i, step j))[0]`.

- The signed digest is `Q = P(m, C, TAG_Q)[0]`, where `m = poseidon_hash_span([TAG_PAY, seed, bank_root, b, q, tx_hash])` and `C` is a counter the signer grinds.
- `Q`'s 32 low nibbles must sum to exactly 300, so no checksum chains are needed. The signer tries about 2^9.8 values of `C` (about 900 permutations).
- The verifier completes every chain to its top: 480 − 300 = 180 permutations, always. It then hashes the 32 tops into the leaf (16 permutations) and climbs 10 path nodes (10 permutations).

**Signatures.**

```text
normal (nonce-tied)   [C, y[0..32], path[0..10]]                      43 felts
normal (indexed)      [q, C, y[0..32], path[0..10]]                   44 felts
switch                [bank_root, C_top, y_top[0..32], path_top[0..10], <normal>]
```

**Two ways to stop a key from verifying twice.**

- **Nonce-tied** ([`PBank4NonceAccount`](crates/bench_targets/src/pbank.cairo)). The transaction nonce `n` picks the bank `b = n / 256` and the key `q = (n mod 256) * 4 + (C mod 4)`. The protocol accepts each nonce once, so the account writes nothing on a normal payment. It stores only the seed, the top root and each installed bank's root.
- **Indexed** ([`PBank4IndexAccount`](crates/bench_targets/src/pbank.cairo)). This is the literal "bank" design: the signature names its key, and the account stores the lowest key it still accepts. That costs 98,520 more L2 gas than nonce-tied (the write and the extra reads), plus one more state diff per payment in L1 data gas.

Each nonce has 4 keys, so a device can re-sign a payment (a fee bump, a retry) with a fresh key.

**The switch.** A switch carries the top tree's signature on the new bank's root, then the payment. The top message is `(seed, top_root, b, bank_root)`. It is the same for every attempt at bank `b`, so re-signing a switch repeats the same signature and reveals nothing new. The top tree is the hash-only root of the account: no other kind of key exists.

## What a nonce stops, and what it does not

**What it stops.** A signature made for nonce `n` names key `q(n)`. It cannot verify at any other nonce (`test_pbank4_rejects_other_nonce`). Once a transaction at nonce `n` lands, every key of nonce `n` is dead, because the protocol will not accept nonce `n` again.

**What it does not stop.** The account cannot see how many messages the device signed with one key. If the device signs two different messages with the same key, for example a retry after a crash that lost its counter, both signatures are valid (`test_pbank4_reuse_pair_both_verify`). Each one reveals every chain at a different position. An attacker who collects them knows every chain from the lower of the two positions upward, and can then search for a payment of its own whose digits all sit at or above those positions.

**Measured.** We ran it. At nonce 3 the device signed 4 different payments with one key. From those 4 signatures alone, [`scripts/forge_pbank.py`](scripts/forge_pbank.py) found a signature for an attacker's own payment at the same nonce after 117,779,870 digest tries (about 2^26.8, against 1.49 × 10^8 expected for these 4 signatures). That took about 90 seconds on a 12-core laptop that was also running other jobs. The account accepts the forged payment (`test_pbank4_forgery_from_reused_key`).

- A run with 3 signatures on one key, where 2^29.8 tries were expected, was stopped after 197 CPU-minutes without a hit. By the laptop's measured rate that is about 1 to 3 times its expected work. It was not repeated.
- For 2 signatures, the model in [`reference/poseidon_bank/reuse_model.py`](reference/poseidon_bank/reuse_model.py) puts the median at about 2^45 tries (2^38.5 to 2^56 across random messages). That is out of reach for a laptop but not a safety margin. It is modelled, not measured.
- A higher digit sum makes this harder: at `S = 335`, the model's median for 2 signatures is about 2^52.

**When a leaked key can be used.** In the nonce-tied account, the reused key belongs to one nonce. The attacker's payment has to land at that nonce before any of the device's own payments does. Once one lands, the key is dead. So the attack needs the nonce to stay open, for example while the device's retries are stuck. In the indexed account, a leaked key stays valid until the device signs with a later key, because only `next_index` retires it.

**What closes it.** One rule on the device: keep a counter per nonce, and save it before releasing a signature. Each nonce has 4 keys, so a device that follows the rule can retry 3 times without reuse. After a restore from a seed, the device cannot know which keys of the current nonce it released. In that case it must not sign at that nonce with the bank. This benchmark account has no way out of that state; a deployable account would need a stateless backup key, as the BLAKE2s ratchet has.

## Signer and verifier trade

The digit sum `S` moves work between the signer and the verifier. The verifier walks `480 − S` steps. The signer grinds about `1 / P(sum = S)` digests. From [`reference/poseidon_bank/model.py`](reference/poseidon_bank/model.py):

| S | Signer grind | Verifier chain steps |
|--:|--:|--:|
| 270 | 2^7.0 | 210 |
| **300** (PB4) | **2^9.8** | **180** |
| 315 | 2^12.0 | 165 |
| 330 | 2^14.8 | 150 |

Each verifier step saved is about 1,150 L2 gas. A higher `S` also makes key reuse harder to exploit. The measured set uses 300, so the grind (about 900 permutations) stays close to the cost of making the key (528 permutations).

On Starknet, calldata dominates the rest. One signature felt costs 5,120 L2 gas, about four chain steps. So fewer, longer chains do not pay: 3-bit chains (PB3) need 148 Poseidon calls instead of 211, but 54 felts instead of 43, and cost more in total.

## Prover cost: what is measured and what is not

The number a prover cares about is prove time per payment. It has **not** been measured here yet.

Measured instead: the execution trace of one bare verification, as a Cairo program (`scarb execute --print-resource-usage`, verification run 1 and 3 times, difference halved):

| Verification | Cairo steps | Poseidon builtin | Range checks | Other |
|---|--:|--:|--:|---|
| Poseidon bank (PB4) | 2,522 | 211 | 162 | |
| Poseidon bank (PB3) | 3,675 | 148 | 259 | |
| SLH-DSA 128-24 Poseidon, stateless | 15,081 | 320 | 1,084 | |
| BLAKE2s bank (HSS 4-bit) | 24,177 | | 4,086 | BLAKE2s opcodes, counted in steps |
| BLAKE2s ratchet | 21,915 | | 3,676 | BLAKE2s opcodes, counted in steps |
| SLH-DSA 128-24 BLAKE2s | 52,276 | | 11,778 | bitwise 16 |
| SLH-DSA-128s BLAKE2s | 198,188 | | 42,153 | bitwise 16 |
| Falcon-512 (Poseidon hash-to-point) | 95,428 | 19 | 18,514 | |

These counts do not rank the schemes by proving cost, because a Poseidon call, a BLAKE2s opcode and a plain Cairo step each cost the prover a different amount. Stwo works over the 31-bit Mersenne field, so a permutation over Starknet's 252-bit field is emulated there, while BLAKE2s is a native opcode. One break-even follows from the table. The BLAKE2s bank runs 21,655 more Cairo steps than the Poseidon bank, which makes 211 Poseidon calls instead: about 100 steps per call. If proving one Poseidon call costs less than proving about 100 Cairo steps, the Poseidon bank is also the cheaper one to prove. Range checks and the BLAKE2s opcodes' own weight are left out of that count. Only a Stwo run settles it. Two points hold either way:

- The Poseidon bank needs 211 permutations, 2,522 steps and 43 felts per payment. Stateless SLH-DSA 128-24 over the same Poseidon needs 320 permutations, 15,081 steps and 241 felts, allows at most 2^24 signatures per key, and has no state to track. So it is about 1.5 times the hashing of the bank and 6 times the steps, not orders of magnitude more.
- A claim that a hash-based signature costs more to prove than ML-DSA needs both measured on the same prover. This repository has no ML-DSA verifier yet.

## Security notes

- **Not a standard.** WOTS+C is not in FIPS 205 or SP 800-208, and NIST has not analysed Poseidon. The claim is the one in `POSEIDON_CONSTRUCTION.md`: the structure and parameters of category 1, with a hash whose design target is 128 bits.
- **The digest is 128 bits.** A forgery from one signature needs a second digest with the same 128 bits under the same key, address and tweak: 2^128 work classically, 2^64 with Grover, the same level as SLH-DSA-128. Every key's tweaks include the seed, the layer, the tree and the key index, so signatures under different keys give no multi-target advantage.
- **Domain separation.** Payment and top messages start with distinct tags. The digest permutation's capacity `TAG_Q` is below 2^60, and every tweak is at least 2^60, so it never equals a tweak.
- **The seed** must be below 2^128 (checked in the constructor), so the tweak packing stays injective.

## Reproduce

```sh
python3 scripts/gen_pbank_fixture.py          # builds every tree in full, signs and checks the fixtures
snforge test -p pqbench_poseidon_wots         # bare verification
snforge test -p pqbench_targets pbank         # accounts: flow, rejections, benches
python3 scripts/forge_pbank.py 3              # the key-reuse forgery (needs the grinder below)
cargo build --release --manifest-path reference/poseidon_bank/grind/Cargo.toml
```

## Claim, code and test

| Claim | Code | Test |
|---|---|---|
| Cairo accepts the reference signer's signatures | `bank::pay_root`, `bank::top_bank_root` | `test_pbank4_flow`, `test_pbank3_flow`, `bench_verify_poseidon_wots` |
| A normal payment writes nothing | `PBank4NonceAccount::validate` | `test_pbank4_normal_writes_nothing` |
| A signature only verifies at its own nonce | `split_nonce`, `pay_checked` | `test_pbank4_rejects_other_nonce` |
| A fee bump uses a fresh key of the same nonce | `spare_index` | `test_pbank4_flow` (nonce 2, keys 0 and 1) |
| A changed message, chain value, path node or spare index fails | `pay_root` | `test_pbank4_rejects_wrong_message`, `_flipped_chain_value`, `_flipped_path_node`, `_changed_spare_index` |
| A bank installs once, only with the top tree's signature | `check_switch` | `test_pbank4_rejects_reinstalling_bank`, `_switch_with_wrong_bank_root`, `_switch_top_for_other_bank` |
| A bank past the top tree's 1,024 leaves fails | `top_bank_root` | `test_pbank4_rejects_bank_past_top_tree` |
| A payment needs its bank installed | `PBank4NonceAccount::validate` | `test_pbank4_rejects_normal_before_switch`, `_bank1_normal_before_switch1` |
| The indexed account never accepts a key twice | `validate_indexed` | `test_pbank4_index_rejects_used_leaf` |
| Reusing a key lets an attacker forge | `scripts/forge_pbank.py` | `test_pbank4_forgery_from_reused_key` |
