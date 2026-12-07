# Felt-native SLH-DSA tweakable hash from Starknet's Poseidon

Status: NON-STANDARD. Written 7 Dec 2026 for a cryptographer's review. Nothing here is
deployed. It diverges from the Starknet L1's SLH-BLAKE2s hash, so a key made for this
construction cannot be used with the L1's scheme. Code: `crates/slh_dsa/src/poseidon.cairo` (verifier) and
`work/poseidon_ref.py` + `work/slh_generic.py` (reference signer and verifier).

## What stays the same

The FIPS 205 algorithms are unchanged: WOTS+ chains, XMSS trees, FORS, the hypertree,
the address fields and their values, the order of the signature, and the parameter sets.
Two parameter sets are supported:

| set | n | h | d | h' | a | k | lg_w | m | values per signature |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| FIPS 205 128s | 16 | 63 | 7 | 9 | 12 | 14 | 4 | 30 | 491 |
| SP 800-230 ipd 128-24 | 16 | 22 | 1 | 22 | 24 | 6 | 2 | 21 | 241 |

Only the functions F, H, T_l, PRF, PRF_msg and H_msg change, and the type of an "n-byte
value".

## Notation

- p = 2^251 + 17 * 2^192 + 1, the Starknet field.
- P(s0, s1, s2) is the Hades permutation of Starknet's Poseidon: width 3, S-box x^3,
  8 full rounds and 83 partial rounds, the round constants and MDS matrix of
  `core::poseidon::hades_permutation` (identical to cairo-lang and starknet-rs).
  P(.)[0] is the first output element.
- poseidon_hash_many(x_1..x_k) is Starknet's sponge: append 1, then 0 if needed to reach an
  even length; state (0, 0, 0); for each pair add it into (s0, s1) and apply P; output s0.
  It equals Cairo's `poseidon_hash_span`.
- Rate is (s0, s1). Capacity is s2.

## Values

- Every tree node, chain value, FORS secret value, R and PK.root is one field element
  (a "full-felt value", about 251 bits).
- PK.seed and SK.seed and SK.prf are 128-bit integers. The verifier rejects a PK.seed
  at or above 2^128.
- The WOTS+ key at each layer signs the low 128 bits of the node below it, read as 16
  big-endian bytes. So len1, len2 and the checksum are exactly those of n = 16.

## The address tweak

The address fields are packed into 123 bits, and PK.seed sits above them:

```
tweak(ADRS) = PK.seed * 2^123 + layer * 2^119 + tree * 2^63 + (type + 1) * 2^60
              + keypair * 2^36 + w2 * 2^28 + w3
```

| field | bits | largest value used (128s / 128-24) |
|---|--:|---|
| w3: hash address or tree index | 28 | 57,343 / 100,663,295 (< 2^27) |
| w2: chain address or tree height | 8 | 34 / 67 |
| keypair | 24 | 511 / 4,194,303 |
| type + 1 | 3 | 7 (types 0..6) |
| tree | 56 | 2^54 - 1 / 0 |
| layer | 4 | 6 / 0 |
| PK.seed | 128 | 2^128 - 1 |

The total is 251 bits, so the tweak is below 2^251 < p and the map from
(PK.seed, ADRS) to the tweak is injective for every address either parameter set uses.
The reference asserts the field ranges on every call. Storing type + 1 keeps every tweak
at or above 2^60, so a tweak never equals the capacity values 0, 1 or 2 that Starknet's own
`poseidon_hash_many`, `poseidon_hash_single` and `poseidon_hash` start from.

## The functions

```
F(PK.seed, ADRS, m)        = P(m, 0, tweak(ADRS))[0]
H(PK.seed, ADRS, l, r)     = P(l, r, tweak(ADRS))[0]
T_l(PK.seed, ADRS, v_1..v_l):
    (s0, s1, s2) = (0, 0, tweak(ADRS))
    for each pair (v_{2i-1}, v_{2i}):  (s0, s1, s2) = P(s0 + v_{2i-1}, s1 + v_{2i}, s2)
    if l is odd, the last value is paired with 0
    output s0
PRF(PK.seed, SK.seed, ADRS) = P(SK.seed, 0, tweak(ADRS))[0]     (signer only)
PRF_msg(SK.prf, opt_rand, M) = poseidon_hash_many(TAG_PRF_MSG, SK.prf, opt_rand, M)   (signer only)
H_msg(R, PK.seed, PK.root, M) = poseidon_hash_many(TAG_H_MSG, R, PK.seed, PK.root, M) mod 2^(8m)
```

- TAG_H_MSG is the ASCII string "SLH-DSA-Poseidon-H_msg" read as a big-endian integer;
  TAG_PRF_MSG is "SLH-DSA-Poseidon-PRF_msg".
- M is the 252-bit transaction hash, as one felt. There is no byte prefix; the tag plays
  the role of the FIPS 205 pure-interface prefix with an empty context.
- The H_msg digest is the low 8m bits (240 bits for 128s, 168 bits for 128-24), read as m
  big-endian bytes and split exactly as FIPS 205 does: md, then idx_tree bytes, then
  idx_leaf bytes.
- Every call costs one permutation, except T_l (ceil(l/2) permutations: 18 for the
  35-value WOTS+ key of 128s, 34 for the 68-value key of 128-24, 7 and 3 for the FORS
  roots) and H_msg (3).

## Domain separation

- Between calls inside one key: every F, H and T call has a distinct address, as in
  FIPS 205, and the address is in the capacity. F and H share the address types
  WOTS_HASH/TREE/FORS_TREE only where FIPS 205 does, and are then separated by the
  height or hash address, as in FIPS 205.
- Between keys: PK.seed is in every tweak, as FIPS 205 puts it in every call.
- Between T_l of different lengths: within one parameter set each address type has one
  fixed length (len for WOTS_PK, k for FORS_ROOTS), so zero-completion of an odd block
  cannot make two different inputs of the same type collide.
- Between the tweakable functions and H_msg / PRF_msg: these use Starknet's standard
  sponge with capacity 0 and a distinct tag as their first input.
- Between this scheme and other uses of Poseidon on Starknet (for example transaction
  hashes): the tweakable functions never start from capacity 0, 1 or 2. H_msg and
  PRF_msg start with their tags.

## Width of a hash value: why full felts, and why this is category 1

The choice was between truncating every output to 128 bits (exactly n = 16) and keeping
the full field element.

Chosen: full-felt values, with a 128-bit PK.seed and 128-bit signed WOTS+ messages.

Reasons:

1. On Starknet a value costs one felt of calldata either way. Truncating would not make
   signatures smaller on chain, only off chain (3,856 bytes instead of 7,712 bytes for
   128-24 if each felt is sent as 32 bytes).
2. Truncation costs gas: about one range-checked split per call, which is more than the
   permutation itself (491 gas) in steps and range checks.
3. A wider value is never weaker for the properties FIPS 205 relies on (PRF, and the
   multi-target second-preimage and undetectability properties of F, H and T).

Security level, stated plainly:

- The parts that set the level are unchanged from n = 16: the WOTS+ key signs 128 bits,
  FORS indices come from k * a bits of the digest, and PK.seed is 128 bits. So the
  generic attacks FIPS 205 counts for n = 16 apply, at their n = 16 cost.
- Every other value is about 251 bits, so the generic preimage and second-preimage
  attacks on F, H and T cost about 2^251 classically and 2^125 with Grover. This is
  above what n = 16 gives.
- The ceiling is Poseidon itself. Starknet's instance was chosen for 128-bit security,
  and the sponge with a 251-bit capacity has a generic bound of about 2^125 for
  inner-state collisions in multi-block calls (T_l and H_msg). A collision in T_l is
  not by itself a forgery in SLH-DSA; the scheme needs target-collision-type properties.
- So the claim is "FIPS 205 category 1 structure and parameters, with a hash whose design
  target is 128-bit security". It is NOT a NIST category 1 claim. NIST has not analysed
  Poseidon, and recent algebraic attacks on round-reduced Poseidon instances are the main
  open risk. A cryptographer should check the Starknet Poseidon round counts against the
  latest attacks before anyone relies on this.

## Where this differs from prior designs

- FIPS 205 puts PK.seed in a full first block and the address in the message. Here both
  go into the one capacity element. This is how the Poseidon paper recommends domain
  separation (encode it in the initial capacity value), and it lets F and H cost one
  permutation each.
- Ethereum's leanSig/hash-sig work also builds tweakable hashes from Poseidon2 with the
  public parameter and tweak as field elements. That design was not reviewed here.

## Known-answer checks

- `python3 work/poseidon_ref.py` checks the Python permutation against three published
  vectors (lambdaworks / starknet-types-core test suites).
- `test_poseidon_kat` in `crates/slh_dsa/tests/tiny.cairo` checks Cairo's
  `hades_permutation` and `poseidon_hash_span` on five inputs (nine output values) against
  what the Python reference computed. One of those inputs is also a published vector. It
  passes, so the Python reference reproduces Cairo's Poseidon on those inputs.
- Every Poseidon signature fixture is made by the Python reference and accepted by Cairo,
  which checks the whole construction end to end (packing, sponge, digest split).
