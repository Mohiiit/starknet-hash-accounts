//! SLH-DSA verification (FIPS 205, Algorithms 8, 11, 12, 17, 20 and 24), generic over the
//! parameter set ([`crate::params::SlhParams`]) and the tweakable-hash backend
//! ([`crate::hash::TweakableHash`]).
//!
//! Felt encoding: every n-byte value (R, FORS secret values, authentication-path nodes,
//! WOTS+ chain values, PK.seed, PK.root) is one felt. For the byte backends the felt holds
//! a 128-bit integer whose four 32-bit limbs, most significant first, are the value's four
//! words in the backend's native order (big-endian words for SHA-256, little-endian words
//! for BLAKE2s), and a felt at or above 2^128 is rejected. For the Poseidon backend a value
//! is any felt and PK.seed must be below 2^128. The public key is `[PK.seed, PK.root]`
//! (2 felts) and the signature is the `SIG_FELTS` values in FIPS 205 order:
//! `R || SIG_FORS || SIG_HT`.

use crate::hash::TweakableHash;
use crate::params::SlhParams;

/// Number of felts in a public key (PK.seed, PK.root).
pub const PK_FELTS: u32 = 2;

// FIPS 205 address types.
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;

/// Verifies a signature over a 252-bit message hash. The byte backends use the FIPS 205
/// pure interface with an empty context, `M' = 0x00 || 0x00 || M` with `M` the 32-byte
/// big-endian encoding of `message_hash`; the Poseidon backend hashes the felt itself.
pub fn verify_felt<
    P,
    T,
    impl PP: SlhParams<P>,
    impl H: TweakableHash<T>,
    +Drop<H::Value>,
    +Copy<H::Value>,
    +Drop<H::Ctx>,
    +Drop<H::Base>,
    +Drop<H::Msg>,
>(
    message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>,
) -> bool {
    verify_internal::<P, T>(H::encode_message(message_hash), public_key, signature)
}

/// `slh_verify_internal` (FIPS 205 Algorithm 20) over the already-encoded message `msg`.
pub fn verify_internal<
    P,
    T,
    impl PP: SlhParams<P>,
    impl H: TweakableHash<T>,
    +Drop<H::Value>,
    +Copy<H::Value>,
    +Drop<H::Ctx>,
    +Drop<H::Base>,
    +Drop<H::Msg>,
>(
    msg: H::Msg, public_key: Span<felt252>, signature: Span<felt252>,
) -> bool {
    if public_key.len() != PK_FELTS || signature.len() != PP::SIG_FELTS {
        return false;
    }
    match verify_inner::<P, T>(@msg, public_key, signature) {
        Some(ok) => ok,
        None => false,
    }
}

fn verify_inner<
    P,
    T,
    impl PP: SlhParams<P>,
    impl H: TweakableHash<T>,
    +Drop<H::Value>,
    +Copy<H::Value>,
    +Drop<H::Ctx>,
    +Drop<H::Base>,
>(
    msg: @H::Msg, public_key: Span<felt252>, mut sig: Span<felt252>,
) -> Option<bool> {
    let pk_seed = H::decode_seed(*public_key.at(0))?;
    let pk_root = H::decode(*public_key.at(1))?;
    let r = H::decode(*sig.pop_front()?)?;

    // digest = md || idx_tree bytes || idx_leaf bytes (FIPS 205 Algorithm 20, lines 7-12).
    let (md, tail) = H::h_msg::<P>(r, pk_seed, pk_root, msg);
    let (tree_part, leaf_part) = DivRem::div_rem(tail, PP::LEAF_BYTES_POW.try_into().unwrap());
    let idx_leaf: u32 = (leaf_part % PP::POW_HP.into()).try_into().unwrap();
    let idx_tree: u64 = (tree_part % PP::POW_TREE).try_into().unwrap();
    let md = if PP::MD_UNUSED_POW == 1 {
        md
    } else {
        md / PP::MD_UNUSED_POW
    };
    // md is k * a bits; FORS index 0 is the most significant a bits. Collected from the
    // least significant end, so they are read back with `pop_back`.
    let pow_a: u256 = PP::POW_A.into();
    let pow_a_nz: NonZero<u256> = pow_a.try_into().unwrap();
    let mut indices: Array<u32> = array![];
    let mut md = md;
    let mut i: u32 = 0;
    while i != PP::K {
        let (q, idx) = DivRem::div_rem(md, pow_a_nz);
        indices.append(idx.low.try_into().unwrap());
        md = q;
        i += 1;
    }

    let ctx = H::init(pk_seed);

    // FORS: k trees of height a (Algorithm 17).
    let fors_base = H::base(@ctx, 0, idx_tree, FORS_TREE, idx_leaf);
    let mut roots: Array<H::Value> = array![];
    let mut idx_span = indices.span();
    let mut t: u32 = 0;
    while let Some(idx) = idx_span.pop_back() {
        let sk = H::decode(*sig.pop_front()?)?;
        let mut w3 = t * PP::POW_A + *idx;
        let mut node = H::f(@ctx, @fors_base, 0, w3, sk);
        if H::fused_climb() {
            node = H::climb(@ctx, @fors_base, node, w3, PP::A, ref sig)?;
        } else {
            let mut j: u32 = 0;
            while j != PP::A {
                let auth = H::decode(*sig.pop_front()?)?;
                let (q, bit) = DivRem::div_rem(w3, 2_u32.try_into().unwrap());
                w3 = q;
                node =
                    if bit == 0 {
                        H::h(@ctx, @fors_base, j + 1, w3, node, auth)
                    } else {
                        H::h(@ctx, @fors_base, j + 1, w3, auth, node)
                    };
                j += 1;
            }
        }
        roots.append(node);
        t += 1;
    }
    let roots_base = H::base(@ctx, 0, idx_tree, FORS_ROOTS, idx_leaf);
    let mut node = H::t(@ctx, @roots_base, roots.span());

    // Hypertree: d XMSS layers of height h' (Algorithms 12 and 11 via 8).
    let mut tree = idx_tree;
    let mut leaf = idx_leaf;
    let mut layer: u32 = 0;
    while layer != PP::D {
        if layer != 0 {
            let (q, r) = DivRem::div_rem(tree, PP::POW_HP.try_into().unwrap());
            tree = q;
            leaf = r.try_into().unwrap();
        }

        // WOTS+ public key from signature (Algorithm 8).
        node =
            if H::fused_wots::<P>() {
                H::wots_pk::<P>(@ctx, layer, tree, leaf, node, ref sig)?
            } else {
                let digits = wots_digits::<P>(H::wots_msg(node));
                let wots_base = H::base(@ctx, layer, tree, WOTS_HASH, leaf);
                let mut tmp: Array<H::Value> = array![];
                let mut chain: u32 = 0;
                for digit in digits {
                    let v = H::decode(*sig.pop_front()?)?;
                    tmp.append(H::chain(@ctx, @wots_base, chain, v, digit, PP::W - 1));
                    chain += 1;
                }
                let pk_base = H::base(@ctx, layer, tree, WOTS_PK, leaf);
                H::t(@ctx, @pk_base, tmp.span())
            };

        // XMSS root from the authentication path.
        let tree_base = H::base(@ctx, layer, tree, TREE, 0);
        if H::fused_climb() {
            node = H::climb(@ctx, @tree_base, node, leaf, PP::HP, ref sig)?;
        } else {
            let mut w3 = leaf;
            let mut k: u32 = 0;
            while k != PP::HP {
                let auth = H::decode(*sig.pop_front()?)?;
                let (q, bit) = DivRem::div_rem(w3, 2_u32.try_into().unwrap());
                w3 = q;
                node =
                    if bit == 0 {
                        H::h(@ctx, @tree_base, k + 1, w3, node, auth)
                    } else {
                        H::h(@ctx, @tree_base, k + 1, w3, auth, node)
                    };
                k += 1;
            }
        }
        layer += 1;
    }
    Some(H::equal(node, pk_root))
}

/// The WOTS+ public key from a signature (FIPS 205 Algorithm 8) through the generic
/// [`TweakableHash`] methods: the digits of `node`, each chain completed from its signature
/// value, then `T_len` over the chain ends. Reads `len` felts from the front of `sig`.
pub fn wots_pk_generic<
    P,
    T,
    impl PP: SlhParams<P>,
    impl H: TweakableHash<T>,
    +Drop<H::Value>,
    +Copy<H::Value>,
    +Drop<H::Base>,
>(
    ctx: @H::Ctx, layer: u32, tree: u64, leaf: u32, node: H::Value, ref sig: Span<felt252>,
) -> Option<H::Value> {
    let digits = wots_digits::<P>(H::wots_msg(node));
    let wots_base = H::base(ctx, layer, tree, WOTS_HASH, leaf);
    let mut tmp: Array<H::Value> = array![];
    let mut chain: u32 = 0;
    for digit in digits {
        let v = H::decode(*sig.pop_front()?)?;
        tmp.append(H::chain(ctx, @wots_base, chain, v, digit, PP::W - 1));
        chain += 1;
    }
    let pk_base = H::base(ctx, layer, tree, WOTS_PK, leaf);
    Some(H::t(ctx, @pk_base, tmp.span()))
}

/// The root of a Merkle tree from leaf `node` at index `index` through the generic
/// [`TweakableHash::h`]: reads `height` authentication nodes from the front of `sig`.
pub fn climb_generic<T, impl H: TweakableHash<T>, +Drop<H::Value>, +Copy<H::Value>>(
    ctx: @H::Ctx, base: @H::Base, node: H::Value, index: u32, height: u32, ref sig: Span<felt252>,
) -> Option<H::Value> {
    let mut node = node;
    let mut w3 = index;
    let mut k: u32 = 0;
    while k != height {
        let auth = H::decode(*sig.pop_front()?)?;
        let (q, bit) = DivRem::div_rem(w3, 2_u32.try_into().unwrap());
        w3 = q;
        node =
            if bit == 0 {
                H::h(ctx, base, k + 1, w3, node, auth)
            } else {
                H::h(ctx, base, k + 1, w3, auth, node)
            };
        k += 1;
    }
    Some(node)
}

/// The `len1 + len2` WOTS+ digits of the 16-byte message `m` (a big-endian integer):
/// `len1` base-w digits, most significant first, then the base-w digits of the checksum
/// `sum(w - 1 - digit)`, most significant first (FIPS 205 Algorithm 8, lines 1-7; the
/// left shift there only aligns the checksum to whole bytes and selects the same digits).
fn wots_digits<P, impl PP: SlhParams<P>>(m: u128) -> Array<u32> {
    let w: u128 = PP::W.into();
    let w_nz: NonZero<u128> = w.try_into().unwrap();
    // The checksum is accumulated as sum(digit) and converted once: csum = len1 (w - 1) - sum.
    let mut low_first: Array<u32> = array![];
    let mut x = m;
    let mut sum: u128 = 0;
    let mut i: u32 = 0;
    while i != PP::LEN1 {
        let (q, d) = DivRem::div_rem(x, w_nz);
        low_first.append(d.try_into().unwrap());
        sum += d;
        x = q;
        i += 1;
    }
    let max: u128 = (PP::LEN1 * (PP::W - 1)).into();
    let mut c = max - sum;
    let mut csum_low_first: Array<u32> = array![];
    let mut j: u32 = 0;
    while j != PP::LEN2 {
        let (q, d) = DivRem::div_rem(c, w_nz);
        csum_low_first.append(d.try_into().unwrap());
        c = q;
        j += 1;
    }
    let mut digits: Array<u32> = array![];
    let mut s = low_first.span();
    while let Some(d) = s.pop_back() {
        digits.append(*d);
    }
    let mut s = csum_low_first.span();
    while let Some(d) = s.pop_back() {
        digits.append(*d);
    }
    digits
}
