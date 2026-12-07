"""Starknet Poseidon (Hades permutation) in pure Python, plus the felt-native SLH-DSA
tweakable hash built from it. The construction is specified in POSEIDON_CONSTRUCTION.md.

`hades(s0, s1, s2)` must equal Cairo's `core::poseidon::hades_permutation`; `hash_many`
must equal `core::poseidon::poseidon_hash_span`. `python3 poseidon_ref.py` checks three
published vectors. The Cairo test `test_poseidon_kat` in crates/slh_dsa/tests/tiny.cairo
checks Cairo against values this module computed on five inputs.
"""
from poseidon_constants import ROUND_CONSTANTS

P = 2**251 + 17 * 2**192 + 1
N_FULL = 8
N_PARTIAL = 83


def _mix(s0, s1, s2):
    t = s0 + s1 + s2
    return (t + 2 * s0) % P, (t - 2 * s1) % P, (t - 3 * s2) % P


def hades(s0, s1, s2):
    """The Hades permutation of Starknet's Poseidon (width 3, x^3, 8 full + 83 partial)."""
    r = 0
    for _ in range(N_FULL // 2):
        c = ROUND_CONSTANTS[r]
        s0, s1, s2 = pow(s0 + c[0], 3, P), pow(s1 + c[1], 3, P), pow(s2 + c[2], 3, P)
        s0, s1, s2 = _mix(s0, s1, s2)
        r += 1
    for _ in range(N_PARTIAL):
        c = ROUND_CONSTANTS[r]
        s0, s1, s2 = (s0 + c[0]) % P, (s1 + c[1]) % P, pow(s2 + c[2], 3, P)
        s0, s1, s2 = _mix(s0, s1, s2)
        r += 1
    for _ in range(N_FULL // 2):
        c = ROUND_CONSTANTS[r]
        s0, s1, s2 = pow(s0 + c[0], 3, P), pow(s1 + c[1], 3, P), pow(s2 + c[2], 3, P)
        s0, s1, s2 = _mix(s0, s1, s2)
        r += 1
    return s0, s1, s2


def hash_many(values):
    """Starknet `poseidon_hash_many` / Cairo `poseidon_hash_span`: pad with 1 then 0s to an
    even length, absorb two felts per permutation into (s0, s1), return s0."""
    v = [x % P for x in values] + [1]
    if len(v) % 2:
        v.append(0)
    s0 = s1 = s2 = 0
    for i in range(0, len(v), 2):
        s0, s1, s2 = hades((s0 + v[i]) % P, (s1 + v[i + 1]) % P, s2)
    return s0


# ---------------------------------------------------------------------------------------
# Felt-native SLH-DSA tweakable hash (see POSEIDON_CONSTRUCTION.md).
# ---------------------------------------------------------------------------------------

# Bit widths of the packed address, least significant field first.
W3_BITS, W2_BITS, KP_BITS, TYPE_BITS, TREE_BITS, LAYER_BITS = 28, 8, 24, 3, 56, 4
ADRS_BITS = W3_BITS + W2_BITS + KP_BITS + TYPE_BITS + TREE_BITS + LAYER_BITS  # 123
SEED_BITS = 128
assert ADRS_BITS + SEED_BITS == 251

# Tags for the two message functions (placed in the rate, hashed with poseidon_hash_many).
TAG_H_MSG = int.from_bytes(b"SLH-DSA-Poseidon-H_msg", "big")
TAG_PRF_MSG = int.from_bytes(b"SLH-DSA-Poseidon-PRF_msg", "big")


def pack_adrs(layer, tree, typ, keypair, w2, w3):
    """The 123-bit packed address. The type is stored as type + 1 (1..7)."""
    assert 0 <= layer < 1 << LAYER_BITS and 0 <= tree < 1 << TREE_BITS
    assert 0 <= typ < 7 and 0 <= keypair < 1 << KP_BITS
    assert 0 <= w2 < 1 << W2_BITS and 0 <= w3 < 1 << W3_BITS
    v = layer
    v = (v << TREE_BITS) | tree
    v = (v << TYPE_BITS) | (typ + 1)
    v = (v << KP_BITS) | keypair
    v = (v << W2_BITS) | w2
    v = (v << W3_BITS) | w3
    return v


def tweak(pk_seed, adrs_packed):
    """The capacity element: PK.seed (128 bits) above the 123-bit packed address."""
    assert 0 <= pk_seed < 1 << SEED_BITS
    return (pk_seed << ADRS_BITS) | adrs_packed


def F(pk_seed, adrs_packed, m):
    return hades(m % P, 0, tweak(pk_seed, adrs_packed))[0]


def H(pk_seed, adrs_packed, left, right):
    return hades(left % P, right % P, tweak(pk_seed, adrs_packed))[0]


def T(pk_seed, adrs_packed, values):
    """Fixed-length sponge, rate 2, capacity initialised to the tweak; an odd final block
    is completed with 0. Output s0."""
    v = [x % P for x in values]
    if len(v) % 2:
        v.append(0)
    s0, s1, s2 = 0, 0, tweak(pk_seed, adrs_packed)
    for i in range(0, len(v), 2):
        s0, s1, s2 = hades((s0 + v[i]) % P, (s1 + v[i + 1]) % P, s2)
    return s0


def PRF(pk_seed, sk_seed, adrs_packed):
    return hades(sk_seed % P, 0, tweak(pk_seed, adrs_packed))[0]


def PRF_msg(sk_prf, opt_rand, msg_felt):
    return hash_many([TAG_PRF_MSG, sk_prf, opt_rand, msg_felt])


def H_msg_felt(R, pk_seed, pk_root, msg_felt):
    return hash_many([TAG_H_MSG, R, pk_seed, pk_root, msg_felt])


def _kat():
    # Published vectors (lambdaworks / starknet-types-core test suites).
    assert hades(9, 0xB, 2) == (
        0x510F3A3FAF4084E3B1E95FD44C30746271B48723F7EA9C8BE6A9B6B5408E7E6,
        0x4F511749BD4101266904288021211333FB0A514CB15381AF087462FA46E6BD9,
        0x186F6DD1A6E79CB1B66D505574C349272CD35C07C223351A0990410798BB9D8,
    )
    assert hades(9, 0, 1)[0] == 0x3BB3B91C714CB47003947F36DADC98326176963C434CD0A10320B8146C948B3
    x = 0x03D937C035C878245CAF64531A5756109C53068DA139362728FEB561405371CB
    y = 0x0208A0A10250E382E1E4BBE2880906C2791BF6275695E02FBBC6AEFF9CD8B31A
    assert hades(x, y, 2)[0] == 0x67C6A2E2D0C7867F97444AE17956DBC89D40AD22255BB06F5F6C515958926ED
    print("published Poseidon vectors: OK")


if __name__ == "__main__":
    _kat()
