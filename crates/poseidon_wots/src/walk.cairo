//! Generated chain walks (see bank.cairo). Do not edit.

use core::poseidon::hades_permutation;
use corelib_imports::bounded_int::{BoundedInt, DivRemHelper, UnitInt, bounded_int_div_rem, upcast};

type Half = BoundedInt<0, 0x7fffffff>;
type Bit = BoundedInt<0, 1>;
const NZ2: NonZero<UnitInt<2>> = 2;
impl DivRemU32By2 of DivRemHelper<u32, UnitInt<2>> {
    type DivT = Half;
    type RemT = Bit;
}

/// Completes a chain from position `d` to the top (15): one permutation per step, with
/// hash addresses `tw + d`, ..., `tw + 14`. `tw` is the chain's tweak at address 0.
#[inline(always)]
pub fn walk15(v: felt252, tw: felt252, d: u32) -> felt252 {
    match d {
        0 => {
            let (v, _, _) = hades_permutation(v, 0, tw);
            let (v, _, _) = hades_permutation(v, 0, tw + 1);
            let (v, _, _) = hades_permutation(v, 0, tw + 2);
            let (v, _, _) = hades_permutation(v, 0, tw + 3);
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            let (v, _, _) = hades_permutation(v, 0, tw + 7);
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        1 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 1);
            let (v, _, _) = hades_permutation(v, 0, tw + 2);
            let (v, _, _) = hades_permutation(v, 0, tw + 3);
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            let (v, _, _) = hades_permutation(v, 0, tw + 7);
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        2 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 2);
            let (v, _, _) = hades_permutation(v, 0, tw + 3);
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            let (v, _, _) = hades_permutation(v, 0, tw + 7);
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        3 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 3);
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            let (v, _, _) = hades_permutation(v, 0, tw + 7);
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        4 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            let (v, _, _) = hades_permutation(v, 0, tw + 7);
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        5 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            let (v, _, _) = hades_permutation(v, 0, tw + 7);
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        6 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            let (v, _, _) = hades_permutation(v, 0, tw + 7);
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        7 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 7);
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        8 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 8);
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        9 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 9);
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        10 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 10);
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        11 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 11);
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        12 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 12);
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        13 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 13);
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        14 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 14);
            v
        },
        15 => v,
        _ => panic!("digit out of range"),
    }
}

/// Completes a chain from position `d` to the top (7): one permutation per step, with
/// hash addresses `tw + d`, ..., `tw + 6`. `tw` is the chain's tweak at address 0.
#[inline(always)]
pub fn walk7(v: felt252, tw: felt252, d: u32) -> felt252 {
    match d {
        0 => {
            let (v, _, _) = hades_permutation(v, 0, tw);
            let (v, _, _) = hades_permutation(v, 0, tw + 1);
            let (v, _, _) = hades_permutation(v, 0, tw + 2);
            let (v, _, _) = hades_permutation(v, 0, tw + 3);
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            v
        },
        1 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 1);
            let (v, _, _) = hades_permutation(v, 0, tw + 2);
            let (v, _, _) = hades_permutation(v, 0, tw + 3);
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            v
        },
        2 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 2);
            let (v, _, _) = hades_permutation(v, 0, tw + 3);
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            v
        },
        3 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 3);
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            v
        },
        4 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 4);
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            v
        },
        5 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 5);
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            v
        },
        6 => {
            let (v, _, _) = hades_permutation(v, 0, tw + 6);
            v
        },
        7 => v,
        _ => panic!("digit out of range"),
    }
}

/// Climbs 10 levels from leaf `q` (below 2^10): straight-line code, one permutation per
/// level. `tw_tree` is the tree's TREE tweak with height and index 0.
pub fn climb10(tw_tree: felt252, q: u32, leaf: felt252, ref path: Span<felt252>) -> felt252 {
    let node = leaf;
    let idx = q;
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x10000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x20000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x30000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x40000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x50000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x60000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x70000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x80000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0x90000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    let (idx, bit) = bounded_int_div_rem(idx, NZ2);
    let idx: u32 = upcast(idx);
    let sib = *path.pop_front().unwrap();
    let tw = tw_tree + 0xa0000000 + idx.into();
    let (node, _, _) = if upcast::<_, felt252>(bit) == 0 {
        hades_permutation(node, sib, tw)
    } else {
        hades_permutation(sib, node, tw)
    };
    node
}
