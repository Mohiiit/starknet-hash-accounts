//! Generated chain walks (see bank.cairo). Do not edit.

use core::poseidon::hades_permutation;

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
