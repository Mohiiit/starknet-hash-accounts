//! Paired component benchmarks: SHAKE256/192 over the keccak syscall at one and 36 blocks
//! (an LMOTS_SHAKE_N24_W1 public-key hash is 36 blocks), and one SHA-256 compression
//! (`sha256_process_block`) for the SHA-256/192 sets. Measured and baseline tests build
//! identical inputs and differ only by the measured call.

use pqbench_lms::shake::shake192_padded;
use starknet::SyscallResultTrait;

fn lanes(n: u32) -> Array<u64> {
    let mut a: Array<u64> = array![];
    let mut i: u32 = 0;
    while i != n {
        a.append(i.into() * 0x01000193);
        i += 1;
    }
    a
}

#[test]
fn bench_shake192_1block() {
    let a = lanes(5);
    let h = shake192_padded(a, 0x123456789abc, 6);
    let [h0, _, _] = h;
    assert!(h0 != 1);
}

#[test]
fn bench_base_shake192_1block() {
    let a = lanes(5);
    assert!(a.len() != 0);
}

#[test]
fn bench_shake192_36block() {
    let a = lanes(602);
    let h = shake192_padded(a, 0x123456789abc, 6);
    let [h0, _, _] = h;
    assert!(h0 != 1);
}

#[test]
fn bench_base_shake192_36block() {
    let a = lanes(602);
    assert!(a.len() != 0);
}

/// One SHA-256 compression: a 47-byte input (one LMS chain step) fits one block.
#[test]
fn bench_sha256_1block() {
    let words: Array<u32> = array![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    let h = core::sha256::compute_sha256_u32_array(words, 0x0a0b0c, 3);
    let [h0, _, _, _, _, _, _, _] = h;
    assert!(h0 != 1);
}

#[test]
fn bench_base_sha256_1block() {
    let words: Array<u32> = array![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    assert!(words.len() != 0);
}

/// Two SHA-256 compressions: a 70-byte input (one LMS interior node).
#[test]
fn bench_sha256_2block() {
    let words: Array<u32> = array![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
    let h = core::sha256::compute_sha256_u32_array(words, 0x0a0b, 2);
    let [h0, _, _, _, _, _, _, _] = h;
    assert!(h0 != 1);
}

#[test]
fn bench_base_sha256_2block() {
    let words: Array<u32> = array![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
    assert!(words.len() != 0);
}

// Raw keccak syscall price: ten one-block calls on a prebuilt span, against the same loop
// without the call. Used to separate syscall price from Cairo work.
fn block17(n: u32) -> Array<u64> {
    let mut a: Array<u64> = array![];
    let mut i = 0;
    while i != n {
        a.append(i.into() + 0x1f);
        i += 1;
    }
    a
}

#[test]
fn bench_keccak_raw_x10() {
    let a = block17(17);
    let s = a.span();
    let mut acc: u128 = 0;
    let mut i = 0;
    while i != 10 {
        let h = starknet::syscalls::keccak_syscall(s).unwrap_syscall();
        acc = acc ^ h.low;
        i += 1;
    }
    assert!(acc != 1);
}

#[test]
fn bench_base_keccak_raw_x10() {
    let a = block17(17);
    let s = a.span();
    let mut acc: u128 = 0;
    let mut i = 0;
    while i != 10 {
        acc = acc ^ s.len().into();
        i += 1;
    }
    assert!(acc != 1);
}

#[test]
fn bench_keccak_raw_2block_x10() {
    let a = block17(34);
    let s = a.span();
    let mut acc: u128 = 0;
    let mut i = 0;
    while i != 10 {
        let h = starknet::syscalls::keccak_syscall(s).unwrap_syscall();
        acc = acc ^ h.low;
        i += 1;
    }
    assert!(acc != 1);
}
