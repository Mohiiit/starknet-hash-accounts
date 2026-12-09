//! Prints a fixed Stark-curve ECDSA fixture (public key, r, s) for 'BENCH_MSG', for the
//! prove-time comparison. Test key only.
use starknet_crypto::{get_public_key, rfc6979_generate_k, sign, Felt};
fn main() {
    let sk = Felt::from_hex("0x1234567890abcdef1234567890abcdef").unwrap();
    let msg = Felt::from_bytes_be_slice(b"BENCH_MSG");
    let k = rfc6979_generate_k(&msg, &sk, None);
    let sig = sign(&sk, &msg, &k).unwrap();
    println!("{:#x} {:#x} {:#x} {:#x}", msg, get_public_key(&sk), sig.r, sig.s);
}
