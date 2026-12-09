//! Grinds the WOTS+C digest Q = P(m, C, TAG_Q)[0] of the Poseidon key bank.
//!
//! usage: pbank-grind <m hex> <tag_q hex> <j> <K> <S> <P> <lg_w> <mins comma list> <threads>
//!
//! Searches C = j + K * t (t = 0, 1, ...) for a digest whose first P digits (lg_w bits each,
//! least significant first) sum to S and are each >= the given minimum. With all minimums 0
//! this is the honest signer's grind; with the minimums of reused signatures it is the
//! forger's search. Prints `C tries seconds`.
use starknet_crypto::{poseidon_permute_comp, Felt};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let m = Felt::from_hex(&a[1]).unwrap();
    let tag = Felt::from_hex(&a[2]).unwrap();
    let j: u64 = a[3].parse().unwrap();
    let k: u64 = a[4].parse().unwrap();
    let s: u32 = a[5].parse().unwrap();
    let p: usize = a[6].parse().unwrap();
    let lg: u32 = a[7].parse().unwrap();
    let mins: Vec<u32> = a[8].split(',').map(|x| x.parse().unwrap()).collect();
    let threads: u64 = a[9].parse().unwrap();
    assert!(mins.len() == p && lg * p as u32 <= 128);
    let mask: u128 = (1u128 << lg) - 1;
    let found = Arc::new(AtomicBool::new(false));
    let tries = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let mut hs = vec![];
    for th in 0..threads {
        let (found, tries, mins) = (found.clone(), tries.clone(), mins.clone());
        hs.push(std::thread::spawn(move || -> Option<u64> {
            let mut t = th;
            let mut local = 0u64;
            while !found.load(Ordering::Relaxed) {
                let c = j + k * t;
                let mut st = [m, Felt::from(c), tag];
                poseidon_permute_comp(&mut st);
                let be = st[0].to_bytes_be();
                let low = u128::from_be_bytes(be[16..32].try_into().unwrap());
                let mut sum = 0u32;
                let mut ok = true;
                for i in 0..p {
                    let d = ((low >> (lg * i as u32)) & mask) as u32;
                    if d < mins[i] {
                        ok = false;
                        break;
                    }
                    sum += d;
                }
                local += 1;
                if ok && sum == s {
                    found.store(true, Ordering::Relaxed);
                    tries.fetch_add(local, Ordering::Relaxed);
                    return Some(c);
                }
                if local % 4096 == 0 {
                    tries.fetch_add(4096, Ordering::Relaxed);
                    local = 0;
                }
                t += threads;
            }
            tries.fetch_add(local, Ordering::Relaxed);
            None
        }));
    }
    let c = hs.into_iter().filter_map(|h| h.join().unwrap()).min().unwrap();
    println!("{} {} {:.2}", c, tries.load(Ordering::Relaxed), start.elapsed().as_secs_f64());
}
