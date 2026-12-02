//! The verified binary searches are exact transliterations of libstdc++'s
//! `std::lower_bound` / `std::upper_bound`, so they agree with C++ even on
//! unsorted input. The expected hash below was produced by compiling the same
//! loop with g++ (libstdc++) over `std::vector<uint32_t>`:
//!
//! ```text
//! s = 0x9E3779B97F4A7C15; xorshift64 (13, 7, 17); FNV-1a over u64 values
//! 50000 trials: n = r % 40; n values r % 12; x = r % 13;
//! mix(lower_bound - begin); mix(upper_bound - begin)
//! ```

use zucchini_verified::pe::{lower_bound, upper_bound};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn matches_libstdcxx_on_unsorted_input() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |v: u64| {
        h ^= v;
        h = h.wrapping_mul(0x0100_0000_01b3);
    };
    for _ in 0..50000 {
        let n = (rng.next() % 40) as usize;
        let v: Vec<u32> = (0..n).map(|_| (rng.next() % 12) as u32).collect();
        let x = (rng.next() % 13) as usize;
        mix(lower_bound(&v, x) as u64);
        mix(upper_bound(&v, x) as u64);
    }
    assert_eq!(format!("{h:016x}"), "697ab1c1d03cdacf");
}

#[test]
fn equals_std_on_sorted_input() {
    let mut rng = Rng(12345);
    for _ in 0..20000 {
        let n = (rng.next() % 50) as usize;
        let mut v: Vec<u32> = (0..n).map(|_| (rng.next() % 20) as u32).collect();
        v.sort_unstable();
        let x = (rng.next() % 22) as usize;
        assert_eq!(lower_bound(&v, x), v.partition_point(|&e| (e as usize) < x));
        assert_eq!(upper_bound(&v, x), v.partition_point(|&e| (e as usize) <= x));
    }
}
