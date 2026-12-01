//! The literal fallback patch must be accepted and applied correctly by the
//! stock C++ Zucchini, which shows the format we emit is C++-compatible.

use zucchini_verified::literal::literal_patch;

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
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let alpha = [2, 16, 256][self.below(3)];
        (0..n).map(|_| self.below(alpha) as u8).collect()
    }
}

#[test]
fn cpp_applies_literal_patches() {
    let mut rng = Rng(0xC0FF_EE00_1234_4321);
    for i in 0..300 {
        let (a, b) = if i < 20 { (1 + i, 1 + (i * 7) % 5) } else { (1 + rng.below(3000), 1 + rng.below(3000)) };
        let (old, new) = (rng.bytes(a), rng.bytes(b));
        let p = literal_patch(&old, &new);
        let out = zucchini_oracle::cpp_apply(&old, &p).unwrap_or_else(|c| panic!("C++ rejected literal patch: code {c}"));
        assert_eq!(out, new);
    }
}
