//! Phase 2 tests: `literal_patch` and `certify`.

use zucchini_verified::apply::Status;
use zucchini::disasm::Disassembler;

fn apply_verified(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Status> {
    zucchini_verified::apply::apply_verified::<Disassembler>(old, patch)
}
use zucchini_verified::certify::bytes_equal;

fn certify(old: &[u8], new: &[u8], c: Vec<u8>) -> Vec<u8> {
    zucchini_verified::certify::certify::<Disassembler>(old, new, c)
}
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
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let alpha = [2, 16, 256][self.below(3)];
        (0..n).map(|_| self.below(alpha) as u8).collect()
    }
}

#[test]
fn literal_applies_everywhere() {
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    for _ in 0..300 {
        let (a, b) = (1 + rng.below(2000), 1 + rng.below(2000));
        let (old, new) = (rng.bytes(a), rng.bytes(b));
        let p = literal_patch(&old, &new);
        assert_eq!(apply_verified(&old, &p), Ok(new.clone()));
        assert_eq!(zucchini::apply(&old, &p).unwrap(), new);
    }
}

#[test]
fn literal_minimal_sizes() {
    let p = literal_patch(&[7], &[9]);
    assert_eq!(p.len(), 24 + 4 + 22 + 7 * 4 + 1 + 4);
    assert_eq!(zucchini::apply(&[7], &p).unwrap(), vec![9]);
    assert_eq!(apply_verified(&[7], &p), Ok(vec![9]));
}

#[test]
fn bytes_equal_works() {
    assert!(bytes_equal(b"abc", b"abc"));
    assert!(!bytes_equal(b"abc", b"abd"));
    assert!(!bytes_equal(b"abc", b"ab"));
    assert!(bytes_equal(b"", b""));
}

#[test]
fn certify_keeps_correct_candidate() {
    let mut rng = Rng(0x1357_9BDF_2468_ACE0);
    for _ in 0..100 {
        let n = 1 + rng.below(1500);
        let old = rng.bytes(n);
        let mut new = old.clone();
        for _ in 0..1 + rng.below(8) {
            let i = rng.below(new.len());
            new[i] = new[i].wrapping_add(1);
        }
        let k = 1 + rng.below(30);
        new.extend(rng.bytes(k));
        let cand = zucchini::generate_raw_patch(&old, &new).unwrap();
        let r = certify(&old, &new, cand.clone());
        assert_eq!(r, cand, "correct candidate must be returned unchanged");
        assert_eq!(apply_verified(&old, &r), Ok(new));
    }
}

#[test]
fn certify_replaces_bad_candidates() {
    let mut rng = Rng(0x0F0F_1234_5555_AAAA);
    for _ in 0..200 {
        let n = 1 + rng.below(600);
        let old = rng.bytes(n);
        let m = 1 + rng.below(600);
        let new = rng.bytes(m);
        let good = zucchini::generate_raw_patch(&old, &new).unwrap();
        let other = rng.bytes(m + 1);
        let cands: Vec<Vec<u8>> = vec![
            Vec::new(),
            rng.bytes(100),
            good[..good.len() / 2].to_vec(),
            zucchini::generate_raw_patch(&old, &other).unwrap(), // patch to a different file
            zucchini::generate_raw_patch(&other, &new).unwrap(), // patch from a different file
            {
                let mut c = good.clone();
                let i = rng.below(c.len());
                c[i] ^= 0x55;
                c
            },
            {
                let mut c = good.clone();
                c.push(0);
                c
            },
        ];
        for c in cands {
            let r = certify(&old, &new, c.clone());
            assert_eq!(apply_verified(&old, &r), Ok(new.clone()));
            assert_eq!(zucchini::apply(&old, &r).unwrap(), new);
            // A returned candidate must itself have been valid.
            if r == c {
                assert_eq!(apply_verified(&old, &c), Ok(new.clone()));
            }
        }
    }
}
