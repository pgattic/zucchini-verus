//! End-to-end tests using only the public API.

use zucchini::{Status, apply, generate_raw_patch};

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
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    /// Semi-structured data: random bytes with repeated chunks, so matches exist.
    fn texty(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n);
        while v.len() < n {
            if v.len() > 16 && self.below(3) == 0 {
                let len = 1 + self.below(64);
                let start = self.below(v.len());
                for i in 0..len {
                    let b = v[(start + i) % v.len()];
                    v.push(b);
                }
            } else {
                for _ in 0..1 + self.below(32) {
                    v.push((self.next() % 16) as u8);
                }
            }
        }
        v.truncate(n);
        v
    }
}

fn mutate(rng: &mut Rng, old: &[u8]) -> Vec<u8> {
    let mut v = old.to_vec();
    for _ in 0..1 + rng.below(8) {
        if v.is_empty() {
            v.push(rng.next() as u8);
            continue;
        }
        match rng.below(4) {
            0 => {
                let at = rng.below(v.len() + 1);
                let n = 1 + rng.below(200);
                let ins = rng.bytes(n);
                v.splice(at..at, ins);
            }
            1 => {
                let at = rng.below(v.len());
                let len = (1 + rng.below(200)).min(v.len() - at);
                v.drain(at..at + len);
            }
            2 => {
                for _ in 0..1 + rng.below(20) {
                    let at = rng.below(v.len());
                    v[at] ^= 1 << rng.below(8);
                }
            }
            _ => {
                let at = rng.below(v.len());
                let len = (1 + rng.below(2000)).min(v.len() - at);
                let block: Vec<u8> = v.drain(at..at + len).collect();
                let to = rng.below(v.len() + 1);
                v.splice(to..to, block);
            }
        }
    }
    if v.is_empty() {
        v.push(0);
    }
    v
}

fn check(old: &[u8], new: &[u8]) {
    let patch = generate_raw_patch(old, new).expect("generate");
    let out = apply(old, &patch).expect("apply");
    assert!(
        out == new,
        "round trip mismatch (old {}, new {})",
        old.len(),
        new.len()
    );
}

#[test]
fn mutated_copies() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for i in 0..60 {
        let size = match i % 4 {
            0 => 2 + rng.below(100),
            1 => 1000 + rng.below(5000),
            2 => 20_000 + rng.below(40_000),
            _ => 100_000 + rng.below(156_000),
        };
        let old = if i % 2 == 0 {
            rng.texty(size)
        } else {
            rng.bytes(size)
        };
        let new = mutate(&mut rng, &old);
        check(&old, &new);
    }
}

#[test]
fn unrelated_data() {
    let mut rng = Rng(42);
    for i in 0..10 {
        let (la, lb) = (1 + rng.below(20_000), 1 + rng.below(20_000));
        let a = rng.bytes(la);
        let b = if i % 2 == 0 {
            rng.bytes(lb)
        } else {
            rng.texty(lb)
        };
        check(&a, &b);
    }
}

#[test]
fn identical_files() {
    let mut rng = Rng(7);
    for n in [1, 2, 100, 5000, 100_000] {
        let a = rng.texty(n);
        check(&a, &a);
    }
}

#[test]
fn one_byte_files() {
    check(&[0], &[0]);
    check(&[0], &[1]);
    check(&[255], &[0]);
    check(&[5], &[1, 2, 3, 4, 5, 6, 7, 8]);
    check(&[1, 2, 3, 4, 5, 6, 7, 8], &[5]);
}

#[test]
fn empty_files_produce_unparseable_patch() {
    // Same as C++: an element with old_length == 0 or new_length == 0 is rejected
    // by the patch reader, so a patch involving an empty file cannot be applied.
    for (old, new) in [(&b""[..], &b"abc"[..]), (b"abc", b""), (b"", b"")] {
        let patch = generate_raw_patch(old, new).expect("generate succeeds");
        let err = apply(old, &patch).expect_err("patch must not parse");
        assert_eq!(err.status, Status::PatchReadError);
    }
}

#[test]
fn wrong_old_file_is_invalid_old_image() {
    let mut rng = Rng(99);
    let old = rng.texty(5000);
    let new = mutate(&mut rng, &old);
    let patch = generate_raw_patch(&old, &new).unwrap();
    let mut wrong = old.clone();
    wrong[100] ^= 1;
    assert_eq!(
        apply(&wrong, &patch).unwrap_err().status,
        Status::InvalidOldImage
    );
    assert_eq!(
        apply(&old[..old.len() - 1], &patch).unwrap_err().status,
        Status::InvalidOldImage
    );
}

#[test]
fn corrupt_new_crc_is_invalid_new_image() {
    let mut rng = Rng(5);
    let old = rng.texty(5000);
    let new = mutate(&mut rng, &old);
    let mut patch = generate_raw_patch(&old, &new).unwrap();
    // PatchHeader: magic u32, major u16, minor u16, old_size, old_crc, new_size, new_crc (u32 LE).
    let at = 20;
    assert_eq!(
        u32::from_le_bytes(patch[at..at + 4].try_into().unwrap()),
        zucchini::crc32::calculate_crc32(&new)
    );
    patch[at] ^= 0xFF;
    assert_eq!(
        apply(&old, &patch).unwrap_err().status,
        Status::InvalidNewImage
    );
}

#[test]
fn corrupted_patches_never_panic() {
    let mut rng = Rng(0xdead_beef);
    let old = rng.texty(20_000);
    let new = mutate(&mut rng, &old);
    let patch = generate_raw_patch(&old, &new).unwrap();
    for _ in 0..500 {
        let mut p = patch.clone();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(p.len());
            p[at] = rng.next() as u8;
        }
        if let Ok(out) = apply(&old, &p) {
            assert_eq!(out.len(), new.len());
        }
    }
    // Truncations too.
    for _ in 0..100 {
        let cut = rng.below(patch.len());
        let _ = apply(&old, &patch[..cut]);
    }
}
