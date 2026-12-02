//! Differential tests: `apply_verified` against the unverified `zucchini::apply`
//! on real raw patches and on thousands of mutated patches. Ok bytes and the
//! status code must agree exactly.

use zucchini::crc32::calculate_crc32;
use zucchini::patch::reader::EnsemblePatchReader;
use zucchini_verified::apply::Status;
use zucchini::disasm::Disassembler;

fn apply_verified(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Status> {
    zucchini_verified::apply::apply_verified::<Disassembler>(old, patch)
}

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
}

/// Structured data: runs, repeats and random bytes over a small alphabet.
fn data(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(len);
    let alphabet = [3, 16, 256][rng.below(3)];
    while v.len() < len {
        match rng.below(3) {
            0 if v.len() > 8 => {
                let n = (1 + rng.below(60)).min(len - v.len());
                let s = rng.below(v.len() - 1);
                for i in 0..n {
                    v.push(v[(s + i) % v.len()]);
                }
            }
            1 => {
                let n = (1 + rng.below(30)).min(len - v.len());
                let b = rng.below(256) as u8;
                v.extend(std::iter::repeat_n(b, n));
            }
            _ => {
                let n = (1 + rng.below(40)).min(len - v.len());
                for _ in 0..n {
                    v.push(rng.below(alphabet) as u8);
                }
            }
        }
    }
    v
}

/// A related `new` for `old`: copy slices, splice, flip a few bytes.
fn related(rng: &mut Rng, old: &[u8]) -> Vec<u8> {
    let mut new = Vec::new();
    let pieces = 1 + rng.below(6);
    for _ in 0..pieces {
        if old.is_empty() || rng.below(4) == 0 {
            let n = 1 + rng.below(20);
            new.extend(data(rng, n));
        } else {
            let s = rng.below(old.len());
            let n = (1 + rng.below(old.len() - s)).min(100);
            new.extend_from_slice(&old[s..s + n]);
        }
    }
    for _ in 0..rng.below(5) {
        let i = rng.below(new.len());
        new[i] = new[i].wrapping_add(1 + rng.below(255) as u8);
    }
    new
}

fn code(r: &Result<Vec<u8>, zucchini::Error>) -> Option<u8> {
    r.as_ref().err().map(|e| e.status.code())
}

/// Both implementations must agree on the outcome. Returns true on Ok.
fn agree(old: &[u8], patch: &[u8]) -> bool {
    let u = zucchini::apply_unverified(old, patch);
    let v = apply_verified(old, patch);
    match (&u, &v) {
        (Ok(a), Ok(b)) => assert_eq!(a, b),
        (Err(_), Err(s)) => assert_eq!(code(&u), Some(s.code()), "status mismatch"),
        _ => panic!("Ok/Err disagreement: unverified {:?}, verified {:?}", code(&u), v.as_ref().err()),
    }
    u.is_ok()
}

#[test]
fn roundtrip_generated_patches() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..300 {
        let n = rng.below(1500);
        let old = data(&mut rng, n.max(1));
        let new = if rng.below(5) == 0 { { let l = 1 + rng.below(800); data(&mut rng, l) } } else { related(&mut rng, &old) };
        let patch = zucchini::generate_raw_patch(&old, &new).unwrap();
        assert_eq!(apply_verified(&old, &patch), Ok(new));
    }
}

/// Fixes `new_crc` (header offset 20) to the CRC of what the unverified apply
/// produces without the final check, so mutations reach the success path.
fn fix_crc(old: &[u8], patch: &mut [u8]) {
    let Ok(reader) = EnsemblePatchReader::new(patch) else { return };
    if let Ok(out) = zucchini::apply::apply_buffer_unchecked(old, &reader) {
        let crc = calculate_crc32(&out);
        patch[20..24].copy_from_slice(&crc.to_le_bytes());
    }
}

fn mutate(rng: &mut Rng, patch: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(3) {
        let len = patch.len();
        if len < 2 {
            return;
        }
        // Bias towards the element body (past the 24+4 header and 22-byte element header).
        let idx = if len > 60 && rng.below(3) == 0 { len - 1 - rng.below(len / 3) } else if len > 60 && rng.below(3) != 0 { 50 + rng.below(len - 50) } else { rng.below(len) };
        match rng.below(7) {
            0 => patch[idx] ^= 1 << rng.below(8),
            1 => patch[idx] = rng.next() as u8,
            2 => patch[idx] = patch[idx].wrapping_add(1),
            3 => patch[idx] = patch[idx].wrapping_sub(1),
            4 => patch[idx] ^= 0x80, // varint continuation bit
            5 => patch.truncate(idx.max(1)),
            _ => patch[idx] = rng.below(4) as u8, // small varint values
        }
    }
}

#[test]
fn mutated_patches_agree() {
    let mut rng = Rng(0xDEAD_BEEF_0BAD_F00D);
    let (mut total, mut ok, mut fatal, mut new_img, mut old_img, mut read) = (0, 0, 0, 0, 0, 0);
    for _ in 0..500 {
        let n = 1 + rng.below(600);
        let old = data(&mut rng, n);
        let new = related(&mut rng, &old);
        let patch = zucchini::generate_raw_patch(&old, &new).unwrap();
        for k in 0..60 {
            let mut p = patch.clone();
            mutate(&mut rng, &mut p);
            if k % 4 != 0 {
                fix_crc(&old, &mut p);
            }
            total += 1;
            if agree(&old, &p) {
                ok += 1;
            } else {
                match code(&zucchini::apply_unverified(&old, &p)) {
                    Some(10) => fatal += 1,
                    Some(7) => new_img += 1,
                    Some(6) => old_img += 1,
                    Some(4) => read += 1,
                    other => panic!("unexpected status {other:?}"),
                }
            }
        }
        // A mutated old image against the intact patch.
        let mut o2 = old.clone();
        let i = rng.below(o2.len());
        o2[i] ^= 1;
        agree(&o2, &patch);
    }
    eprintln!(
        "mutated cases: {total}; Ok: {ok}; Fatal: {fatal}; InvalidNewImage: {new_img}; \
         InvalidOldImage: {old_img}; PatchReadError: {read}"
    );
    assert!(ok > 100, "too few mutated cases reach Ok: {ok}");
    assert!(fatal > 100, "too few mutated cases reach Fatal: {fatal}");
}
