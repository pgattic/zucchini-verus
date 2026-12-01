//! Differential tests: verified implementations vs the unverified `zucchini`
//! crate on random and edge-case inputs.

use zucchini::buffer_source::BufferSource as Ref;
use zucchini::crc32::calculate_crc32 as ref_crc32;
use zucchini::varint as rv;
use zucchini_verified::buffer_source::BufferSource as Ver;
use zucchini_verified::crc32::calculate_crc32;
use zucchini_verified::varint::{decode_var_int32, decode_var_uint32};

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
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn crc32_random() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..2000 {
        let n = rng.below(600) as usize;
        let d = rng.bytes(n);
        assert_eq!(calculate_crc32(&d), ref_crc32(&d));
    }
    let big = rng.bytes(1 << 16);
    assert_eq!(calculate_crc32(&big), ref_crc32(&big));
    assert_eq!(calculate_crc32(b"123456789"), 0xCBF4_3926);
}

fn check_varint(d: &[u8]) {
    assert_eq!(decode_var_uint32(d), rv::decode_var_uint32(d), "uint {d:02x?}");
    assert_eq!(decode_var_int32(d), rv::decode_var_int32(d), "int {d:02x?}");
}

#[test]
fn varint_edge_cases() {
    // All inputs of length 0..=3 made from interesting bytes, and length 4..=6
    // from a smaller alphabet (continuation runs, 5th-byte high bits).
    let small: [u8; 6] = [0x00, 0x01, 0x7F, 0x80, 0x81, 0xFF];
    for len in 0..=6usize {
        let mut idx = vec![0usize; len];
        loop {
            let d: Vec<u8> = idx.iter().map(|&i| small[i]).collect();
            check_varint(&d);
            let mut k = 0;
            while k < len {
                idx[k] += 1;
                if idx[k] < small.len() {
                    break;
                }
                idx[k] = 0;
                k += 1;
            }
            if k == len {
                break;
            }
        }
    }
    // 0x80 continuation runs followed by every final byte value.
    for run in 0..=6usize {
        for last in 0..=255u8 {
            let mut d = vec![0x80u8; run];
            d.push(last);
            check_varint(&d);
            d.push(0x55);
            check_varint(&d);
        }
    }
    // Every 5th byte value after four continuation bytes.
    for b4 in 0..=255u8 {
        for fill in [0x80u8, 0xFF, 0xA5] {
            check_varint(&[fill, fill, fill, fill, b4]);
            check_varint(&[fill, fill, fill, fill, b4, 0x01]);
        }
    }
}

#[test]
fn varint_random() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..200_000 {
        let n = rng.below(8) as usize;
        let mut d = rng.bytes(n);
        // Bias toward continuation bytes to reach long encodings.
        for b in d.iter_mut() {
            if rng.below(3) != 0 {
                *b |= 0x80;
            }
        }
        check_varint(&d);
    }
    // Encoded random values decode identically.
    for _ in 0..50_000 {
        let v = rng.next() as u32 >> rng.below(32);
        let mut buf = Vec::new();
        rv::encode_var_uint32(v, &mut buf);
        assert_eq!(decode_var_uint32(&buf), Some((v, buf.len())));
        let s = v as i32;
        let mut buf = Vec::new();
        rv::encode_var_int32(s, &mut buf);
        assert_eq!(decode_var_int32(&buf), Some((s, buf.len())));
    }
}

#[test]
fn buffer_source_random() {
    let mut rng = Rng(0x0BAD_C0DE_1357_9BDF);
    for _ in 0..30_000 {
        let n = rng.below(24) as usize;
        let mut d = rng.bytes(n);
        for b in d.iter_mut() {
            if rng.below(3) == 0 {
                *b |= 0x80;
            }
        }
        let mut a = Ver::new(&d);
        let mut b = Ref::new(&d);
        for _ in 0..12 {
            match rng.below(9) {
                0 => assert_eq!(a.get_u8(), b.get_u8()),
                1 => assert_eq!(a.get_u16_le(), b.get_u16()),
                2 => assert_eq!(a.get_u32_le(), b.get_u32()),
                3 => assert_eq!(a.get_i8(), b.get_i8()),
                4 => {
                    let c = rng.below(8) as usize;
                    assert_eq!(a.get_region(c), b.get_region(c));
                }
                5 => {
                    let c = rng.below(8) as usize;
                    assert_eq!(a.skip(c), b.skip(c));
                }
                6 => {
                    // Reference: decode on the remaining slice, advance on success.
                    let r = rv::decode_var_uint32(b.as_slice());
                    let exp = r.map(|(v, k)| {
                        assert!(b.skip(k));
                        v
                    });
                    assert_eq!(a.parse_var_uint32(), exp);
                }
                7 => {
                    let r = rv::decode_var_int32(b.as_slice());
                    let exp = r.map(|(v, k)| {
                        assert!(b.skip(k));
                        v
                    });
                    assert_eq!(a.parse_var_int32(), exp);
                }
                _ => {
                    assert_eq!(a.is_empty(), b.is_empty());
                    assert_eq!(a.remaining(), b.remaining());
                }
            }
            assert_eq!(a.as_slice(), b.as_slice());
        }
    }
}
