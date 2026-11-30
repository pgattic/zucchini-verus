//! Port of the varint helpers in `patch_utils.h`.
//!
//! Encoders append to a `Vec<u8>`. Decoders take a slice and return
//! `Some((value, bytes_consumed))` (`bytes_consumed >= 1`), or `None` where C++
//! returns 0 (exhausted input or overflow).

macro_rules! varint_impl {
    ($uty:ty, $ity:ty, $enc_u:ident, $dec_u:ident, $enc_i:ident, $dec_i:ident) => {
        /// Appends `value` as an unsigned varint.
        pub fn $enc_u(mut value: $uty, dst: &mut Vec<u8>) {
            while value >= 0x80 {
                dst.push((value as u8) | 0x80);
                value >>= 7;
            }
            dst.push(value as u8);
        }

        /// Decodes an unsigned varint. High bits of the final byte that do not
        /// fit are silently dropped (as in C++).
        pub fn $dec_u(src: &[u8]) -> Option<($uty, usize)> {
            let mut sh: u32 = 0;
            let mut val: $uty = 0;
            let mut i = 0;
            while i < src.len() {
                let b = src[i];
                val |= ((b & 0x7F) as $uty) << sh;
                i += 1;
                if b < 0x80 {
                    return Some((val, i));
                }
                sh += 7;
                if sh >= <$uty>::BITS {
                    return None;
                }
            }
            None
        }

        /// Appends `value` as a signed (zigzag-like) varint.
        pub fn $enc_i(value: $ity, dst: &mut Vec<u8>) {
            if value < 0 {
                $enc_u((((!value) as $uty) << 1) | 1, dst);
            } else {
                $enc_u((value as $uty) << 1, dst);
            }
        }

        /// Decodes a signed varint.
        pub fn $dec_i(src: &[u8]) -> Option<($ity, usize)> {
            let (tmp, n) = $dec_u(src)?;
            let v = if tmp & 1 != 0 { !((tmp >> 1) as $ity) } else { (tmp >> 1) as $ity };
            Some((v, n))
        }
    };
}

varint_impl!(u32, i32, encode_var_uint32, decode_var_uint32, encode_var_int32, decode_var_int32);
varint_impl!(u64, i64, encode_var_uint64, decode_var_uint64, encode_var_int64, decode_var_int64);

#[cfg(test)]
mod tests {
    use super::*;

    const RADIUS: i64 = 4;

    macro_rules! roundtrip_test {
        ($name:ident, $ty:ty, $enc:ident, $dec:ident, $centers:expr) => {
            #[test]
            fn $name() {
                let centers: Vec<$ty> = $centers;
                let mut buf = Vec::new();
                let mut values: Vec<$ty> = Vec::new();
                for &c in &centers {
                    let start = c.wrapping_sub(RADIUS as $ty);
                    for inc in 0..=(RADIUS * 2) {
                        let v = start.wrapping_add(inc as $ty);
                        $enc(v, &mut buf);
                        values.push(v);
                    }
                }
                let mut pos = 0;
                for &expected in &values {
                    let (v, n) = $dec(&buf[pos..]).expect("decode");
                    assert_ne!(n, 0);
                    assert_eq!(v, expected);
                    pos += n;
                }
                assert_eq!(pos, buf.len());
                assert!($dec(&buf[pos..]).is_none());
            }
        };
    }

    fn powers<T: Copy>(lo: u32, hi: u32, from: impl Fn(u32) -> (T, T)) -> Vec<T> {
        let mut out = Vec::new();
        for bit in lo..=hi {
            let (a, b) = from(bit);
            out.push(a);
            out.push(b);
        }
        out
    }

    fn u32_centers() -> Vec<u32> {
        let mut c = vec![RADIUS as u32, u32::MAX - RADIUS as u32];
        c.extend(powers(3, 30, |b| (1u32 << b, u32::MAX - (1u32 << b))));
        c.push(u32::MAX >> 1);
        c
    }
    fn i32_centers() -> Vec<i32> {
        let mut c = vec![RADIUS as i32, -1 - RADIUS as i32];
        c.extend(powers(3, 30, |b| (1i32 << b, 0 - (1i32 << b))));
        c.push(i32::MIN + RADIUS as i32);
        c.push(i32::MAX - RADIUS as i32);
        c
    }
    fn u64_centers() -> Vec<u64> {
        let mut c = vec![RADIUS as u64, u64::MAX - RADIUS as u64];
        c.extend(powers(3, 62, |b| (1u64 << b, u64::MAX - (1u64 << b))));
        c.push(u64::MAX >> 1);
        c
    }
    fn i64_centers() -> Vec<i64> {
        let mut c = vec![RADIUS, -1 - RADIUS];
        c.extend(powers(3, 62, |b| (1i64 << b, 0 - (1i64 << b))));
        c.push(i64::MIN + RADIUS);
        c.push(i64::MAX - RADIUS);
        c
    }

    roundtrip_test!(encode_decode_var_uint32, u32, encode_var_uint32, decode_var_uint32, u32_centers());
    roundtrip_test!(encode_decode_var_int32, i32, encode_var_int32, decode_var_int32, i32_centers());
    roundtrip_test!(encode_decode_var_uint64, u64, encode_var_uint64, decode_var_uint64, u64_centers());
    roundtrip_test!(encode_decode_var_int64, i64, encode_var_int64, decode_var_int64, i64_centers());

    #[test]
    fn decode_var_uint32_malformed() {
        // Exhausted.
        assert_eq!(decode_var_uint32(&[]), None);
        assert_eq!(decode_var_uint32(&[128; 4]), None);
        // Overflow.
        assert_eq!(decode_var_uint32(&[128; 6]), None);
        assert_eq!(decode_var_uint32(&[128, 128, 128, 128, 128, 42]), None);
        // Pathological but accepted.
        assert_eq!(decode_var_uint32(&[128, 128, 128, 128, 16]), Some((0, 5)));
        assert_eq!(decode_var_uint32(&[128, 128, 128, 128, 32]), Some((0, 5)));
        assert_eq!(decode_var_uint32(&[128, 128, 128, 128, 64]), Some((0, 5)));
    }

    #[test]
    fn decode_var_uint64_malformed() {
        assert_eq!(decode_var_uint64(&[]), None);
        assert_eq!(decode_var_uint64(&[128; 9]), None);
        assert_eq!(decode_var_uint64(&[128; 10]), None);
        let mut v = vec![128u8; 10];
        v.push(42);
        assert_eq!(decode_var_uint64(&v), None);
    }

    #[test]
    fn known_encodings() {
        let mut b = Vec::new();
        encode_var_int32(42, &mut b);
        encode_var_int32(-24, &mut b);
        assert_eq!(b, [84, 47]);
    }
}
