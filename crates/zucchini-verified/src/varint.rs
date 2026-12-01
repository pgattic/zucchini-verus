//! Varint decoding, mirroring `DecodeVarUInt` / `DecodeVarInt` (`patch_utils.h`).
//!
//! C++ returns the number of bytes consumed, 0 meaning failure. Here that is
//! `Option<(value, consumed)>` with `consumed >= 1` on success.
//!
//! Semantics kept from C++: each byte contributes `(b & 0x7F) << shift` with a
//! plain `<<` (bits of the 5th byte that do not fit in 32 bits are silently
//! dropped); decoding stops at the first byte `< 0x80`; once the shift reaches
//! 35 without a terminating byte, or the input is exhausted, decoding fails.

use vstd::prelude::*;

verus! {

/// Loop state of the C++ decoder: next byte index `i`, shift `sh`, accumulator
/// `val`. Returns the value and the total number of bytes consumed.
pub open spec fn varuint_from(s: Seq<u8>, i: nat, sh: nat, val: u32) -> Option<(u32, nat)>
    decreases s.len() - i,
{
    if i >= s.len() {
        None
    } else {
        let b = s[i as int];
        let val2 = val | (((b & 0x7F) as u32) << (sh as u32));
        if b < 0x80 {
            Some((val2, i + 1))
        } else if sh + 7 >= 32 {
            None
        } else {
            varuint_from(s, i + 1, sh + 7, val2)
        }
    }
}

/// `DecodeVarUInt` for `u32`.
pub open spec fn varuint32_spec(s: Seq<u8>) -> Option<(u32, nat)> {
    varuint_from(s, 0, 0, 0u32)
}

/// Zigzag-like mapping used by `DecodeVarInt`: odd `t` -> `!(t >> 1)`, even
/// `t` -> `t >> 1` (computed over the integers, `t >> 1 < 2^31`).
pub open spec fn unzigzag32(t: u32) -> i32 {
    if t & 1u32 == 1u32 {
        (-((t >> 1u32) as int) - 1) as i32
    } else {
        (t >> 1u32) as i32
    }
}

/// `DecodeVarInt` for `i32`.
pub open spec fn varint32_spec(s: Seq<u8>) -> Option<(i32, nat)> {
    match varuint32_spec(s) {
        None => None,
        Some((t, n)) => Some((unzigzag32(t), n)),
    }
}

/// Successful decodes consume between 1 and 5 bytes, all within the input.
proof fn lemma_varuint_from_bounds(s: Seq<u8>, i: nat, sh: nat, val: u32)
    requires
        sh == 7 * i,
        sh < 35,
    ensures
        match varuint_from(s, i, sh, val) {
            Some((_, n)) => i < n && n <= s.len() && n <= 5,
            None => true,
        },
    decreases s.len() - i,
{
    if i < s.len() {
        let b = s[i as int];
        if b >= 0x80 && sh + 7 < 32 {
            lemma_varuint_from_bounds(s, i + 1, sh + 7, val | (((b & 0x7F) as u32) << (sh as u32)));
        }
    }
}

pub proof fn lemma_varuint32_bounds(s: Seq<u8>)
    ensures
        match varuint32_spec(s) {
            Some((_, n)) => 1 <= n && n <= s.len() && n <= 5,
            None => true,
        },
{
    lemma_varuint_from_bounds(s, 0, 0, 0u32);
}

/// Decodes an unsigned varint. See the module docs for the exact semantics.
pub fn decode_var_uint32(s: &[u8]) -> (r: Option<(u32, usize)>)
    ensures
        match r {
            Some((v, n)) => varuint32_spec(s@) == Some((v, n as nat)) && 1 <= n && n <= s.len(),
            None => varuint32_spec(s@) is None,
        },
{
    let mut i: usize = 0;
    let mut sh: u32 = 0;
    let mut val: u32 = 0;
    proof {
        lemma_varuint32_bounds(s@);
    }
    while i < s.len()
        invariant
            i <= s.len(),
            sh == 7 * i,
            sh < 32,
            varuint32_spec(s@) == varuint_from(s@, i as nat, sh as nat, val),
        decreases s.len() - i,
    {
        let b = s[i];
        val |= ((b & 0x7F) as u32) << sh;
        i += 1;
        if b < 0x80 {
            proof {
                lemma_varuint32_bounds(s@);
            }
            return Some((val, i));
        }
        sh += 7;
        if sh >= 32 {
            return None;
        }
    }
    None
}

/// Decodes a signed varint (`DecodeVarInt`).
pub fn decode_var_int32(s: &[u8]) -> (r: Option<(i32, usize)>)
    ensures
        match r {
            Some((v, n)) => varint32_spec(s@) == Some((v, n as nat)) && 1 <= n && n <= s.len(),
            None => varint32_spec(s@) is None,
        },
{
    match decode_var_uint32(s) {
        None => None,
        Some((t, n)) => {
            let h = t >> 1;
            let v: i32 = if t & 1 == 1 {
                assert(h < 0x8000_0000u32) by (bit_vector)
                    requires
                        h == t >> 1u32,
                ;
                -(h as i32) - 1
            } else {
                h as i32
            };
            Some((v, n))
        },
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uint_basic() {
        assert_eq!(decode_var_uint32(&[]), None);
        assert_eq!(decode_var_uint32(&[0]), Some((0, 1)));
        assert_eq!(decode_var_uint32(&[0x7F, 0xFF]), Some((0x7F, 1)));
        assert_eq!(decode_var_uint32(&[0x80]), None);
        assert_eq!(decode_var_uint32(&[0x80, 0x01]), Some((0x80, 2)));
        assert_eq!(decode_var_uint32(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]), Some((u32::MAX, 5)));
        // High bits of the 5th byte are dropped.
        assert_eq!(decode_var_uint32(&[0x80, 0x80, 0x80, 0x80, 0x7F]), Some((0xF000_0000, 5)));
        // 5th byte with continuation bit fails.
        assert_eq!(decode_var_uint32(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]), None);
    }

    #[test]
    fn int_basic() {
        assert_eq!(decode_var_int32(&[0]), Some((0, 1)));
        assert_eq!(decode_var_int32(&[1]), Some((-1, 1)));
        assert_eq!(decode_var_int32(&[2]), Some((1, 1)));
        assert_eq!(decode_var_int32(&[3]), Some((-2, 1)));
        assert_eq!(decode_var_int32(&[0xFE, 0xFF, 0xFF, 0xFF, 0x0F]), Some((i32::MAX, 5)));
        assert_eq!(decode_var_int32(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]), Some((i32::MIN, 5)));
    }
}
