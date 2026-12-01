//! Verified `BufferSource`: a forward-only, bounds-checked cursor over a byte
//! slice, mirroring `buffer_source.cc` as used by the patch reader.
//!
//! The view of a `BufferSource` is the `Seq<u8>` of its remaining bytes.
//!
//! Failure behavior (identical to the unverified crate and to C++):
//! - `get_*`, `get_region`, `parse_var_*`: on failure consume NOTHING.
//! - `skip(n)` with `n > remaining`: consumes EVERYTHING and returns false.


use vstd::prelude::*;
use vstd::slice::slice_subrange;

verus! {

use crate::varint::{decode_var_int32, decode_var_uint32};

/// Spec: little-endian interpretation of `s[0..2]`.
pub open spec fn le_u16(s: Seq<u8>) -> int {
    s[0] as int + 0x100 * (s[1] as int)
}

/// Spec: little-endian interpretation of `s[0..4]`.
pub open spec fn le_u32(s: Seq<u8>) -> int {
    s[0] as int + 0x100 * (s[1] as int) + 0x10000 * (s[2] as int) + 0x1000000 * (s[3] as int)
}

/// Spec: `i8` reinterpretation of a byte.
pub open spec fn i8_of_byte(b: u8) -> int {
    if b < 128 {
        b as int
    } else {
        b as int - 256
    }
}

proof fn lemma_pack_u16(b0: u16, b1: u16)
    requires
        b0 < 256,
        b1 < 256,
    ensures
        (b0 | (b1 << 8)) as int == b0 as int + 0x100 * (b1 as int),
{
    assert((b0 | (b1 << 8)) == b0 + b1 * 0x100) by (bit_vector)
        requires
            b0 < 256,
            b1 < 256,
    ;
    assert(b0 + b1 * 0x100 <= 0xFFFF) by (nonlinear_arith)
        requires
            b0 < 256,
            b1 < 256,
    ;
}

proof fn lemma_pack_u32(b0: u32, b1: u32, b2: u32, b3: u32)
    requires
        b0 < 256,
        b1 < 256,
        b2 < 256,
        b3 < 256,
    ensures
        (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) as int == b0 as int + 0x100 * (b1 as int)
            + 0x10000 * (b2 as int) + 0x1000000 * (b3 as int),
{
    assert((b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) == b0 + b1 * 0x100 + b2 * 0x10000 + b3
        * 0x1000000) by (bit_vector)
        requires
            b0 < 256,
            b1 < 256,
            b2 < 256,
            b3 < 256,
    ;
    assert(b0 + b1 * 0x100 + b2 * 0x10000 + b3 * 0x1000000 <= 0xFFFFFFFF) by (nonlinear_arith)
        requires
            b0 < 256,
            b1 < 256,
            b2 < 256,
            b3 < 256,
    ;
}

/// Cursor over the not-yet-consumed bytes.
#[derive(Clone, Copy)]
pub struct BufferSource<'a> {
    data: &'a [u8],
}

impl<'a> View for BufferSource<'a> {
    type V = Seq<u8>;

    closed spec fn view(&self) -> Seq<u8> {
        self.data@
    }
}

impl<'a> BufferSource<'a> {
    pub fn new(data: &'a [u8]) -> (r: Self)
        ensures
            r@ == data@,
    {
        BufferSource { data }
    }

    /// Remaining bytes.
    pub fn as_slice(&self) -> (r: &'a [u8])
        ensures
            r@ == self@,
    {
        self.data
    }

    pub fn is_empty(&self) -> (r: bool)
        ensures
            r <==> self@.len() == 0,
    {
        self.data.len() == 0
    }

    pub fn remaining(&self) -> (r: usize)
        ensures
            r == self@.len(),
    {
        self.data.len()
    }

    /// Skips `n` bytes. If `n` exceeds the remaining size, consumes everything
    /// and returns false (as in C++).
    pub fn skip(&mut self, n: usize) -> (r: bool)
        ensures
            r <==> n <= old(self)@.len(),
            r ==> final(self)@ == old(self)@.subrange(n as int, old(self)@.len() as int),
            !r ==> final(self)@.len() == 0,
    {
        let len = self.data.len();
        if n > len {
            self.data = slice_subrange(self.data, len, len);
            false
        } else {
            self.data = slice_subrange(self.data, n, len);
            true
        }
    }

    /// Consumes and returns the next `count` bytes; on failure consumes nothing.
    pub fn get_region(&mut self, count: usize) -> (r: Option<&'a [u8]>)
        ensures
            match r {
                Some(region) => {
                    &&& count <= old(self)@.len()
                    &&& region@ == old(self)@.subrange(0, count as int)
                    &&& final(self)@ == old(self)@.subrange(count as int, old(self)@.len() as int)
                },
                None => count > old(self)@.len() && final(self)@ == old(self)@,
            },
    {
        let len = self.data.len();
        if len < count {
            return None;
        }
        let head = slice_subrange(self.data, 0, count);
        self.data = slice_subrange(self.data, count, len);
        Some(head)
    }

    /// Reads a `u8`; on failure consumes nothing.
    #[allow(clippy::manual_map)]
    pub fn get_u8(&mut self) -> (r: Option<u8>)
        ensures
            match r {
                Some(v) => {
                    &&& old(self)@.len() >= 1
                    &&& v == old(self)@[0]
                    &&& final(self)@ == old(self)@.subrange(1, old(self)@.len() as int)
                },
                None => old(self)@.len() < 1 && final(self)@ == old(self)@,
            },
    {
        match self.get_region(1) {
            Some(region) => Some(region[0]),
            None => None,
        }
    }

    /// Reads an `i8`; on failure consumes nothing.
    pub fn get_i8(&mut self) -> (r: Option<i8>)
        ensures
            match r {
                Some(v) => {
                    &&& old(self)@.len() >= 1
                    &&& v as int == i8_of_byte(old(self)@[0])
                    &&& final(self)@ == old(self)@.subrange(1, old(self)@.len() as int)
                },
                None => old(self)@.len() < 1 && final(self)@ == old(self)@,
            },
    {
        match self.get_u8() {
            Some(b) => {
                proof {
                    assert(b < 128 ==> (b as i8) as int == b as int) by (bit_vector);
                    assert(b >= 128 ==> (b as i8) as int == b as int - 256) by (bit_vector);
                }
                Some(b as i8)
            },
            None => None,
        }
    }

    /// Reads a little-endian `u16`; on failure consumes nothing.
    pub fn get_u16_le(&mut self) -> (r: Option<u16>)
        ensures
            match r {
                Some(v) => {
                    &&& old(self)@.len() >= 2
                    &&& v as int == le_u16(old(self)@)
                    &&& final(self)@ == old(self)@.subrange(2, old(self)@.len() as int)
                },
                None => old(self)@.len() < 2 && final(self)@ == old(self)@,
            },
    {
        match self.get_region(2) {
            Some(r) => {
                let b0 = r[0] as u16;
                let b1 = r[1] as u16;
                proof {
                    lemma_pack_u16(b0, b1);
                }
                Some(b0 | (b1 << 8))
            },
            None => None,
        }
    }

    /// Reads a little-endian `u32`; on failure consumes nothing.
    pub fn get_u32_le(&mut self) -> (r: Option<u32>)
        ensures
            match r {
                Some(v) => {
                    &&& old(self)@.len() >= 4
                    &&& v as int == le_u32(old(self)@)
                    &&& final(self)@ == old(self)@.subrange(4, old(self)@.len() as int)
                },
                None => old(self)@.len() < 4 && final(self)@ == old(self)@,
            },
    {
        match self.get_region(4) {
            Some(r) => {
                let b0 = r[0] as u32;
                let b1 = r[1] as u32;
                let b2 = r[2] as u32;
                let b3 = r[3] as u32;
                proof {
                    lemma_pack_u32(b0, b1, b2, b3);
                }
                Some(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
            },
            None => None,
        }
    }

    /// Decodes an unsigned varint and advances by the bytes consumed; on
    /// failure consumes nothing (C++ `GetVarUInt`).
    pub fn parse_var_uint32(&mut self) -> (r: Option<u32>)
        ensures
            match crate::varint::varuint32_spec(old(self)@) {
                Some((v, n)) => {
                    &&& r == Some(v)
                    &&& final(self)@ == old(self)@.subrange(n as int, old(self)@.len() as int)
                },
                None => r is None && final(self)@ == old(self)@,
            },
    {
        match decode_var_uint32(self.data) {
            Some((v, n)) => {
                let len = self.data.len();
                self.data = slice_subrange(self.data, n, len);
                Some(v)
            },
            None => None,
        }
    }

    /// Signed counterpart of `parse_var_uint32`.
    pub fn parse_var_int32(&mut self) -> (r: Option<i32>)
        ensures
            match crate::varint::varint32_spec(old(self)@) {
                Some((v, n)) => {
                    &&& r == Some(v)
                    &&& final(self)@ == old(self)@.subrange(n as int, old(self)@.len() as int)
                },
                None => r is None && final(self)@ == old(self)@,
            },
    {
        match decode_var_int32(self.data) {
            Some((v, n)) => {
                let len = self.data.len();
                self.data = slice_subrange(self.data, n, len);
                Some(v)
            },
            None => None,
        }
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_skips() {
        let d = [1u8, 2, 3, 4, 5, 6, 7, 0xFF];
        let mut s = BufferSource::new(&d);
        assert_eq!(s.get_u8(), Some(1));
        assert_eq!(s.get_u16_le(), Some(0x0302));
        assert_eq!(s.get_u32_le(), Some(0x0706_0504));
        assert_eq!(s.get_i8(), Some(-1));
        assert!(s.is_empty());
        assert_eq!(s.get_u8(), None);
    }

    #[test]
    fn failure_semantics() {
        let d = [1u8, 2, 3];
        let mut s = BufferSource::new(&d);
        assert_eq!(s.get_u32_le(), None);
        assert_eq!(s.remaining(), 3);
        assert!(s.get_region(4).is_none());
        assert_eq!(s.remaining(), 3);
        assert!(!s.skip(4));
        assert!(s.is_empty());
        let mut s = BufferSource::new(&d);
        assert!(s.skip(3));
        assert!(s.is_empty());
    }

    #[test]
    fn varints() {
        let d = [0x80u8, 0x01, 0x03, 0x80];
        let mut s = BufferSource::new(&d);
        assert_eq!(s.parse_var_uint32(), Some(0x80));
        assert_eq!(s.parse_var_int32(), Some(-2));
        assert_eq!(s.parse_var_uint32(), None);
        assert_eq!(s.remaining(), 1);
    }
}
