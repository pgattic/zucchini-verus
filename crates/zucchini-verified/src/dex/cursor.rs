//! `BufferSource` subset over `image` with an explicit cursor `pos` (an absolute
//! offset, always `<= image.len()`): alignment, skipping, little-endian `u32`,
//! (s/u)leb128 limited to five bytes. A failed call leaves the caller's cursor
//! alone; every caller abandons the parse on failure (as C++ does).

use vstd::prelude::*;

use crate::pe::type_win_pe::read_u32;

verus! {

/// `AlignOn(image, 4)`.
pub fn align_on4(len: usize, pos: usize) -> (r: Option<usize>)
    requires
        pos <= len,
    ensures
        r matches Some(p) ==> pos <= p && p <= len,
{
    let rem = pos % 4;
    let pad = if rem == 0 {
        0
    } else {
        4 - rem
    };
    if pad > len - pos {
        None
    } else {
        Some(pos + pad)
    }
}

/// `Skip(n)`.
pub fn skip(len: usize, pos: usize, n: usize) -> (r: Option<usize>)
    requires
        pos <= len,
    ensures
        r matches Some(p) ==> pos <= p && p <= len,
{
    if n > len - pos {
        None
    } else {
        Some(pos + n)
    }
}

/// `GetValue<uint32_t>`: the value and the cursor after it.
pub fn get_u32(img: &[u8], pos: usize) -> (r: Option<(u32, usize)>)
    requires
        pos <= img.len(),
    ensures
        r matches Some((_, p)) ==> pos < p && p <= img.len(),
{
    match read_u32(img, pos) {
        Some(v) => Some((v, pos + 4)),
        None => None,
    }
}

/// `GetUleb128`: at most 5 bytes, the high bits of the 5th are discarded.
pub fn get_uleb128(img: &[u8], pos: usize) -> (r: Option<(u32, usize)>)
    requires
        pos <= img.len(),
    ensures
        r matches Some((_, p)) ==> pos < p && p <= img.len(),
{
    let rem = img.len() - pos;
    let n = if rem < 5 {
        rem
    } else {
        5
    };
    let mut value: u32 = 0;
    let mut i: usize = 0;
    while i < n
        invariant
            n <= 5,
            n <= img.len() - pos,
            i <= n,
        decreases n - i,
    {
        let b = img[pos + i] as u32;
        let shift = (7 * i) as u32;
        value = value | ((b & 0x7F) << shift);
        if b & 0x80 == 0 {
            return Some((value, pos + i + 1));
        }
        i += 1;
    }
    None
}

/// `GetSleb128`.
pub fn get_sleb128(img: &[u8], pos: usize) -> (r: Option<(i32, usize)>)
    requires
        pos <= img.len(),
    ensures
        r matches Some((_, p)) ==> pos < p && p <= img.len(),
{
    let rem = img.len() - pos;
    let n = if rem < 5 {
        rem
    } else {
        5
    };
    let mut value: u32 = 0;
    let mut i: usize = 0;
    while i < n
        invariant
            n <= 5,
            n <= img.len() - pos,
            i <= n,
        decreases n - i,
    {
        let b = img[pos + i] as u32;
        let shift = (7 * i) as u32;
        value = value | ((b & 0x7F) << shift);
        if b & 0x80 == 0 {
            let v: i32 = if shift == 28 {
                value as i32
            } else {
                // SignExtend(shift + 6, value) for int32.
                let k: u32 = 31 - (shift + 6);
                ((value << k) as i32) >> k
            };
            return Some((v, pos + i + 1));
        }
        i += 1;
    }
    None
}

/// `SkipLeb128` (five bytes at most).
pub fn skip_leb128(img: &[u8], pos: usize) -> (r: Option<usize>)
    requires
        pos <= img.len(),
    ensures
        r matches Some(p) ==> pos < p && p <= img.len(),
{
    let rem = img.len() - pos;
    let n = if rem < 5 {
        rem
    } else {
        5
    };
    let mut i: usize = 0;
    while i < n
        invariant
            n <= 5,
            n <= img.len() - pos,
            i <= n,
        decreases n - i,
    {
        if img[pos + i] & 0x80 == 0 {
            return Some(pos + i + 1);
        }
        i += 1;
    }
    None
}


} // verus!
