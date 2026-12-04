//! Verified port of `disassembler_ztf.{h,cc}`: header / footer detection,
//! `ZtfParser` matching (absolute and relative references of the 24 types),
//! `ZtfWriter`, reference groups and `DisassemblerZtf`. T1: total, no panic,
//! no overflow, terminating, in bounds. Behaviour is identical to the
//! unverified port (`crates/zucchini/src/disasm/ztf.rs`), checked by
//! differential tests.

use vstd::prelude::*;
use vstd::slice::{slice_subrange, slice_to_vec};

use super::type_ztf::{add, sub, DeltaLineCol, LineCol, ZtfTranslator};
use crate::disasm_model::Reference;
use crate::pe::Fatal;

verus! {

/// `kNumTypes`: 4 pools x {abs, rel} x 1-3 digits.
pub const NUM_TYPES: usize = 24;
const FOOTER_MAGIC_SIZE: usize = 5;
const TOTAL_MAGIC_SIZE: usize = 9;
const DELIMITER: u8 = 0x2C;  // ','
const SIGN_PLUS: u8 = 0x2B;  // '+'
const SIGN_MINUS: u8 = 0x2D;  // '-'
const NEWLINE: u8 = 0x0A;

/// `ReferenceTypeTraits` (width and the two tags).
#[derive(Clone, Copy)]
pub struct RefGroup {
    pub width: u32,
    pub type_tag: u8,
    pub pool_tag: u8,
}

/// Decoded type tag: `pool * 6 + (rel ? 3 : 0) + digits - 1`, with the
/// delimiters of the pool and the reference width.
#[derive(Clone, Copy)]
pub struct TypeInfo {
    pub pool: u8,
    pub digits: u8,
    pub rel: bool,
    pub open: u8,
    pub close: u8,
    pub width: u8,
}

/// Width of type `tag` (0 for an invalid tag).
pub open spec fn type_width_spec(tag: u8) -> int {
    if tag >= 24 {
        0
    } else {
        let d = (tag % 6) % 3 + 1;
        if (tag % 6) >= 3 { 2 * d + 5 } else { 2 * d + 3 }
    }
}

/// `MakeZtfConfig` + the tag decoding. `None` for `tag >= 24`.
pub fn decode_type(tag: u8) -> (r: Option<TypeInfo>)
    ensures
        r.is_none() <==> tag >= 24,
        r matches Some(t) ==> 1 <= t.digits <= 3 && t.width as int == type_width_spec(tag)
            && t.pool == tag / 6 && (t.rel <==> tag % 6 >= 3) && t.digits == (tag % 6) % 3 + 1
            && t.width == (if t.rel { 2 * t.digits + 5 } else { 2 * t.digits + 3 }),
{
    if tag >= 24 {
        return None;
    }
    let idx = tag % 6;
    let pool = tag / 6;
    let digits = idx % 3 + 1;
    let rel = idx >= 3;
    let (open, close): (u8, u8) = if pool == 0 {
        (0x3C, 0x3E)  // <>
    } else if pool == 1 {
        (0x7B, 0x7D)  // {}
    } else if pool == 2 {
        (0x5B, 0x5D)  // []
    } else {
        (0x28, 0x29)  // ()
    };
    let width: u8 = if rel { digits * 2 + 5 } else { digits * 2 + 3 };
    Some(TypeInfo { pool, digits, rel, open, close, width })
}

// ---------------------------------------------------------------------------
// ZtfParser
// ---------------------------------------------------------------------------

/// `NextByte`: `None` past the end of the image.
fn byte_at(image: &[u8], pos: usize) -> (r: Option<u8>) {
    if pos < image.len() {
        Some(image[pos])
    } else {
        None
    }
}

fn match_char(image: &[u8], pos: usize, c: u8) -> (r: bool) {
    match byte_at(image, pos) {
        Some(b) => b == c,
        None => false,
    }
}

/// `MatchSign`: -1 for `-`, 1 for `+`.
fn match_sign(image: &[u8], pos: usize) -> (r: Option<i32>)
    ensures
        r matches Some(v) ==> v == 1 || v == -1,
{
    match byte_at(image, pos) {
        Some(b) => {
            if b == SIGN_MINUS {
                Some(-1)
            } else if b == SIGN_PLUS {
                Some(1)
            } else {
                None
            }
        },
        None => None,
    }
}

/// `MatchDigits`: `digits` decimal digits at `pos`, times `sign` (+-1). `-0`
/// is rejected.
fn match_digits(image: &[u8], pos: usize, digits: u8, sign: i32) -> (r: Option<i16>)
    requires
        1 <= digits <= 3,
        pos <= 0x1_0000_0100,
        sign == 1 || sign == -1,
{
    let mut output: i32 = 0;
    let mut i: u8 = 0;
    while i < digits
        invariant
            i <= digits,
            digits <= 3,
            pos <= 0x1_0000_0100,
            0 <= output <= 999,
            i == 0 ==> output == 0,
            i <= 1 ==> output <= 9,
            i <= 2 ==> output <= 99,
        decreases digits - i,
    {
        let b = match byte_at(image, pos + i as usize) {
            Some(b) => b,
            None => {
                return None;
            },
        };
        if b >= 0x30 && b <= 0x39 {
            output = output * 10 + (b - 0x30) as i32;
        } else {
            return None;
        }
        i += 1;
    }
    if output == 0 && sign < 0 {
        return None;  // Disallow "-0", "-00", etc.
    }
    let signed: i32 = if sign < 0 { -output } else { output };
    Some(signed as i16)
}

/// `MatchAtOffset` for an absolute reference of `info` (needs `hi <= image.len()`
/// only for the byte reads, which are guarded anyway).
fn match_abs(image: &[u8], hi: u32, info: &TypeInfo, offset: u32) -> (r: Option<LineCol>)
    requires
        1 <= info.digits <= 3,
{
    let w = info.width as usize;
    let off = offset as usize;
    let hi = hi as usize;
    if hi < w || off > hi - w {
        return None;
    }
    let d = info.digits as usize;
    if !match_char(image, off, info.open) {
        return None;
    }
    let line = match match_digits(image, off + 1, info.digits, 1) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    if !match_char(image, off + 1 + d, DELIMITER) {
        return None;
    }
    let col = match match_digits(image, off + 2 + d, info.digits, 1) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    if !match_char(image, off + 2 + 2 * d, info.close) {
        return None;
    }
    Some(LineCol { line, col })
}

/// `MatchAtOffset` for a relative reference.
fn match_rel(image: &[u8], hi: u32, info: &TypeInfo, offset: u32) -> (r: Option<DeltaLineCol>)
    requires
        1 <= info.digits <= 3,
{
    let w = info.width as usize;
    let off = offset as usize;
    let hi = hi as usize;
    if hi < w || off > hi - w {
        return None;
    }
    let d = info.digits as usize;
    if !match_char(image, off, info.open) {
        return None;
    }
    let line_sign = match match_sign(image, off + 1) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    let line = match match_digits(image, off + 2, info.digits, line_sign) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    if !match_char(image, off + 2 + d, DELIMITER) {
        return None;
    }
    let col_sign = match match_sign(image, off + 3 + d) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    let col = match match_digits(image, off + 4 + d, info.digits, col_sign) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    if !match_char(image, off + 4 + 2 * d, info.close) {
        return None;
    }
    Some(DeltaLineCol { line, col })
}

// ---------------------------------------------------------------------------
// ZtfWriter
// ---------------------------------------------------------------------------

/// Bytes of `new` equal those of `old` outside `[lo, hi)`, same length.
pub open spec fn untouched(old: Seq<u8>, new: Seq<u8>, lo: int, hi: int) -> bool {
    new.len() == old.len() && forall|j: int|
        0 <= j < old.len() && !(lo <= j < hi) ==> #[trigger] new[j] == old[j]
}

/// `SafeToWriteNumber`: `abs(val) < 10^digits`.
fn safe_to_write_number(digits: u8, val: i16) -> (r: bool)
    requires
        1 <= digits <= 3,
{
    let bound: i32 = if digits == 1 {
        10
    } else if digits == 2 {
        100
    } else {
        1000
    };
    let v = val as i32;
    -bound < v && v < bound
}

/// `SafeToWriteData`: `Ok(false)` for out of bounds or an overwritten `\n`;
/// `Err` where `lo + width` overflows.
fn safe_to_write_data(image: &[u8], lo: u32, width: u8) -> (r: Result<bool, Fatal>)
    ensures
        r matches Ok(true) ==> lo as int + width as int <= image.len(),
{
    let hi: u64 = lo as u64 + width as u64;
    if hi > 0xFFFF_FFFF {
        return Err(Fatal {});
    }
    let hi = hi as usize;
    if hi > image.len() {
        return Ok(false);
    }
    let mut i: usize = lo as usize;
    while i < hi
        invariant
            hi <= image.len(),
            i <= hi,
        decreases hi - i,
    {
        if image[i] == NEWLINE {
            return Ok(false);
        }
        i += 1;
    }
    Ok(true)
}

/// `PutNumber`: `digits` zero padded decimal digits of `|value|` at `pos`.
fn put_number(image: &mut [u8], pos: usize, digits: u8, value: i16)
    requires
        1 <= digits <= 3,
        pos + digits <= old(image).len(),
    ensures
        untouched(old(image)@, final(image)@, pos as int, pos as int + digits as int),
{
    let mut v: u32 = if value < 0 {
        (-(value as i32)) as u32
    } else {
        value as u32
    };
    let mut k: usize = digits as usize;
    while k > 0
        invariant
            k <= digits <= 3,
            pos + digits <= image.len(),
            untouched(old(image)@, image@, pos as int, pos as int + digits as int),
        decreases k,
    {
        k -= 1;
        image[pos + k] = 0x30u8 + (v % 10) as u8;
        v = v / 10;
    }
}

fn put_sign(image: &mut [u8], pos: usize, value: i16)
    requires
        pos < old(image).len(),
    ensures
        untouched(old(image)@, final(image)@, pos as int, pos as int + 1),
{
    image[pos] = if value >= 0 {
        SIGN_PLUS
    } else {
        SIGN_MINUS
    };
}

/// `Write(offset, LineCol)`: silently skipped when it cannot be represented.
fn write_abs(image: &mut [u8], info: &TypeInfo, offset: u32, abs: LineCol) -> (r: Result<(), Fatal>)
    requires
        1 <= info.digits <= 3,
        info.width == 2 * info.digits + 3,
    ensures
        untouched(old(image)@, final(image)@, offset as int, offset as int + info.width as int),
{
    if !safe_to_write_number(info.digits, abs.line) || !safe_to_write_number(info.digits, abs.col) {
        return Ok(());
    }
    match safe_to_write_data(image, offset, info.width) {
        Err(e) => {
            return Err(e);
        },
        Ok(false) => {
            return Ok(());
        },
        Ok(true) => {},
    }
    let pos = offset as usize;
    let d = info.digits as usize;
    image[pos] = info.open;
    put_number(image, pos + 1, info.digits, abs.line);
    image[pos + 1 + d] = DELIMITER;
    put_number(image, pos + 2 + d, info.digits, abs.col);
    image[pos + 2 + 2 * d] = info.close;
    Ok(())
}

/// `Write(offset, DeltaLineCol)`.
fn write_rel(image: &mut [u8], info: &TypeInfo, offset: u32, rel: DeltaLineCol) -> (r: Result<(), Fatal>)
    requires
        1 <= info.digits <= 3,
        info.width == 2 * info.digits + 5,
    ensures
        untouched(old(image)@, final(image)@, offset as int, offset as int + info.width as int),
{
    if !safe_to_write_number(info.digits, rel.line) || !safe_to_write_number(info.digits, rel.col) {
        return Ok(());
    }
    match safe_to_write_data(image, offset, info.width) {
        Err(e) => {
            return Err(e);
        },
        Ok(false) => {
            return Ok(());
        },
        Ok(true) => {},
    }
    let pos = offset as usize;
    let d = info.digits as usize;
    image[pos] = info.open;
    put_sign(image, pos + 1, rel.line);
    put_number(image, pos + 2, info.digits, rel.line);
    image[pos + 2 + d] = DELIMITER;
    put_sign(image, pos + 3 + d, rel.col);
    put_number(image, pos + 4 + d, info.digits, rel.col);
    image[pos + 4 + 2 * d] = info.close;
    Ok(())
}

/// `ZtfReferenceWriter<LineCol | DeltaLineCol>`: owns a copy of the translator
/// of the image it was made from; `tag` selects the reference type (an unknown
/// tag makes every write fail).
pub struct ZtfWriter {
    pub translator: ZtfTranslator,
    pub tag: u8,
}

impl ZtfWriter {
    /// `PutNext`. `Err` only where C++ would write out of bounds; silently
    /// ignored writes (invalid targets, unrepresentable numbers, a `\n` in the
    /// way) return `Ok`. Only `[location, location + width)` is modified.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> (res: Result<(), Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(r.location <= j < r.location as int
                    + type_width_spec(old(self).tag)) ==> #[trigger] final(image)@[j] == old(image)@[j],
    {
        let info = match decode_type(self.tag) {
            Some(i) => i,
            None => {
                return Err(Fatal {});
            },
        };
        if !info.rel {
            let lc = match self.translator.offset_to_line_col(r.target) {
                Some(lc) => {
                    if self.translator.is_valid(lc) {
                        lc
                    } else {
                        return Ok(());
                    }
                },
                None => {
                    return Ok(());
                },
            };
            write_abs(image, &info, r.location, lc)
        } else {
            let location_lc = match self.translator.offset_to_line_col(r.location) {
                Some(v) => v,
                None => {
                    return Ok(());
                },
            };
            let target_lc = match self.translator.offset_to_line_col(r.target) {
                Some(v) => v,
                None => {
                    return Ok(());
                },
            };
            let dlc = sub(target_lc, location_lc);
            if !self.translator.is_valid_delta(r.location, dlc) {
                return Ok(());
            }
            write_rel(image, &info, r.location, dlc)
        }
    }
}

// ---------------------------------------------------------------------------
// DisassemblerZtf
// ---------------------------------------------------------------------------

/// `ReadZtfHeader`: the image is at least header + footer long and starts with `ZTxt`.
fn read_ztf_header(image: &[u8]) -> (r: bool)
    ensures
        r ==> image.len() >= TOTAL_MAGIC_SIZE,
{
    image.len() >= TOTAL_MAGIC_SIZE && image[0] == 0x5A && image[1] == 0x54 && image[2] == 0x78
        && image[3] == 0x74
}

/// `DisassemblerZtf::QuickDetect`.
pub fn quick_detect_ztf(image: &[u8]) -> (r: bool) {
    read_ztf_header(image)
}

/// `DisassemblerZtf`.
pub struct DisassemblerZtf {
    /// The image shrunk to the end of the footer.
    pub image: Vec<u8>,
    pub translator: ZtfTranslator,
}

impl DisassemblerZtf {
    /// `Parse`: finds the first `txTZ\n` footer, shrinks to it and builds the
    /// translator.
    pub fn parse(image: &[u8]) -> (r: Option<Self>)
        ensures
            r matches Some(d) ==> d.image.len() <= image.len(),
    {
        if !read_ztf_header(image) {
            return None;
        }
        let n = image.len();
        let mut offset: usize = 0;
        while offset <= n - FOOTER_MAGIC_SIZE
            invariant
                n == image.len(),
                n >= TOTAL_MAGIC_SIZE,
                offset <= n,
            decreases n - offset,
        {
            if image[offset] == 0x74 && image[offset + 1] == 0x78 && image[offset + 2] == 0x54
                && image[offset + 3] == 0x5A && image[offset + 4] == NEWLINE {
                break;
            }
            offset += 1;
        }
        if offset > n - FOOTER_MAGIC_SIZE {
            return None;
        }
        let shrunk = slice_to_vec(slice_subrange(image, 0, offset + FOOTER_MAGIC_SIZE));
        let mut translator = ZtfTranslator::new();
        if !translator.init(shrunk.as_slice()) {
            return None;
        }
        Some(DisassemblerZtf { image: shrunk, translator })
    }

    pub fn size(&self) -> (r: usize) {
        self.image.len()
    }

    /// `Disassembler(2)`.
    pub fn num_equivalence_iterations(&self) -> (r: i32) {
        2
    }

    /// `MakeReferenceGroups`: per pool, abs 1-3 digits then rel 1-3 digits.
    pub fn reference_groups(&self) -> (r: Vec<RefGroup>)
        ensures
            r.len() == NUM_TYPES,
    {
        let mut v: Vec<RefGroup> = Vec::with_capacity(NUM_TYPES);
        let mut t: u8 = 0;
        while t < 24
            invariant
                t <= 24,
                v.len() == t,
            decreases 24 - t,
        {
            match decode_type(t) {
                Some(info) => {
                    v.push(RefGroup { width: info.width as u32, type_tag: t, pool_tag: info.pool });
                },
                None => {
                    // Unreachable: t < 24.
                    v.push(RefGroup { width: 0, type_tag: t, pool_tag: 0 });
                },
            }
            t += 1;
        }
        v
    }

    /// `ZtfReferenceReader::GetNext` drained over `[lo, hi)`. `Err` where C++
    /// would read past the image (`hi` beyond `size()`) or for an unknown tag.
    pub fn try_read_references(&mut self, type_tag: u8, lo: u32, hi: u32) -> (r: Result<
        Vec<Reference>,
        Fatal,
    >) {
        let info = match decode_type(type_tag) {
            Some(i) => i,
            None => {
                return Err(Fatal {});
            },
        };
        if hi as usize > self.image.len() {
            return Err(Fatal {});
        }
        if lo >= hi {
            return Ok(Vec::new());
        }
        let width = info.width as usize;
        let mut out: Vec<Reference> = Vec::new();
        let mut offset: usize = lo as usize;
        while offset < hi as usize
            invariant
                1 <= info.digits <= 3,
                offset <= hi as usize + 11,
                width <= 11,
                width >= 1,
            decreases hi as int + 11 - offset as int,
        {
            let loc = offset as u32;
            let target: Option<u32> = if info.rel {
                match match_rel(self.image.as_slice(), hi, &info, loc) {
                    Some(dlc) => match self.translator.offset_to_line_col(loc) {
                        Some(lc) => self.translator.line_col_to_offset(add(lc, dlc)),
                        None => None,
                    },
                    None => None,
                }
            } else {
                match match_abs(self.image.as_slice(), hi, &info, loc) {
                    Some(lc) => self.translator.line_col_to_offset(lc),
                    None => None,
                }
            };
            match target {
                Some(t) => {
                    out.push(Reference { location: loc, target: t });
                    offset += width;
                },
                None => {
                    offset += 1;
                },
            }
        }
        Ok(out)
    }

    /// `MakeWrite{Abs,Rel}`: owns a copy of the translator (<= 1001 offsets).
    pub fn make_writer(&mut self, type_tag: u8) -> (r: ZtfWriter) {
        ZtfWriter { translator: self.translator.clone_translator(), tag: type_tag }
    }
}

/// `element_detection.cc`'s `MakeDisassemblerWithoutFallback` for ZTF: `size()`
/// when `QuickDetect` and `Parse` succeed and `size() >= min_program_size`.
pub fn detect_ztf(image: &[u8], min_program_size: usize) -> (r: Option<usize>) {
    if quick_detect_ztf(image) {
        if let Some(d) = DisassemblerZtf::parse(image) {
            if d.size() >= min_program_size {
                return Some(d.size());
            }
        }
    }
    None
}

} // verus!
