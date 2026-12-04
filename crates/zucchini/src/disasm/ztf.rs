//! Port of `disassembler_ztf.{h,cc}`: Zucchini Text Format (ZTF).
//!
//! `ZtfTranslator` (offset <-> line/column), `ZtfParser` (absolute / relative reference
//! matching), `ZtfWriter` (reference writing), the 24 reference types (4 pools x {abs, rel} x
//! 1-3 digits) and `UnverifiedZtf`. Where C++ would hit a `CHECK` / out-of-bounds read the port
//! returns `Err` / `false`.

use crate::status::{Error, Status};
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag};

use super::type_ztf::*;
use super::{std_partition_point, ReferenceTypeTraits};

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

const DELIMITER: u8 = b',';
const HEADER_MAGIC_SIZE: usize = 4;
const FOOTER_MAGIC_SIZE: usize = 5;
const TOTAL_MAGIC_SIZE: usize = HEADER_MAGIC_SIZE + FOOTER_MAGIC_SIZE;
/// Number of characters that aren't digits in each type of reference.
const NUM_CONST_CHAR_IN_ABS: u8 = 3;
const NUM_CONST_CHAR_IN_REL: u8 = 5;
/// `kMaxDigitCount`.
pub const MAX_DIGIT_COUNT: usize = 3;

/// `DisassemblerZtf::ReferencePool`.
pub mod pool {
    pub const ANGLES: u8 = 0;
    pub const BRACES: u8 = 1;
    pub const BRACKETS: u8 = 2;
    pub const PARENTHESES: u8 = 3;
}

/// `DisassemblerZtf::ReferenceType` (`kNumTypes` = 24): `pool * 6 + (rel ? 3 : 0) + digits - 1`.
pub const NUM_TYPES: usize = 24;

/// `ZtfConfig`.
#[derive(Debug, Clone, Copy)]
struct ZtfConfig {
    digits_per_dim: u8,
    open_char: u8,
    close_char: u8,
}

impl ZtfConfig {
    fn abs_width(&self) -> u8 {
        self.digits_per_dim * 2 + NUM_CONST_CHAR_IN_ABS
    }
    fn rel_width(&self) -> u8 {
        self.digits_per_dim * 2 + NUM_CONST_CHAR_IN_REL
    }
}

/// `MakeZtfConfig`.
fn make_ztf_config(pool: u8, digits: u8) -> ZtfConfig {
    let (open_char, close_char) = match pool {
        pool::ANGLES => (b'<', b'>'),
        pool::BRACES => (b'{', b'}'),
        pool::BRACKETS => (b'[', b']'),
        _ => (b'(', b')'),
    };
    ZtfConfig { digits_per_dim: digits, open_char, close_char }
}

/// Decodes a type tag into `(pool, digits, is_rel)`.
fn decode_type(tag: TypeTag) -> Option<(u8, u8, bool)> {
    let t = tag.0 as usize;
    if t >= NUM_TYPES {
        return None;
    }
    let idx = t % 6;
    Some(((t / 6) as u8, (idx % 3) as u8 + 1, idx >= 3))
}

// ---------------------------------------------------------------------------
// ZtfTranslator
// ---------------------------------------------------------------------------

/// Translates among `Offset`, `LineCol` and `DeltaLineCol` (`ZtfTranslator`).
#[derive(Debug, Clone, Default)]
pub struct ZtfTranslator {
    /// Sorted starting offset of each line plus the image size as sentinel: `{0, ..., size}`.
    line_starts: Vec<Offset>,
}

impl ZtfTranslator {
    pub fn new() -> Self {
        ZtfTranslator { line_starts: Vec::new() }
    }

    /// `Init`: records the line starts of `image`. `false` on too many lines or a line too long
    /// (or, instead of C++'s `CHECK_EQ`, an image whose last byte is not `\n`).
    pub fn init(&mut self, image: &[u8]) -> bool {
        self.line_starts.clear();
        self.line_starts.push(0);
        let mut i = 0usize;
        while i < image.len() {
            if image[i] == b'\n' {
                if self.line_starts.len() >= MAX_DIM_VALUE {
                    return false;
                }
                let start = match u32::try_from(i + 1) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                let prev = self.line_starts[self.line_starts.len() - 1];
                self.line_starts.push(start);
                if (start - prev) as usize >= MAX_DIM_VALUE {
                    return false;
                }
            }
            i += 1;
        }
        self.line_starts[self.line_starts.len() - 1] as usize == image.len()
    }

    fn num_lines(&self) -> Offset {
        (self.line_starts.len() as Offset).wrapping_sub(1)
    }

    fn line_length(&self, line: u16) -> Offset {
        self.line_starts[line as usize].wrapping_sub(self.line_starts[line as usize - 1])
    }

    /// `IsValid(LineCol)`.
    pub fn is_valid(&self, lc: LineCol) -> bool {
        if self.line_starts.is_empty() {
            return false;
        }
        lc.line >= 1
            && lc.col >= 1
            && (lc.line as Offset) <= self.num_lines()
            && (lc.col as Offset) <= self.line_length(lc.line as u16)
    }

    /// `IsValid(offset, DeltaLineCol)`.
    pub fn is_valid_delta(&self, offset: Offset, dlc: DeltaLineCol) -> bool {
        let abs_lc = match self.offset_to_line_col(offset) {
            Some(v) => v,
            None => return false,
        };
        // `CheckAdd` on two int16 values never overflows the promoted type.
        self.is_valid(add(abs_lc, dlc))
    }

    /// `LineColToOffset`: `None` stands for `kInvalidOffset`.
    pub fn line_col_to_offset(&self, lc: LineCol) -> Option<Offset> {
        if !self.is_valid(lc) {
            return None;
        }
        Some(self.line_starts[lc.line as usize - 1] + lc.col as Offset - 1)
    }

    /// `OffsetToLineCol`.
    pub fn offset_to_line_col(&self, offset: Offset) -> Option<LineCol> {
        let back = *self.line_starts.last()?;
        if offset >= back {
            return None;
        }
        // `SearchForRange`: `--upper_bound`.
        let it = std_partition_point(&self.line_starts, |&e| e <= offset);
        if it == 0 {
            return None;
        }
        let idx = it - 1;
        let line = (idx + 1) as Dim;
        let col = offset.wrapping_sub(self.line_starts[idx]).wrapping_add(1) as Dim;
        Some(LineCol { line, col })
    }
}

// ---------------------------------------------------------------------------
// ZtfParser
// ---------------------------------------------------------------------------

struct ZtfParser<'a> {
    image: &'a [u8],
    hi: Offset,
    config: ZtfConfig,
    offset: Offset,
}

impl<'a> ZtfParser<'a> {
    fn new(hi: Offset, image: &'a [u8], config: ZtfConfig) -> Self {
        ZtfParser { image, hi, config, offset: 0 }
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.image.get(self.offset as usize).copied();
        self.offset = self.offset.wrapping_add(1);
        b
    }

    /// `MatchAtOffset` for an absolute reference.
    fn match_abs(&mut self, offset: Offset) -> Option<LineCol> {
        let w = self.config.abs_width() as Offset;
        if self.hi < w || offset > self.hi - w {
            return None;
        }
        self.offset = offset;
        self.match_char(self.config.open_char)?;
        let line = self.match_digits(1)?;
        self.match_char(DELIMITER)?;
        let col = self.match_digits(1)?;
        self.match_char(self.config.close_char)?;
        Some(LineCol { line, col })
    }

    /// `MatchAtOffset` for a relative reference.
    fn match_rel(&mut self, offset: Offset) -> Option<DeltaLineCol> {
        let w = self.config.rel_width() as Offset;
        if self.hi < w || offset > self.hi - w {
            return None;
        }
        self.offset = offset;
        self.match_char(self.config.open_char)?;
        let line_sign = self.match_sign()?;
        let line = self.match_digits(line_sign)?;
        self.match_char(DELIMITER)?;
        let col_sign = self.match_sign()?;
        let col = self.match_digits(col_sign)?;
        self.match_char(self.config.close_char)?;
        Some(DeltaLineCol { line, col })
    }

    fn match_char(&mut self, c: u8) -> Option<()> {
        if self.next_byte()? == c { Some(()) } else { None }
    }

    fn match_sign(&mut self) -> Option<Dim> {
        match self.next_byte()? {
            SIGN_MINUS => Some(-1),
            SIGN_PLUS => Some(1),
            _ => None,
        }
    }

    fn match_digits(&mut self, sign: Dim) -> Option<Dim> {
        let mut output: Dim = 0;
        let mut i = 0;
        while i < self.config.digits_per_dim {
            let digit = self.next_byte()?;
            if digit.is_ascii_digit() {
                output = output * 10 + (digit - b'0') as Dim;
            } else {
                return None;
            }
            i += 1;
        }
        if output == 0 && sign < 0 {
            return None; // Disallow "-0", "-00", etc.
        }
        Some(sign * output)
    }
}

// ---------------------------------------------------------------------------
// ZtfWriter
// ---------------------------------------------------------------------------

/// `ZtfReferenceWriter<LineCol | DeltaLineCol>` (with its `ZtfWriter`). Owns a copy of the
/// translator (the C++ object holds a reference).
#[derive(Debug, Clone)]
pub struct ZtfWriter {
    translator: ZtfTranslator,
    /// `None`: unknown type tag, every write fails.
    config: Option<(ZtfConfig, bool)>,
}

impl ZtfWriter {
    /// `PutNext`. `Err` only where C++ would write out of bounds; silently ignored writes
    /// (invalid targets, unrepresentable numbers, a `\n` in the way) return `Ok`.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        let (cfg, rel) = self.config.ok_or(fatal("ztf writer: unknown type tag"))?;
        if !rel {
            let lc = match self.translator.offset_to_line_col(r.target) {
                Some(lc) if self.translator.is_valid(lc) => lc,
                _ => return Ok(()),
            };
            write_abs(image, &cfg, r.location, lc)
        } else {
            let location_lc = match self.translator.offset_to_line_col(r.location) {
                Some(v) => v,
                None => return Ok(()),
            };
            let target_lc = match self.translator.offset_to_line_col(r.target) {
                Some(v) => v,
                None => return Ok(()),
            };
            let dlc = sub(target_lc, location_lc);
            if !self.translator.is_valid_delta(r.location, dlc) {
                return Ok(());
            }
            write_rel(image, &cfg, r.location, dlc)
        }
    }
}

fn safe_to_write_number(cfg: &ZtfConfig, val: Dim) -> bool {
    let bound = 10i32.pow(cfg.digits_per_dim as u32);
    (val as i32).abs() < bound
}

/// `SafeToWriteData`: `Ok(false)` for out of bounds or an overwritten `\n`.
fn safe_to_write_data(image: &[u8], lo: Offset, width: u8) -> Result<bool, Error> {
    let hi = lo.checked_add(width as Offset).ok_or(fatal("ztf writer: offset overflow"))?;
    if hi as usize > image.len() {
        return Ok(false);
    }
    let mut i = lo as usize;
    while i < hi as usize {
        if image[i] == b'\n' {
            return Ok(false);
        }
        i += 1;
    }
    Ok(true)
}

fn put_number(image: &mut [u8], pos: &mut usize, cfg: &ZtfConfig, value: Dim) {
    let mut v = (value as i32).unsigned_abs();
    let n = cfg.digits_per_dim as usize;
    let mut k = n;
    while k > 0 {
        k -= 1;
        image[*pos + k] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    *pos += n;
}

fn put_sign(image: &mut [u8], pos: &mut usize, value: Dim) {
    image[*pos] = if value >= 0 { SIGN_PLUS } else { SIGN_MINUS };
    *pos += 1;
}

fn write_abs(image: &mut [u8], cfg: &ZtfConfig, offset: Offset, abs: LineCol) -> Result<(), Error> {
    if !safe_to_write_number(cfg, abs.line)
        || !safe_to_write_number(cfg, abs.col)
        || !safe_to_write_data(image, offset, cfg.abs_width())?
    {
        return Ok(());
    }
    let mut pos = offset as usize;
    image[pos] = cfg.open_char;
    pos += 1;
    put_number(image, &mut pos, cfg, abs.line);
    image[pos] = DELIMITER;
    pos += 1;
    put_number(image, &mut pos, cfg, abs.col);
    image[pos] = cfg.close_char;
    Ok(())
}

fn write_rel(image: &mut [u8], cfg: &ZtfConfig, offset: Offset, rel: DeltaLineCol) -> Result<(), Error> {
    if !safe_to_write_number(cfg, rel.line)
        || !safe_to_write_number(cfg, rel.col)
        || !safe_to_write_data(image, offset, cfg.rel_width())?
    {
        return Ok(());
    }
    let mut pos = offset as usize;
    image[pos] = cfg.open_char;
    pos += 1;
    put_sign(image, &mut pos, rel.line);
    put_number(image, &mut pos, cfg, rel.line);
    image[pos] = DELIMITER;
    pos += 1;
    put_sign(image, &mut pos, rel.col);
    put_number(image, &mut pos, cfg, rel.col);
    image[pos] = cfg.close_char;
    Ok(())
}

// ---------------------------------------------------------------------------
// UnverifiedZtf
// ---------------------------------------------------------------------------

/// `ReadZtfHeader`: the image is at least header + footer long and starts with `ZTxt`.
fn read_ztf_header(image: &[u8]) -> bool {
    image.len() >= TOTAL_MAGIC_SIZE && image.starts_with(b"ZTxt")
}

/// The unverified port of `DisassemblerZtf`: kept only as the differential reference for the
/// verified implementation (`zucchini_verified::ztf`, adapter `ztf_verified.rs`).
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct UnverifiedZtf {
    /// The image shrunk to the end of the footer.
    image: Vec<u8>,
    translator: ZtfTranslator,
}

impl UnverifiedZtf {
    pub const VERSION: u16 = 1;

    /// `QuickDetect`.
    pub fn quick_detect(image: &[u8]) -> bool {
        read_ztf_header(image)
    }

    /// `Parse`: finds the first `txTZ\n` footer, shrinks to it and builds the translator.
    pub fn parse(image: &[u8]) -> Option<Self> {
        if !read_ztf_header(image) {
            return None;
        }
        let mut offset = 0usize;
        while offset <= image.len() - FOOTER_MAGIC_SIZE {
            if image[offset] == b't'
                && image[offset + 1] == b'x'
                && image[offset + 2] == b'T'
                && image[offset + 3] == b'Z'
                && image[offset + 4] == b'\n'
            {
                break;
            }
            offset += 1;
        }
        if offset > image.len() - FOOTER_MAGIC_SIZE {
            return None;
        }
        let shrunk = image[..offset + FOOTER_MAGIC_SIZE].to_vec();
        let mut translator = ZtfTranslator::new();
        if !translator.init(&shrunk) {
            return None;
        }
        Some(UnverifiedZtf { image: shrunk, translator })
    }

    pub fn size(&self) -> usize {
        self.image.len()
    }

    pub fn exe_type(&self) -> ExecutableType {
        ExecutableType::Ztf
    }

    pub fn exe_type_string(&self) -> String {
        "Zucchini Text Format".to_string()
    }

    /// `Disassembler(2)`.
    pub fn num_equivalence_iterations(&self) -> i32 {
        2
    }

    pub fn translator(&self) -> &ZtfTranslator {
        &self.translator
    }

    /// `MakeReferenceGroups`: per pool, abs 1-3 digits then rel 1-3 digits.
    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        let mut v = Vec::with_capacity(NUM_TYPES);
        let mut t = 0usize;
        while t < NUM_TYPES {
            let (pool, digits, rel) = match decode_type(TypeTag(t as u8)) {
                Some(x) => x,
                None => break,
            };
            let cfg = make_ztf_config(pool, digits);
            let width = if rel { cfg.rel_width() } else { cfg.abs_width() } as Offset;
            v.push(ReferenceTypeTraits { width, type_tag: TypeTag(t as u8), pool_tag: PoolTag(pool) });
            t += 1;
        }
        v
    }

    /// `ZtfReferenceReader::GetNext` drained over `[lo, hi)`. `Err` where C++ would read past
    /// the image (`hi` beyond `size()`) or for an unknown tag.
    pub fn try_read_references(&mut self, type_tag: TypeTag, lo: Offset, hi: Offset) -> Result<Vec<Reference>, Error> {
        let (pool, digits, rel) = decode_type(type_tag).ok_or(fatal("ztf: unknown type tag"))?;
        if hi as usize > self.image.len() {
            return Err(fatal("ztf: reader range beyond image"));
        }
        let cfg = make_ztf_config(pool, digits);
        let width = if rel { cfg.rel_width() } else { cfg.abs_width() } as Offset;
        let mut parser = ZtfParser::new(hi, &self.image, cfg);
        let mut out = Vec::new();
        let mut offset = lo;
        while offset < hi {
            let target = if rel {
                match parser.match_rel(offset) {
                    Some(dlc) => match self.translator.offset_to_line_col(offset) {
                        Some(lc) => self.translator.line_col_to_offset(add(lc, dlc)),
                        None => None,
                    },
                    None => None,
                }
            } else {
                match parser.match_abs(offset) {
                    Some(lc) => self.translator.line_col_to_offset(lc),
                    None => None,
                }
            };
            match target {
                Some(target) => {
                    out.push(Reference { location: offset, target });
                    offset += width;
                }
                None => offset += 1,
            }
        }
        Ok(out)
    }

    pub fn read_references(&mut self, type_tag: TypeTag, lo: Offset, hi: Offset) -> Vec<Reference> {
        self.try_read_references(type_tag, lo, hi).unwrap_or_default()
    }

    /// `MakeWrite{Abs,Rel}`.
    pub fn make_writer(&mut self, type_tag: TypeTag) -> ZtfWriter {
        let config = decode_type(type_tag).map(|(pool, digits, rel)| (make_ztf_config(pool, digits), rel));
        ZtfWriter { translator: self.translator.clone(), config }
    }
}

#[cfg(test)]
mod tests;
