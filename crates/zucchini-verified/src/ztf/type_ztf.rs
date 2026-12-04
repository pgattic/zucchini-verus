//! Verified `type_ztf.h` (line/column types, int16-truncating arithmetic) and
//! `ZtfTranslator` (offset <-> line/column).

use vstd::prelude::*;

use crate::pe::upper_bound;

verus! {

/// Exclusive upper bound on the number of lines and/or columns (`kMaxDimValue`).
pub const MAX_DIM_VALUE: usize = 1000;

/// 1-based line and column (`ztf::LineCol`, `dim_t` = int16).
#[derive(Clone, Copy)]
pub struct LineCol {
    pub line: i16,
    pub col: i16,
}

/// Line / column delta (`ztf::DeltaLineCol`).
#[derive(Clone, Copy)]
pub struct DeltaLineCol {
    pub line: i16,
    pub col: i16,
}

/// `operator-(LineCol, LineCol)`: int arithmetic truncated to `dim_t`.
pub fn sub(lhs: LineCol, rhs: LineCol) -> (r: DeltaLineCol) {
    DeltaLineCol {
        line: ((lhs.line as i32) - (rhs.line as i32)) as i16,
        col: ((lhs.col as i32) - (rhs.col as i32)) as i16,
    }
}

/// `operator+(LineCol, DeltaLineCol)`: int arithmetic truncated to `dim_t`.
pub fn add(lhs: LineCol, rhs: DeltaLineCol) -> (r: LineCol) {
    LineCol {
        line: ((lhs.line as i32) + (rhs.line as i32)) as i16,
        col: ((lhs.col as i32) + (rhs.col as i32)) as i16,
    }
}

/// Translates among `Offset`, `LineCol` and `DeltaLineCol`.
pub struct ZtfTranslator {
    /// Sorted starting offset of each line plus the image size as sentinel: `{0, ..., size}`.
    pub line_starts: Vec<u32>,
}

impl ZtfTranslator {
    pub fn new() -> (r: Self) {
        ZtfTranslator { line_starts: Vec::new() }
    }

    pub fn clone_translator(&self) -> (r: Self) {
        ZtfTranslator { line_starts: vstd::slice::slice_to_vec(self.line_starts.as_slice()) }
    }

    /// `Init`: records the line starts of `image`. `false` on too many lines, a
    /// line too long, or an image that does not end in `\n`.
    pub fn init(&mut self, image: &[u8]) -> (r: bool) {
        let mut ls: Vec<u32> = Vec::new();
        ls.push(0);
        let mut prev: u32 = 0;
        let mut i: usize = 0;
        while i < image.len()
            invariant
                i <= image.len(),
                ls.len() >= 1,
                ls.len() <= MAX_DIM_VALUE,
                prev as int <= i as int,
            decreases image.len() - i,
        {
            if image[i] == 10u8 {
                if ls.len() >= MAX_DIM_VALUE {
                    return false;
                }
                if i + 1 > 0xFFFF_FFFF {
                    return false;
                }
                let start = (i + 1) as u32;
                ls.push(start);
                if start - prev >= 1000 {
                    return false;
                }
                prev = start;
            }
            i += 1;
        }
        let ok = prev as usize == image.len();
        self.line_starts = ls;
        ok
    }

    /// `IsValid(LineCol)`.
    pub fn is_valid(&self, lc: LineCol) -> (r: bool)
        ensures
            r ==> 1 <= lc.line && lc.line as int + 1 <= self.line_starts.len() && 1 <= lc.col,
    {
        let n = self.line_starts.len();
        if n == 0 {
            return false;
        }
        if lc.line < 1 || lc.col < 1 {
            return false;
        }
        let line = lc.line as usize;
        if line > n - 1 {
            return false;
        }
        let len = self.line_starts[line].wrapping_sub(self.line_starts[line - 1]);
        (lc.col as u32) <= len
    }

    /// `IsValid(offset, DeltaLineCol)`.
    pub fn is_valid_delta(&self, offset: u32, dlc: DeltaLineCol) -> (r: bool) {
        match self.offset_to_line_col(offset) {
            Some(abs_lc) => self.is_valid(add(abs_lc, dlc)),
            None => false,
        }
    }

    /// `LineColToOffset`: `None` stands for `kInvalidOffset`.
    pub fn line_col_to_offset(&self, lc: LineCol) -> (r: Option<u32>) {
        if !self.is_valid(lc) {
            return None;
        }
        let line = lc.line as usize;
        Some(self.line_starts[line - 1].wrapping_add(lc.col as u32).wrapping_sub(1))
    }

    /// `OffsetToLineCol`.
    pub fn offset_to_line_col(&self, offset: u32) -> (r: Option<LineCol>) {
        let n = self.line_starts.len();
        if n == 0 {
            return None;
        }
        let back = self.line_starts[n - 1];
        if offset >= back {
            return None;
        }
        // `SearchForRange`: `--upper_bound`.
        let it = upper_bound(self.line_starts.as_slice(), offset as usize);
        if it == 0 {
            return None;
        }
        let idx = it - 1;
        // idx < n, so idx + 1 <= n; truncation to int16 as in C++ (n <= 1001 after `init`).
        let line = (idx + 1) as i16;
        let col = offset.wrapping_sub(self.line_starts[idx]).wrapping_add(1) as i16;
        Some(LineCol { line, col })
    }
}

} // verus!
