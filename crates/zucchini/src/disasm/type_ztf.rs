//! Port of `type_ztf.h`: line/column types for the Zucchini Text Format.

/// `ztf::dim_t`.
pub type Dim = i16;

/// Exclusive upper bound on the number of lines and/or columns (`kMaxDimValue`).
pub const MAX_DIM_VALUE: usize = 1000;

/// `ztf::SignChar::kMinus`.
pub const SIGN_MINUS: u8 = b'-';
/// `ztf::SignChar::kPlus`.
pub const SIGN_PLUS: u8 = b'+';

/// 1-based line and column (`ztf::LineCol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineCol {
    pub line: Dim,
    pub col: Dim,
}

/// Line / column delta (`ztf::DeltaLineCol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaLineCol {
    pub line: Dim,
    pub col: Dim,
}

/// `operator-(LineCol, LineCol)`: int arithmetic truncated to `dim_t`.
pub fn sub(lhs: LineCol, rhs: LineCol) -> DeltaLineCol {
    DeltaLineCol {
        line: (lhs.line as i32 - rhs.line as i32) as Dim,
        col: (lhs.col as i32 - rhs.col as i32) as Dim,
    }
}

/// `operator+(LineCol, DeltaLineCol)`: int arithmetic truncated to `dim_t`.
pub fn add(lhs: LineCol, rhs: DeltaLineCol) -> LineCol {
    LineCol {
        line: (lhs.line as i32 + rhs.line as i32) as Dim,
        col: (lhs.col as i32 + rhs.col as i32) as Dim,
    }
}
