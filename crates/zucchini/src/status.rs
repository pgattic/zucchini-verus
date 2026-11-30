//! Status codes from `zucchini.h` and the crate error type.

use std::fmt;

/// Zucchini status code; the numeric value doubles as a process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Success = 0,
    InvalidParam = 1,
    FileReadError = 2,
    FileWriteError = 3,
    PatchReadError = 4,
    PatchWriteError = 5,
    InvalidOldImage = 6,
    InvalidNewImage = 7,
    DiskFull = 8,
    IoError = 9,
    Fatal = 10,
}

impl Status {
    /// Numeric code (also the process exit code).
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// Error carrying a status code and a static human-readable reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    pub status: Status,
    pub reason: &'static str,
}

impl Error {
    pub const fn new(status: Status, reason: &'static str) -> Self {
        Error { status, reason }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} ({}): {}", self.status, self.status.code(), self.reason)
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_cpp() {
        assert_eq!(Status::Success.code(), 0);
        assert_eq!(Status::PatchReadError.code(), 4);
        assert_eq!(Status::InvalidNewImage.code(), 7);
        assert_eq!(Status::Fatal.code(), 10);
    }

    #[test]
    fn display() {
        let e = Error::new(Status::Fatal, "boom");
        assert_eq!(e.to_string(), "Fatal (10): boom");
    }
}
