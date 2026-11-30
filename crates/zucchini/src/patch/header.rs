//! Port of `PatchHeader`, `PatchElementHeader` and `RawDeltaUnit` from `patch_utils.h`.

use crate::buffer_source::BufferSource;
use crate::types::{INVALID_VERSION, Offset};

/// Magic at the start of a patch: `"Zucc"` little-endian.
pub const MAGIC: u32 = b'Z' as u32 | (b'u' as u32) << 8 | (b'c' as u32) << 16 | (b'c' as u32) << 24;

/// Serialized size of [`PatchHeader`].
pub const PATCH_HEADER_SIZE: usize = 24;
/// Serialized size of [`PatchElementHeader`].
pub const PATCH_ELEMENT_HEADER_SIZE: usize = 22;

/// Header at the beginning of an ensemble patch (24 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchHeader {
    pub magic: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub old_size: u32,
    pub old_crc: u32,
    pub new_size: u32,
    pub new_crc: u32,
}

impl Default for PatchHeader {
    fn default() -> Self {
        PatchHeader {
            magic: 0,
            major_version: INVALID_VERSION,
            minor_version: INVALID_VERSION,
            old_size: 0,
            old_crc: 0,
            new_size: 0,
            new_crc: 0,
        }
    }
}

impl PatchHeader {
    /// Reads a header; consumes nothing on failure.
    pub fn read(source: &mut BufferSource<'_>) -> Option<PatchHeader> {
        let mut s = *source;
        let h = PatchHeader {
            magic: s.get_u32()?,
            major_version: s.get_u16()?,
            minor_version: s.get_u16()?,
            old_size: s.get_u32()?,
            old_crc: s.get_u32()?,
            new_size: s.get_u32()?,
            new_crc: s.get_u32()?,
        };
        *source = s;
        Some(h)
    }

    /// Appends the 24-byte serialization.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.magic.to_le_bytes());
        out.extend_from_slice(&self.major_version.to_le_bytes());
        out.extend_from_slice(&self.minor_version.to_le_bytes());
        out.extend_from_slice(&self.old_size.to_le_bytes());
        out.extend_from_slice(&self.old_crc.to_le_bytes());
        out.extend_from_slice(&self.new_size.to_le_bytes());
        out.extend_from_slice(&self.new_crc.to_le_bytes());
    }
}

/// Header of a patch element (22 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchElementHeader {
    pub old_offset: u32,
    pub old_length: u32,
    pub new_offset: u32,
    pub new_length: u32,
    /// Raw `ExecutableType` value (not yet validated).
    pub exe_type: u32,
    pub version: u16,
}

impl PatchElementHeader {
    /// Reads a header; consumes nothing on failure.
    pub fn read(source: &mut BufferSource<'_>) -> Option<PatchElementHeader> {
        let mut s = *source;
        let h = PatchElementHeader {
            old_offset: s.get_u32()?,
            old_length: s.get_u32()?,
            new_offset: s.get_u32()?,
            new_length: s.get_u32()?,
            exe_type: s.get_u32()?,
            version: s.get_u16()?,
        };
        *source = s;
        Some(h)
    }

    /// Appends the 22-byte serialization.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.old_offset.to_le_bytes());
        out.extend_from_slice(&self.old_length.to_le_bytes());
        out.extend_from_slice(&self.new_offset.to_le_bytes());
        out.extend_from_slice(&self.new_length.to_le_bytes());
        out.extend_from_slice(&self.exe_type.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
    }
}

/// A raw FIX operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RawDeltaUnit {
    /// Offset in copy regions.
    pub copy_offset: Offset,
    /// Bytewise difference.
    pub diff: i8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic() {
        assert_eq!(MAGIC, 0x6363_755A);
    }

    #[test]
    fn header_roundtrip() {
        let h = PatchHeader {
            magic: MAGIC,
            major_version: 2,
            minor_version: 0,
            old_size: 1,
            old_crc: 2,
            new_size: 3,
            new_crc: 4,
        };
        let mut v = Vec::new();
        h.write(&mut v);
        assert_eq!(v.len(), PATCH_HEADER_SIZE);
        let mut s = BufferSource::new(&v);
        assert_eq!(PatchHeader::read(&mut s), Some(h));
        assert!(s.is_empty());
        let mut s = BufferSource::new(&v[..23]);
        assert_eq!(PatchHeader::read(&mut s), None);
        assert_eq!(s.remaining(), 23);
    }

    #[test]
    fn element_header_roundtrip() {
        let h = PatchElementHeader {
            old_offset: 1,
            old_length: 2,
            new_offset: 3,
            new_length: 4,
            exe_type: 0x1234_5678,
            version: 1,
        };
        let mut v = Vec::new();
        h.write(&mut v);
        assert_eq!(v.len(), PATCH_ELEMENT_HEADER_SIZE);
        let mut s = BufferSource::new(&v);
        assert_eq!(PatchElementHeader::read(&mut s), Some(h));
    }
}
