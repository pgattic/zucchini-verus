//! Port of `buffer_source.cc`, restricted to what the patch reader needs.

/// A forward-only, bounds-checked cursor over a byte slice. Cheap to copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BufferSource<'a> {
    data: &'a [u8],
}

impl<'a> BufferSource<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        BufferSource { data }
    }

    /// Remaining bytes.
    pub fn as_slice(&self) -> &'a [u8] {
        self.data
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Number of remaining bytes.
    pub fn remaining(&self) -> usize {
        self.data.len()
    }

    /// Skips `n` bytes. If `n` exceeds the remaining size, consumes everything
    /// and returns false (as in C++).
    pub fn skip(&mut self, n: usize) -> bool {
        if n > self.data.len() {
            self.data = &self.data[self.data.len()..];
            return false;
        }
        self.data = &self.data[n..];
        true
    }

    /// Consumes and returns the next `count` bytes; on failure consumes nothing.
    pub fn get_region(&mut self, count: usize) -> Option<&'a [u8]> {
        if self.data.len() < count {
            return None;
        }
        let (head, tail) = self.data.split_at(count);
        self.data = tail;
        Some(head)
    }

    /// Reads a `u8`; on failure consumes nothing.
    pub fn get_u8(&mut self) -> Option<u8> {
        let r = self.get_region(1)?;
        Some(r[0])
    }

    /// Reads a little-endian `u16`; on failure consumes nothing.
    pub fn get_u16(&mut self) -> Option<u16> {
        let r = self.get_region(2)?;
        Some(u16::from_le_bytes([r[0], r[1]]))
    }

    /// Reads a little-endian `u32`; on failure consumes nothing.
    pub fn get_u32(&mut self) -> Option<u32> {
        let r = self.get_region(4)?;
        Some(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
    }

    /// Reads an `i8`; on failure consumes nothing.
    pub fn get_i8(&mut self) -> Option<i8> {
        self.get_u8().map(|b| b as i8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_skips() {
        let d = [1u8, 2, 3, 4, 5, 6, 7, 0xFF];
        let mut s = BufferSource::new(&d);
        assert_eq!(s.get_u8(), Some(1));
        assert_eq!(s.get_u16(), Some(0x0302));
        assert_eq!(s.get_u32(), Some(0x0706_0504));
        assert_eq!(s.get_i8(), Some(-1));
        assert!(s.is_empty());
        assert_eq!(s.get_u8(), None);
    }

    #[test]
    fn failure_semantics() {
        let d = [1u8, 2, 3];
        let mut s = BufferSource::new(&d);
        assert_eq!(s.get_u32(), None);
        assert_eq!(s.remaining(), 3);
        assert_eq!(s.get_region(4), None);
        assert_eq!(s.remaining(), 3);
        assert!(!s.skip(4));
        assert!(s.is_empty());
        let mut s = BufferSource::new(&d);
        assert!(s.skip(3));
        assert!(s.is_empty());
    }
}
