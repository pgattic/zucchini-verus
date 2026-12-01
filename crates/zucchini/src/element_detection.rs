//! Port of `element_detection.{h,cc}`. Only the WIN path exists: ELF, DEX and
//! ZTF disassemblers are not ported, so those types are never detected and
//! `Disassembler::make` returns `None` for them (as C++ does when the
//! architecture is compiled out).

use crate::disasm::{detect_win32, Disassembler};
use crate::types::{Element, ExecutableType, Offset};

/// Programs smaller than this are never detected (`kMinProgramSize`).
pub const MIN_PROGRAM_SIZE: usize = 16;

/// Tries every supported disassembler on `image` in C++ order (Win32 x86, then
/// x64) and returns the first that parses and is at least `MIN_PROGRAM_SIZE`
/// bytes. There is no fallback to `NoOp`.
pub fn make_disassembler_without_fallback(image: &[u8]) -> Option<Disassembler> {
    let (exe_type, _) = detect_win32(image, MIN_PROGRAM_SIZE)?;
    Disassembler::make(image, exe_type)
}

/// Parses `image` as `exe_type`. `NoOp` always succeeds; unsupported or
/// unknown types yield `None`.
pub fn make_disassembler_of_type(image: &[u8], exe_type: ExecutableType) -> Option<Disassembler> {
    Disassembler::make(image, exe_type)
}

/// Element (starting at offset 0) detected at the start of `image`.
pub fn detect_element_from_disassembler(image: &[u8]) -> Option<Element> {
    let (exe_type, size) = detect_win32(image, MIN_PROGRAM_SIZE)?;
    Some(Element::new(0, size, exe_type))
}

/// Iterates over elements found by a detector, scanning from an offset.
pub struct ElementFinder<'a, F: Fn(&[u8]) -> Option<Element>> {
    image: &'a [u8],
    detector: F,
    pos: usize,
}

impl<'a, F: Fn(&[u8]) -> Option<Element>> ElementFinder<'a, F> {
    pub fn new(image: &'a [u8], detector: F, init_pos: Offset) -> Self {
        let pos = core::cmp::min(init_pos as usize, image.len());
        ElementFinder { image, detector, pos }
    }

    /// Next element (offset relative to the whole image), if any. Detector
    /// results that are empty or do not fit in the image are skipped.
    pub fn get_next(&mut self) -> Option<Element> {
        while self.pos < self.image.len() {
            let test_image = &self.image[self.pos..];
            if let Some(mut element) = (self.detector)(test_image)
                && element.size != 0
                && element.fits_in(test_image.len())
            {
                element.offset += self.pos;
                self.pos = element.hi();
                return Some(element);
            }
            self.pos += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_detected_in_junk() {
        assert!(detect_element_from_disassembler(&[0u8; 64]).is_none());
        assert!(make_disassembler_without_fallback(&[0u8; 64]).is_none());
    }

    #[test]
    fn of_type() {
        assert!(make_disassembler_of_type(&[1, 2, 3], ExecutableType::NoOp).is_some());
        assert!(make_disassembler_of_type(&[0; 64], ExecutableType::ElfX86).is_none());
        assert!(make_disassembler_of_type(&[0; 64], ExecutableType::Unknown).is_none());
    }

    #[test]
    fn finder_scans_forward() {
        let img = b"..AB....AB..";
        let det = |s: &[u8]| {
            if s.starts_with(b"AB") { Some(Element::new(0, 2, ExecutableType::Win32X86)) } else { None }
        };
        let mut f = ElementFinder::new(img, det, 0);
        assert_eq!(f.get_next().unwrap().offset, 2);
        assert_eq!(f.get_next().unwrap().offset, 8);
        assert!(f.get_next().is_none());
    }
}
