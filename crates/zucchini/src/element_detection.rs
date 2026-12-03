//! Port of `element_detection.{h,cc}`.
//!
//! C++ compiles DEX / ZTF in or out with `ENABLE_DEX` / `ENABLE_ZTF` (`buildflags.h`). The port
//! makes that a runtime choice for *detection* ([`Formats`]); the default (both off) is the
//! Windows-official build, which is also what the stock `zucchini-sys` oracle compiles. WIN and
//! ELF are always on. `Disassembler::make` (apply, and generation of an already detected element)
//! does not consult [`Formats`]: it accepts every type the port supports.

use crate::disasm::{detect_elf, detect_win32, Disassembler};
use crate::types::{Element, ExecutableType, Offset};

/// Programs smaller than this are never detected (`kMinProgramSize`).
pub const MIN_PROGRAM_SIZE: usize = 16;

/// Which optional executable formats element *detection* considers (C++ `ENABLE_DEX` /
/// `ENABLE_ZTF`). `Default` is both off = the stock Windows-official build (WIN + ELF only).
/// Rust-specific: C++ fixes this at compile time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Formats {
    /// Detect Android DEX (`ENABLE_DEX`).
    pub dex: bool,
    /// Detect Zucchini Text Format (`ENABLE_ZTF`).
    pub ztf: bool,
}

impl Formats {
    /// Everything on (a Chromium developer build: `ENABLE_DEX=1`, `ENABLE_ZTF=1`).
    pub const ALL: Formats = Formats { dex: true, ztf: true };
}

/// Detect a DEX image at the start of `image`; returns its `size()` (C++
/// `DisassemblerDex::QuickDetect` + parse).
fn detect_dex(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    use crate::disasm::dex::DisassemblerDex;
    if !DisassemblerDex::quick_detect(image) {
        return None;
    }
    let d = DisassemblerDex::parse(image)?;
    if d.size() >= min_program_size { Some((ExecutableType::Dex, d.size())) } else { None }
}

/// Detect a ZTF image at the start of `image` (C++ `DisassemblerZtf::QuickDetect` + parse +
/// `size() >= kMinProgramSize`); returns its `size()` (end of the footer).
fn detect_ztf(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    use crate::disasm::ztf::DisassemblerZtf;
    if !DisassemblerZtf::quick_detect(image) {
        return None;
    }
    let d = DisassemblerZtf::parse(image)?;
    if d.size() >= min_program_size { Some((ExecutableType::Ztf, d.size())) } else { None }
}

/// Tries every enabled disassembler on `image` in C++ order (Win32 x86, x64, ELF x86, x64,
/// AArch32, AArch64, DEX, ZTF) and returns the first that parses and is at least
/// `MIN_PROGRAM_SIZE` bytes. There is no fallback to `NoOp`. Default [`Formats`].
pub fn make_disassembler_without_fallback(image: &[u8]) -> Option<Disassembler> {
    make_disassembler_without_fallback_with(image, Formats::default())
}

/// [`make_disassembler_without_fallback`] with explicit [`Formats`].
pub fn make_disassembler_without_fallback_with(image: &[u8], formats: Formats) -> Option<Disassembler> {
    let (exe_type, _) = detect_without_fallback(image, formats)?;
    Disassembler::make(image, exe_type)
}

/// `MakeDisassemblerWithoutFallback` order: Win32 x86, x64, ELF x86, x64, AArch32, AArch64,
/// DEX (if `formats.dex`), ZTF (if `formats.ztf`). Returns the type and `size()`.
fn detect_without_fallback(image: &[u8], formats: Formats) -> Option<(ExecutableType, usize)> {
    detect_win32(image, MIN_PROGRAM_SIZE)
        .or_else(|| detect_elf(image, MIN_PROGRAM_SIZE))
        .or_else(|| if formats.dex { detect_dex(image, MIN_PROGRAM_SIZE) } else { None })
        .or_else(|| if formats.ztf { detect_ztf(image, MIN_PROGRAM_SIZE) } else { None })
}

/// Parses `image` as `exe_type`. `NoOp` always succeeds; unsupported or
/// unknown types yield `None`.
pub fn make_disassembler_of_type(image: &[u8], exe_type: ExecutableType) -> Option<Disassembler> {
    Disassembler::make(image, exe_type)
}

/// Element (starting at offset 0) detected at the start of `image`, default [`Formats`].
pub fn detect_element_from_disassembler(image: &[u8]) -> Option<Element> {
    detect_element_from_disassembler_with(image, Formats::default())
}

/// [`detect_element_from_disassembler`] with explicit [`Formats`].
pub fn detect_element_from_disassembler_with(image: &[u8], formats: Formats) -> Option<Element> {
    let (exe_type, size) = detect_without_fallback(image, formats)?;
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
        assert!(make_disassembler_of_type(&[0; 64], ExecutableType::ElfAArch32).is_none());
        assert!(make_disassembler_of_type(&[0; 64], ExecutableType::ElfAArch64).is_none());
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

#[cfg(test)]
mod formats_tests {
    use super::*;

    #[test]
    fn default_formats_are_off() {
        assert_eq!(Formats::default(), Formats { dex: false, ztf: false });
        assert_eq!(Formats::ALL, Formats { dex: true, ztf: true });
    }

    /// A DEX-looking header without a valid body is never detected.
    #[test]
    fn dex_like_header_not_detected() {
        let dex_like = b"dex\n039\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        assert!(detect_element_from_disassembler_with(dex_like, Formats::ALL).is_none());
        assert!(make_disassembler_without_fallback_with(dex_like, Formats::ALL).is_none());
    }
}
