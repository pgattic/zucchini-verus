//! Port of the x86 / x64 parts of `rel32_finder.{h,cc}` (ARM finders are not
//! ported).
//!
//! C++ iterators into the image become offsets (`usize`) from the image start.

use crate::types::Offset;

use super::address_translator::{AddressTranslator, Rva};
use super::type_win_pe::read_u32;

/// `Abs32GapFinder`: finds gaps between abs32 reference bodies in a region.
#[derive(Debug, Clone)]
pub struct Abs32GapFinder<'a> {
    region_end: usize,
    cur_lo: usize,
    abs32_locations: &'a [Offset],
    abs32_cur: usize,
    abs32_width: usize,
    gap: (usize, usize),
}

impl<'a> Abs32GapFinder<'a> {
    /// `region` is `[begin, end)` in image offsets and must lie within the
    /// image. `abs32_locations` must be sorted and non-overlapping.
    pub fn new(region: (usize, usize), abs32_locations: &'a [Offset], abs32_width: usize) -> Self {
        let begin_offset = region.0;
        let abs32_cur = super::std_partition_point(abs32_locations, |&l| (l as usize) < begin_offset);
        let mut cur_lo = region.0;
        if abs32_cur > 0 {
            cur_lo = cur_lo.max(abs32_locations[abs32_cur - 1] as usize + abs32_width);
        }
        Abs32GapFinder {
            region_end: region.1,
            cur_lo,
            abs32_locations,
            abs32_cur,
            abs32_width,
            gap: (region.0, region.0),
        }
    }

    /// Searches for the next gap, returning whether one was found.
    pub fn find_next(&mut self) -> bool {
        while self.abs32_cur != self.abs32_locations.len()
            && (self.abs32_locations[self.abs32_cur] as usize) < self.region_end
        {
            let hi = self.abs32_locations[self.abs32_cur] as usize;
            // Locations are non-overlapping, so |hi >= cur_lo|; stay safe anyway.
            self.gap = (self.cur_lo, hi.max(self.cur_lo));
            self.cur_lo = hi + self.abs32_width;
            self.abs32_cur += 1;
            if self.gap.0 != self.gap.1 {
                return true;
            }
        }
        // Emit final segment.
        if self.cur_lo < self.region_end {
            self.gap = (self.cur_lo, self.region_end);
            self.cur_lo = self.region_end;
            return true;
        }
        false
    }

    /// The cached result of the last successful `find_next`, as `[begin, end)`.
    pub fn gap(&self) -> (usize, usize) {
        self.gap
    }
}

/// `Rel32Finder::NextIterators`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextIterators {
    /// Where to continue if the caller does not accept.
    pub reject: usize,
    /// Where to continue if the caller accepts.
    pub accept: usize,
}

/// The architecture-specific part of a [`Rel32Finder`] (`Rel32Finder::Scan`).
pub trait Rel32Scanner {
    /// Scans `image[begin..end]`; `None` means no rel32 reference remains.
    fn scan(
        &mut self,
        image: &[u8],
        translator: &AddressTranslator,
        begin: usize,
        end: usize,
    ) -> Option<NextIterators>;
}

/// `Rel32Finder`: heuristic scanner of a region, driven by a [`Rel32Scanner`].
#[derive(Debug, Clone)]
pub struct Rel32Finder<'a, S: Rel32Scanner> {
    image: &'a [u8],
    translator: &'a AddressTranslator,
    region_begin: usize,
    region_end: usize,
    accept_it: usize,
    scanner: S,
}

impl<'a, S: Rel32Scanner> Rel32Finder<'a, S> {
    pub fn with_scanner(image: &'a [u8], translator: &'a AddressTranslator, scanner: S) -> Self {
        Rel32Finder { image, translator, region_begin: 0, region_end: 0, accept_it: 0, scanner }
    }

    /// Assigns the scan `region` (`[begin, end)` image offsets).
    pub fn set_region(&mut self, region: (usize, usize)) {
        self.region_begin = region.0;
        self.region_end = region.1;
        self.accept_it = region.0;
    }

    pub fn find_next(&mut self) -> bool {
        let next = self.scanner.scan(self.image, self.translator, self.region_begin, self.region_end);
        match next {
            None => {
                self.region_begin = self.region_end;
                false
            }
            Some(n) => {
                self.region_begin = n.reject;
                self.accept_it = n.accept;
                debug_assert!(self.accept_it >= self.region_begin || n.accept >= n.reject);
                true
            }
        }
    }

    /// Keeps the last result: the next scan resumes at the accept position.
    pub fn accept(&mut self) {
        self.region_begin = self.accept_it;
    }

    pub fn accept_it(&self) -> usize {
        self.accept_it
    }

    /// Current start of the region still to be scanned.
    pub fn region_begin(&self) -> usize {
        self.region_begin
    }

    pub fn scanner(&self) -> &S {
        &self.scanner
    }
}

/// `Rel32FinderIntel::Result`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rel32IntelResult {
    pub location: Offset,
    pub target_rva: Rva,
    /// Whether the target may lie outside the section of the location.
    pub can_point_outside_section: bool,
}

/// Scanner for x86 (`x64 == false`) or x64 (`x64 == true`) code.
#[derive(Debug, Clone, Default)]
pub struct IntelScanner {
    x64: bool,
    rel32: Rel32IntelResult,
}

impl IntelScanner {
    pub fn new(x64: bool) -> Self {
        IntelScanner { x64, rel32: Rel32IntelResult::default() }
    }

    /// `Rel32FinderIntel::SetResult`.
    fn set_result(
        &mut self,
        image: &[u8],
        translator: &AddressTranslator,
        cursor: usize,
        opcode_size: usize,
        can_point_outside_section: bool,
    ) -> Option<NextIterators> {
        let location = cursor + opcode_size;
        let loc32 = location as Offset;
        let location_rva = translator.offset_to_rva(loc32);
        let disp = read_u32(image, location)?;
        let target_rva = location_rva.wrapping_add(4).wrapping_add(disp);
        self.rel32 = Rel32IntelResult { location: loc32, target_rva, can_point_outside_section };
        Some(NextIterators { reject: cursor + 1, accept: cursor + opcode_size + 4 })
    }
}

impl Rel32Scanner for IntelScanner {
    fn scan(
        &mut self,
        image: &[u8],
        translator: &AddressTranslator,
        begin: usize,
        end: usize,
    ) -> Option<NextIterators> {
        let end = end.min(image.len());
        let mut cursor = begin;
        while cursor < end {
            // Heuristic rel32 detection by looking for opcodes that use them.
            if cursor + 5 <= end {
                let b0 = image[cursor];
                if b0 == 0xE8 || b0 == 0xE9 {
                    // JMP rel32; CALL rel32
                    return self.set_result(image, translator, cursor, 1, false);
                }
            }
            if cursor + 6 <= end {
                let b0 = image[cursor];
                let b1 = image[cursor + 1];
                if b0 == 0x0F && (b1 & 0xF0) == 0x80 {
                    // Jcc long form
                    return self.set_result(image, translator, cursor, 2, false);
                } else if self.x64
                    && ((b0 == 0xFF && (b1 == 0x15 || b1 == 0x25))
                        || ((b0 == 0x89 || b0 == 0x8B || b0 == 0x8D) && (b1 & 0xC7) == 0x05))
                {
                    // 6-byte instructions with a [rip+disp32] operand (CALL/JMP
                    // QWORD PTR, MOV, LEA); these may point outside the section.
                    return self.set_result(image, translator, cursor, 2, true);
                }
            }
            cursor += 1;
        }
        None
    }
}

/// `Rel32FinderX86` / `Rel32FinderX64`.
pub type Rel32FinderIntel<'a> = Rel32Finder<'a, IntelScanner>;

impl<'a> Rel32Finder<'a, IntelScanner> {
    /// `Rel32FinderX86`.
    pub fn new_x86(image: &'a [u8], translator: &'a AddressTranslator) -> Self {
        Self::with_scanner(image, translator, IntelScanner::new(false))
    }

    /// `Rel32FinderX64`.
    pub fn new_x64(image: &'a [u8], translator: &'a AddressTranslator) -> Self {
        Self::with_scanner(image, translator, IntelScanner::new(true))
    }

    /// Cached result of the last successful `find_next`.
    pub fn rel32(&self) -> Rel32IntelResult {
        self.scanner.rel32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::address_translator::{TranslatorStatus, Unit};

    fn trivial_translator(size: usize) -> AddressTranslator {
        let mut t = AddressTranslator::new();
        let s = size as u32;
        assert_eq!(
            t.initialize(vec![Unit { offset_begin: 0, offset_size: s, rva_begin: 0, rva_size: s }]),
            TranslatorStatus::Success
        );
        t
    }

    #[test]
    fn abs32_gap_finder() {
        let run = |rlo: usize, rhi: usize, locs: &[u32], width: usize| -> String {
            assert!(rlo <= 99 && rhi <= 99);
            let mut g = Abs32GapFinder::new((rlo, rhi), locs, width);
            let mut out = String::new();
            while g.find_next() {
                let (lo, hi) = g.gap();
                out.push_str(&format!("[{lo},{hi})"));
            }
            out
        };
        assert_eq!(run(0, 0, &[], 4), "");
        assert_eq!(run(9, 9, &[], 4), "");
        assert_eq!(run(8, 8, &[8], 4), "");
        assert_eq!(run(8, 8, &[0, 12], 4), "");
        assert_eq!(run(0, 99, &[], 4), "[0,99)");
        assert_eq!(run(20, 21, &[], 4), "[20,21)");
        assert_eq!(run(51, 55, &[], 4), "[51,55)");
        assert_eq!(run(10, 20, &[5], 4), "[10,20)");
        assert_eq!(run(10, 20, &[6], 4), "[10,20)");
        assert_eq!(run(10, 20, &[7], 4), "[11,20)");
        assert_eq!(run(10, 20, &[8], 4), "[12,20)");
        assert_eq!(run(10, 20, &[9], 4), "[13,20)");
        assert_eq!(run(10, 20, &[10], 4), "[14,20)");
        assert_eq!(run(10, 20, &[11], 4), "[10,11)[15,20)");
        assert_eq!(run(10, 20, &[15], 4), "[10,15)[19,20)");
        assert_eq!(run(10, 20, &[16], 4), "[10,16)");
        assert_eq!(run(10, 20, &[17], 4), "[10,17)");
        assert_eq!(run(10, 20, &[18], 4), "[10,18)");
        assert_eq!(run(10, 20, &[19], 4), "[10,19)");
        assert_eq!(run(10, 20, &[20], 4), "[10,20)");
        assert_eq!(run(10, 20, &[21], 4), "[10,20)");
        for (hi, loc) in [(11, 7), (11, 8), (11, 9), (11, 10), (12, 8), (12, 9), (12, 10), (13, 9), (13, 10), (14, 10)] {
            assert_eq!(run(10, hi, &[loc], 4), "");
        }
        assert_eq!(run(10, 14, &[8, 12], 4), "");
        assert_eq!(run(20, 25, &[20], 4), "[24,25)");
        assert_eq!(run(20, 25, &[21], 4), "[20,21)");
        assert_eq!(run(20, 26, &[21], 4), "[20,21)[25,26)");
        assert_eq!(run(40, 60, &[36, 60], 4), "[40,60)");
        assert_eq!(run(41, 61, &[0, 10, 20, 30, 34, 62, 68, 80], 4), "[41,61)");
        assert_eq!(run(10, 20, &[9, 11, 14, 15, 19], 1), "[10,11)[12,14)[16,19)");
        assert_eq!(run(10, 11, &[10], 1), "");
        assert_eq!(run(17, 31, &[15, 23, 26, 31], 3), "[18,23)[29,31)");
        assert_eq!(run(17, 31, &[14, 22, 26, 30], 3), "[17,22)[25,26)[29,30)");
        assert_eq!(run(10, 20, &[11], 8), "[10,11)[19,20)");
        assert_eq!(run(8, 25, &[2, 6, 15, 20, 27], 4), "[10,15)[19,20)[24,25)");
        assert_eq!(run(0, 50, &[25, 45], 4), "[0,25)[29,45)[49,50)");
        assert_eq!(run(10, 50, &[20, 24], 4), "[10,20)[28,50)");
        assert_eq!(
            run(49, 87, &[10, 20, 30, 40, 50, 60, 70, 80, 90], 4),
            "[49,50)[54,60)[64,70)[74,80)[84,87)"
        );
        assert_eq!(run(0, 50, &[10, 20, 25], 4), "[0,10)[14,20)[24,25)[29,50)");
    }

    struct MockScanner {
        next: Option<NextIterators>,
    }
    impl Rel32Scanner for MockScanner {
        fn scan(&mut self, _: &[u8], _: &AddressTranslator, _: usize, _: usize) -> Option<NextIterators> {
            self.next
        }
    }

    #[test]
    fn rel32_finder_scan() {
        let image = vec![0u8; 99];
        let tr = trivial_translator(99);
        let mut f = Rel32Finder::with_scanner(&image, &tr, MockScanner { next: None });
        f.set_region((0, 99));
        let nx = |r, a| Some(NextIterators { reject: r, accept: a });
        assert_eq!((f.region_begin(), f.accept_it()), (0, 0));
        for (r, a, accept) in [(1, 1, false), (2, 2, false), (5, 6, true), (7, 7, false), (8, 8, false), (99, 99, false)] {
            f.scanner.next = nx(r, a);
            assert!(f.find_next());
            assert_eq!((f.region_begin(), f.accept_it()), (r, a));
            if accept {
                f.accept();
                assert_eq!((f.region_begin(), f.accept_it()), (6, 6));
            }
        }
        f.scanner.next = None;
        assert!(!f.find_next());
        assert_eq!((f.region_begin(), f.accept_it()), (99, 99));
    }

    #[rustfmt::skip]
    const DATA_X86: [u8; 0x6F] = [
        0x55,
        0x8B, 0xEC,
        0xE8, 0, 0, 0, 0,
        0xE9, 0, 0, 0, 0,
        0x0F, 0x80, 0, 0, 0, 0,
        0x0F, 0x81, 0, 0, 0, 0,
        0x0F, 0x82, 0, 0, 0, 0,
        0x0F, 0x83, 0, 0, 0, 0,
        0x0F, 0x84, 0, 0, 0, 0,
        0x0F, 0x85, 0, 0, 0, 0,
        0x0F, 0x86, 0, 0, 0, 0,
        0x0F, 0x87, 0, 0, 0, 0,
        0x0F, 0x88, 0, 0, 0, 0,
        0x0F, 0x89, 0, 0, 0, 0,
        0x0F, 0x8A, 0, 0, 0, 0,
        0x0F, 0x8B, 0, 0, 0, 0,
        0x0F, 0x8C, 0, 0, 0, 0,
        0x0F, 0x8D, 0, 0, 0, 0,
        0x0F, 0x8E, 0, 0, 0, 0,
        0x0F, 0x8F, 0, 0, 0, 0,
        0x5D,
        0xC3,
    ];
    const ABS32_X86: [u32; 8] = [0x08, 0x17, 0x26, 0x2A, 0x40, 0x51, 0x5F, 0x63];

    #[test]
    fn x86_find_next() {
        let tr = trivial_translator(DATA_X86.len());
        let mut f = Rel32Finder::new_x86(&DATA_X86, &tr);
        f.set_region((0, DATA_X86.len()));
        let expected = [
            (0x04, 0x04), (0x09, 0x09), (0x0E, 0x0F), (0x14, 0x15), (0x1A, 0x1B), (0x20, 0x21),
            (0x26, 0x27), (0x2C, 0x2D), (0x32, 0x33), (0x38, 0x39), (0x3E, 0x3F), (0x44, 0x45),
            (0x4A, 0x4B), (0x50, 0x51), (0x56, 0x57), (0x5C, 0x5D), (0x62, 0x63), (0x68, 0x69),
        ];
        for (cursor, loc) in expected {
            assert!(f.find_next());
            let r = f.rel32();
            assert_eq!(f.region_begin(), cursor);
            assert_eq!(r.location as usize, loc);
            assert_eq!(f.accept_it(), loc + 4);
            assert!(!r.can_point_outside_section);
            f.accept();
        }
        assert!(!f.find_next());
    }

    fn integrated(data: &[u8], abs: &[u32], width: usize, x64: bool) -> Vec<(u32, u32)> {
        let tr = trivial_translator(data.len());
        let mut f = if x64 { Rel32Finder::new_x64(data, &tr) } else { Rel32Finder::new_x86(data, &tr) };
        let mut gaps = Abs32GapFinder::new((0, data.len()), abs, width);
        let mut out = Vec::new();
        while gaps.find_next() {
            f.set_region(gaps.gap());
            while f.find_next() {
                let r = f.rel32();
                f.accept();
                out.push((r.location, r.target_rva));
            }
        }
        out
    }

    #[test]
    fn x86_integrated() {
        let got = integrated(&DATA_X86, &ABS32_X86, 4, false);
        let exp = vec![
            (0x04, 0x08), (0x0F, 0x13), (0x21, 0x25), (0x33, 0x37), (0x39, 0x3D),
            (0x4B, 0x4F), (0x57, 0x5B), (0x69, 0x6D),
        ];
        assert_eq!(got, exp);
    }

    #[test]
    fn x86_accept() {
        let data = [0xB9, 0, 0, 0, 0xE9, 0xE8, 0, 0, 0, 0xE9, 0xE8, 0, 0, 0, 0xE9];
        let tr = trivial_translator(data.len());
        let mut f = Rel32Finder::new_x86(&data, &tr);
        f.set_region((0, data.len()));
        assert!(f.find_next());
        assert_eq!(f.rel32().location, 0x05);
        f.accept();
        assert!(f.find_next());
        assert_eq!(f.rel32().location, 0x0A);
        assert!(f.find_next());
        assert_eq!(f.rel32().location, 0x0B);
    }

    #[rustfmt::skip]
    const DATA_X64: [u8; 0xE7] = [
        0x55,
        0x8B, 0xEC,
        0xE8, 0, 0, 0, 0,
        0xE9, 0, 0, 0, 0,
        0x0F, 0x80, 0, 0, 0, 0,
        0x0F, 0x81, 0, 0, 0, 0,
        0x0F, 0x82, 0, 0, 0, 0,
        0x0F, 0x83, 0, 0, 0, 0,
        0x0F, 0x84, 0, 0, 0, 0,
        0x0F, 0x85, 0, 0, 0, 0,
        0x0F, 0x86, 0, 0, 0, 0,
        0x0F, 0x87, 0, 0, 0, 0,
        0x0F, 0x88, 0, 0, 0, 0,
        0x0F, 0x89, 0, 0, 0, 0,
        0x0F, 0x8A, 0, 0, 0, 0,
        0x0F, 0x8B, 0, 0, 0, 0,
        0x0F, 0x8C, 0, 0, 0, 0,
        0x0F, 0x8D, 0, 0, 0, 0,
        0x0F, 0x8E, 0, 0, 0, 0,
        0x0F, 0x8F, 0, 0, 0, 0,
        0xFF, 0x15, 0, 0, 0, 0,
        0xFF, 0x25, 0, 0, 0, 0,
        0x8B, 0x05, 0, 0, 0, 0,
        0x8B, 0x3D, 0, 0, 0, 0,
        0x8D, 0x05, 0, 0, 0, 0,
        0x8D, 0x3D, 0, 0, 0, 0,
        0x48, 0x8B, 0x05, 0, 0, 0, 0,
        0x48, 0x8B, 0x3D, 0, 0, 0, 0,
        0x48, 0x8D, 0x05, 0, 0, 0, 0,
        0x48, 0x8D, 0x3D, 0, 0, 0, 0,
        0x4C, 0x8B, 0x05, 0, 0, 0, 0,
        0x4C, 0x8B, 0x3D, 0, 0, 0, 0,
        0x4C, 0x8D, 0x05, 0, 0, 0, 0,
        0x4C, 0x8D, 0x3D, 0, 0, 0, 0,
        0x66, 0x8B, 0x05, 0, 0, 0, 0,
        0x66, 0x8B, 0x3D, 0, 0, 0, 0,
        0x66, 0x8D, 0x05, 0, 0, 0, 0,
        0x66, 0x8D, 0x3D, 0, 0, 0, 0,
        0x5D,
        0xC3,
    ];
    const ABS32_X64: [u32; 9] = [0x0C, 0x1F, 0x33, 0x3B, 0x49, 0x6A, 0x99, 0xB3, 0xCC];

    #[test]
    fn x64_find_next() {
        let tr = trivial_translator(DATA_X64.len());
        let mut f = Rel32Finder::new_x64(&DATA_X64, &tr);
        f.set_region((0, DATA_X64.len()));
        let jumps = [
            (0x04, 0x04), (0x09, 0x09), (0x0E, 0x0F), (0x14, 0x15), (0x1A, 0x1B), (0x20, 0x21),
            (0x26, 0x27), (0x2C, 0x2D), (0x32, 0x33), (0x38, 0x39), (0x3E, 0x3F), (0x44, 0x45),
            (0x4A, 0x4B), (0x50, 0x51), (0x56, 0x57), (0x5C, 0x5D), (0x62, 0x63), (0x68, 0x69),
        ];
        let rip = [
            (0x6E, 0x6F), (0x74, 0x75), (0x7A, 0x7B), (0x80, 0x81), (0x86, 0x87), (0x8C, 0x8D),
            (0x93, 0x94), (0x9A, 0x9B), (0xA1, 0xA2), (0xA8, 0xA9), (0xAF, 0xB0), (0xB6, 0xB7),
            (0xBD, 0xBE), (0xC4, 0xC5), (0xCB, 0xCC), (0xD2, 0xD3), (0xD9, 0xDA), (0xE0, 0xE1),
        ];
        for (list, outside) in [(&jumps[..], false), (&rip[..], true)] {
            for &(cursor, loc) in list {
                assert!(f.find_next());
                let r = f.rel32();
                assert_eq!(f.region_begin(), cursor);
                assert_eq!(r.location as usize, loc);
                assert_eq!(f.accept_it(), loc + 4);
                assert_eq!(r.can_point_outside_section, outside);
                f.accept();
            }
        }
        assert!(!f.find_next());
    }

    #[test]
    fn x64_integrated() {
        let got = integrated(&DATA_X64, &ABS32_X64, 8, true);
        let exp = vec![
            (0x04, 0x08), (0x1B, 0x1F), (0x2D, 0x31), (0x45, 0x49), (0x57, 0x5B), (0x5D, 0x61),
            (0x63, 0x67), (0x75, 0x79), (0x7B, 0x7F), (0x81, 0x85), (0x87, 0x8B), (0x8D, 0x91),
            (0x94, 0x98), (0xA9, 0xAD), (0xBE, 0xC2), (0xC5, 0xC9), (0xDA, 0xDE), (0xE1, 0xE5),
        ];
        assert_eq!(got, exp);
    }
}
