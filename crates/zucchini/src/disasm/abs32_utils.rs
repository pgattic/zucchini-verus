//! Port of `abs32_utils.{h,cc}`: absolute-address ("abs32") reference helpers
//! for Win32 PE.

use crate::status::{Error, Status};
use crate::types::{Offset, Reference, INVALID_OFFSET};

use super::address_translator::{AddressTranslator, Rva, INVALID_RVA, RVA_BOUND};
use super::type_win_pe::{read_u32, read_u64};

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// `Bitness`: the value is the width in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bitness {
    Bit32 = 4,
    Bit64 = 8,
}

impl Bitness {
    /// `WidthOf`.
    pub fn width(self) -> u32 {
        self as u32
    }
}

/// `AbsoluteAddress`: a 32- or 64-bit virtual address with an image base.
#[derive(Debug, Clone, Copy)]
pub struct AbsoluteAddress {
    bitness: Bitness,
    image_base: u64,
    value: u64,
}

impl AbsoluteAddress {
    /// Fails (C++ `CHECK`) if a 32-bit image base does not fit in 32 bits.
    pub fn new(bitness: Bitness, image_base: u64) -> Result<Self, Error> {
        if bitness == Bitness::Bit32 && image_base >= 0x1_0000_0000 {
            return Err(fatal("32-bit image base too large"));
        }
        Ok(AbsoluteAddress { bitness, image_base, value: image_base })
    }

    pub fn width(&self) -> u32 {
        self.bitness.width()
    }

    pub fn value(&self) -> u64 {
        self.value
    }

    /// Exposed for testing (`mutable_value`).
    pub fn set_value(&mut self, v: u64) {
        self.value = v;
    }

    /// Translates `rva` to an address; on failure `value` is left unchanged.
    pub fn from_rva(&mut self, rva: Rva) -> bool {
        if rva >= RVA_BOUND {
            return false;
        }
        let value = self.image_base.wrapping_add(rva as u64);
        let cmp = if self.bitness == Bitness::Bit32 { value & 0xFFFF_FFFF } else { value };
        if cmp < self.image_base {
            return false;
        }
        self.value = value;
        true
    }

    /// The RVA for `value`, or [`INVALID_RVA`].
    pub fn to_rva(&self) -> Rva {
        if self.value < self.image_base {
            return INVALID_RVA;
        }
        let raw = self.value - self.image_base;
        if raw >= RVA_BOUND as u64 {
            return INVALID_RVA;
        }
        raw as Rva
    }

    /// Reads the address at `image[offset]` into `value`.
    pub fn read(&mut self, offset: Offset, image: &[u8]) -> bool {
        let v = match self.bitness {
            Bitness::Bit32 => read_u32(image, offset as usize).map(|v| v as u64),
            Bitness::Bit64 => read_u64(image, offset as usize),
        };
        match v {
            Some(v) => {
                self.value = v;
                true
            }
            None => false,
        }
    }

    /// Writes `value` to `image[offset]`.
    pub fn write(&self, offset: Offset, image: &mut [u8]) -> bool {
        let off = offset as usize;
        let w = self.bitness.width() as usize;
        let end = match off.checked_add(w) {
            Some(e) if e <= image.len() => e,
            _ => return false,
        };
        match self.bitness {
            Bitness::Bit32 => image[off..end].copy_from_slice(&(self.value as u32).to_le_bytes()),
            Bitness::Bit64 => image[off..end].copy_from_slice(&self.value.to_le_bytes()),
        }
        true
    }
}

/// A unit of [`Abs32RvaExtractorWin32`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Abs32Unit {
    pub location: Offset,
    pub target_rva: Rva,
}

/// `Abs32RvaExtractorWin32`: visits sorted abs32 `locations` in `[lo, hi)`.
#[derive(Debug, Clone)]
pub struct Abs32RvaExtractorWin32<'a> {
    image: &'a [u8],
    addr: AbsoluteAddress,
    locations: &'a [Offset],
    cur: usize,
    end: usize,
}

impl<'a> Abs32RvaExtractorWin32<'a> {
    /// Requires `lo <= hi`, and neither may straddle a reference body (both are
    /// C++ `CHECK`s, reported as `Err`).
    pub fn new(
        image: &'a [u8],
        addr: AbsoluteAddress,
        locations: &'a [Offset],
        lo: Offset,
        hi: Offset,
    ) -> Result<Self, Error> {
        if lo > hi {
            return Err(fatal("abs32 extractor: lo > hi"));
        }
        let width = addr.width();
        let find_and_check = |offset: Offset| -> Result<usize, Error> {
            let it = super::std_partition_point(locations, |&l| l < offset);
            if it == 0 || offset.wrapping_sub(locations[it - 1]) >= width {
                Ok(it)
            } else {
                Err(fatal("abs32 extractor: bound straddles a reference body"))
            }
        };
        let cur = find_and_check(lo)?;
        let end = find_and_check(hi)?;
        Ok(Abs32RvaExtractorWin32 { image, addr, locations, cur, end })
    }

    pub fn get_next(&mut self) -> Option<Abs32Unit> {
        while self.cur < self.end {
            let location = self.locations[self.cur];
            self.cur += 1;
            if !self.addr.read(location, self.image) {
                continue;
            }
            let target_rva = self.addr.to_rva();
            if target_rva == INVALID_RVA {
                continue;
            }
            return Some(Abs32Unit { location, target_rva });
        }
        None
    }
}

/// `Abs32ReaderWin32`.
#[derive(Debug, Clone)]
pub struct Abs32ReaderWin32<'a> {
    extractor: Abs32RvaExtractorWin32<'a>,
    translator: &'a AddressTranslator,
}

impl<'a> Abs32ReaderWin32<'a> {
    pub fn new(extractor: Abs32RvaExtractorWin32<'a>, translator: &'a AddressTranslator) -> Self {
        Abs32ReaderWin32 { extractor, translator }
    }

    pub fn get_next(&mut self) -> Option<Reference> {
        while let Some(unit) = self.extractor.get_next() {
            let target = self.translator.rva_to_offset(unit.target_rva);
            if target != INVALID_OFFSET {
                return Some(Reference { location: unit.location, target });
            }
        }
        None
    }
}

/// `Abs32WriterWin32`. Stateful like C++ (`AbsoluteAddress::value_` persists
/// across calls, so a failed `FromRva` writes the previous value).
#[derive(Debug, Clone)]
pub struct Abs32WriterWin32 {
    addr: AbsoluteAddress,
    translator: AddressTranslator,
}

impl Abs32WriterWin32 {
    pub fn new(addr: AbsoluteAddress, translator: AddressTranslator) -> Self {
        Abs32WriterWin32 { addr, translator }
    }

    pub fn put_next(&mut self, image: &mut [u8], r: Reference) {
        let target_rva = self.translator.offset_to_rva(r.target);
        if target_rva != INVALID_RVA {
            self.addr.from_rva(target_rva);
            self.addr.write(r.location, image);
        }
    }
}

/// `RemoveUntranslatableAbs32`: keeps only locations whose target is a valid
/// RVA translatable to an offset; returns the number removed.
pub fn remove_untranslatable_abs32(
    image: &[u8],
    addr: AbsoluteAddress,
    translator: &AddressTranslator,
    locations: &mut Vec<Offset>,
) -> Result<usize, Error> {
    let size = u32::try_from(image.len()).map_err(|_| fatal("image too large"))?;
    let mut kept = Vec::with_capacity(locations.len());
    {
        let extractor = Abs32RvaExtractorWin32::new(image, addr, locations, 0, size)?;
        let mut reader = Abs32ReaderWin32::new(extractor, translator);
        while let Some(r) = reader.get_next() {
            kept.push(r.location);
        }
    }
    let removed = locations.len() - kept.len();
    *locations = kept;
    Ok(removed)
}

/// `RemoveOverlappingAbs32Locations`: `locations` must be sorted. Returns the
/// number of removed entries.
pub fn remove_overlapping_abs32_locations(width: u32, locations: &mut Vec<Offset>) -> usize {
    if locations.len() <= 1 {
        return 0;
    }
    let n = locations.len();
    let mut slow = 0usize;
    let mut fast = 1usize;
    loop {
        // Find next good location.
        while fast != n && locations[fast].wrapping_sub(locations[slow]) < width {
            fast += 1;
        }
        // Advance |slow|. For the last iteration this becomes the new sentinel.
        slow += 1;
        if fast == n {
            break;
        }
        // Compactify good locations (potentially overwrite bad locations).
        if slow != fast {
            locations[slow] = locations[fast];
        }
        fast += 1;
    }
    let removed = n - slow;
    locations.truncate(slow);
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::address_translator::Unit;

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
    }

    fn shift_translator(image_size: usize, rva_begin: u32) -> AddressTranslator {
        let mut t = AddressTranslator::new();
        let s = image_size as u32;
        let st = t.initialize(vec![Unit { offset_begin: 0, offset_size: s, rva_begin, rva_size: s }]);
        assert_eq!(st, crate::disasm::address_translator::TranslatorStatus::Success);
        t
    }

    fn addr_value_to_rva(value: u64, addr: &mut AbsoluteAddress) -> Rva {
        addr.set_value(value);
        addr.to_rva()
    }

    #[test]
    fn absolute_address_32() {
        let mut data = hex("00 00 32 00  21 43 65 4A  00 00 00 00  FF FF FF FF  FF FF 31 00");
        let mut a = AbsoluteAddress::new(Bitness::Bit32, 0x0032_0000).unwrap();
        assert!(a.read(0x0, &data));
        assert_eq!(a.to_rva(), 0);
        assert!(a.read(0x4, &data));
        assert_eq!(a.to_rva(), 0x4A33_4321);
        assert!(a.read(0x8, &data));
        assert_eq!(a.to_rva(), INVALID_RVA);
        assert!(a.read(0xC, &data));
        assert_eq!(a.to_rva(), INVALID_RVA);
        assert!(a.read(0x10, &data));
        assert_eq!(a.to_rva(), INVALID_RVA);
        for off in [0x11, 0x14, 0x10_0000, 0x8000_0000, 0xFFFF_FFFF] {
            assert!(!a.read(off, &data));
        }
        assert!(a.from_rva(0x1122_3344));
        assert!(a.write(0x2, &mut data));
        assert!(a.write(0x10, &mut data));
        let exp = hex("00 00  44 33 54 11  65 4A 00 00 00 00 FF FF FF FF  44 33 54 11");
        assert_eq!(data, exp);
        assert!(!a.write(0x11, &mut data));
        assert!(!a.write(0xFFFF_FFFF, &mut data));
        assert_eq!(data, exp);
    }

    #[test]
    fn absolute_address_32_overflow() {
        let mut a = AbsoluteAddress::new(Bitness::Bit32, 0xC000_0000).unwrap();
        assert!(a.from_rva(0));
        assert!(a.from_rva(0x1122_3344));
        assert!(a.from_rva(0x3FFF_FFFF));
        assert!(!a.from_rva(0x4000_0000));
        assert!(!a.from_rva(0x4000_0001));
        assert!(!a.from_rva(0x8000_0000));
        assert!(!a.from_rva(0xFFFF_FFFF));
        assert_eq!(addr_value_to_rva(0xC000_0000, &mut a), 0);
        assert_eq!(addr_value_to_rva(0xBFFF_FFFF, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0xFFFF_FFFF, &mut a), 0x3FFF_FFFF);
        assert!(AbsoluteAddress::new(Bitness::Bit32, 0x1_0000_0000).is_err());
    }

    #[test]
    fn absolute_address_64() {
        let mut data = hex(
            "00 00 00 00 64 00 00 00  21 43 65 4A 64 00 00 00 \
             00 00 00 00 00 00 00 00  FF FF FF FF FF FF FF FF \
             00 00 00 00 64 00 00 80  FF FF FF FF 63 00 00 00",
        );
        let mut a = AbsoluteAddress::new(Bitness::Bit64, 0x0000_0064_0000_0000).unwrap();
        assert!(a.read(0x0, &data));
        assert_eq!(a.to_rva(), 0);
        assert!(a.read(0x8, &data));
        assert_eq!(a.to_rva(), 0x4A65_4321);
        for off in [0x10, 0x18, 0x20, 0x28] {
            assert!(a.read(off, &data));
            assert_eq!(a.to_rva(), INVALID_RVA);
        }
        for off in [0x29, 0x30, 0x10_0000, 0x8000_0000, 0xFFFF_FFFF] {
            assert!(!a.read(off, &data));
        }
        assert!(a.from_rva(0x1122_3344));
        assert!(a.write(0x13, &mut data));
        assert!(a.write(0x20, &mut data));
        let exp = hex(
            "00 00 00 00 64 00 00 00  21 43 65 4A 64 00 00 00 \
             00 00 00 44 33 22 11 64  00 00 00 FF FF FF FF FF \
             44 33 22 11 64 00 00 00  FF FF FF FF 63 00 00 00",
        );
        assert_eq!(data, exp);
        assert!(!a.write(0x29, &mut data));
        assert!(!a.write(0x30, &mut data));
        assert!(!a.write(0xFFFF_FFFF, &mut data));
        assert_eq!(data, exp);
        assert!(!a.from_rva(0xFFFF_FFFF));
    }

    #[test]
    fn absolute_address_64_overflow() {
        let mut a = AbsoluteAddress::new(Bitness::Bit64, 0xFFFF_FFFF_C000_0000).unwrap();
        assert!(a.from_rva(0));
        assert!(a.from_rva(0x1122_3344));
        assert!(a.from_rva(0x3FFF_FFFF));
        assert!(!a.from_rva(0x4000_0000));
        assert!(!a.from_rva(0x4000_0001));
        assert!(!a.from_rva(0x8000_0000));
        assert!(!a.from_rva(0xFFFF_FFFF));
        assert_eq!(addr_value_to_rva(0xFFFF_FFFF_C000_0000, &mut a), 0);
        assert_eq!(addr_value_to_rva(0xFFFF_FFFF_BFFF_FFFF, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0xFFFF_FFFF_0000_0000, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0xFFFF_FFFF_FFFF_FFFF, &mut a), 0x3FFF_FFFF);

        let mut a = AbsoluteAddress::new(Bitness::Bit64, 0xC000_0000).unwrap();
        assert!(a.from_rva(0));
        assert!(a.from_rva(0x1122_3344));
        assert!(a.from_rva(0x3FFF_FFFF));
        assert!(a.from_rva(0x4000_0000));
        assert!(a.from_rva(0x4000_0001));
        assert!(!a.from_rva(0x8000_0000));
        assert!(!a.from_rva(0xFFFF_FFFF));
        assert_eq!(addr_value_to_rva(0xC000_0000, &mut a), 0);
        assert_eq!(addr_value_to_rva(0xBFFF_FFFF, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0xFFFF_FFFF, &mut a), 0x3FFF_FFFF);

        let mut a = AbsoluteAddress::new(Bitness::Bit64, 0xC000_0000_0000_0000).unwrap();
        assert!(a.from_rva(0));
        assert!(a.from_rva(0x1122_3344));
        assert!(a.from_rva(0x3FFF_FFFF));
        assert!(a.from_rva(0x4000_0000));
        assert!(a.from_rva(0x4000_0001));
        assert!(!a.from_rva(0x8000_0000));
        assert!(!a.from_rva(0xFFFF_FFFF));
        assert_eq!(addr_value_to_rva(0xC000_0000_0000_0000, &mut a), 0);
        assert_eq!(addr_value_to_rva(0xBFFF_FFFF_FFFF_FFFF, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0, &mut a), INVALID_RVA);
        assert_eq!(addr_value_to_rva(0xC000_0000_3FFF_FFFF, &mut a), 0x3FFF_FFFF);
        assert_eq!(addr_value_to_rva(0xFFFF_FFFF_FFFF_FFFF, &mut a), INVALID_RVA);
    }

    fn r(l: u32, t: u32) -> Reference {
        Reference { location: l, target: t }
    }

    #[test]
    fn win32_read32() {
        let image_base = 0xA000_0000u64;
        let rva_begin = 0x00C0_0000u32;
        let alt = "04 00 C0 A0 FF FF FF FF 0C 00 C0 A0 FF FF FF FF \
                   14 00 C0 A0 FF FF FF FF 1C 00 C0 A0 FF FF FF FF";
        struct Case {
            data: Vec<u8>,
            locs: Vec<u32>,
            lo: u32,
            hi: u32,
            exp: Vec<Reference>,
        }
        let c = |data: &str, locs: &[u32], lo, hi, exp: &[Reference]| Case {
            data: hex(data),
            locs: locs.to_vec(),
            lo,
            hi,
            exp: exp.to_vec(),
        };
        let cases = vec![
            c("FF FF FF FF 0F 00 C0 A0 00 00 C0 A0 FF FF FF FF", &[4, 8], 0, 0x10, &[r(4, 0xF), r(8, 0)]),
            c("FF FF FF FF 10 00 C0 A0 FF FF BF A0 FF FF FF FF", &[4, 8], 0, 0x10, &[]),
            c("FF FF FF FF FF FF FF FF 00 00 00 00 FF FF FF FF", &[4, 8], 0, 0x10, &[]),
            c(
                "08 00 C0 A0 FF FF FF FF FF FF FF FF 04 00 C0 A0",
                &[0, 0xC, 0x10, 0x1000, 0x8000_0000, 0xFFFF_FFFF],
                0,
                0x10,
                &[r(0, 8), r(0xC, 4)],
            ),
            c(
                "FF FF FF 09 00 C0 A0 FF FF FF FF FF FF FF FF FF FF FF FF",
                &[3],
                0,
                0x13,
                &[r(3, 9)],
            ),
            c("FF FF FF FF 0C 00 C0 A0 00 00 C0 A0 FF FF FF FF", &[], 0, 0x10, &[]),
            c(alt, &[0, 8, 0x10, 0x18], 0, 0x20, &[r(0, 4), r(8, 0xC), r(0x10, 0x14), r(0x18, 0x1C)]),
            c(alt, &[0, 8, 0x10, 0x18], 4, 0x17, &[r(8, 0xC), r(0x10, 0x14)]),
            c(alt, &[0, 8, 0x10, 0x18], 0xC, 0x10, &[]),
            c(alt, &[0, 8, 0x10, 0x18], 0x14, 0x14, &[]),
            c(alt, &[0, 8, 0x10, 0x18], 0x20, 0x20, &[]),
            c(
                "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF \
                 06 00 C0 A0 2C 00 C0 A0 FF FF C0 A0 2B 00 C0 A0 \
                 FF 06 00 C0 A0 00 00 C0 A0 FF FF FF FF FF FF FF",
                &[0x10, 0x14, 0x18, 0x1C, 0x21, 0x25, 0xAAAA],
                7,
                0x25,
                &[r(0x10, 6), r(0x14, 0x2C), r(0x1C, 0x2B), r(0x21, 6)],
            ),
        ];
        for case in &cases {
            let addr = AbsoluteAddress::new(Bitness::Bit32, image_base).unwrap();
            let ex = Abs32RvaExtractorWin32::new(&case.data, addr, &case.locs, case.lo, case.hi).unwrap();
            let tr = shift_translator(case.data.len(), rva_begin);
            let mut reader = Abs32ReaderWin32::new(ex, &tr);
            let mut got = Vec::new();
            while let Some(x) = reader.get_next() {
                got.push(x);
            }
            assert_eq!(got, case.exp);
        }
    }

    #[test]
    fn win32_read64() {
        let data = hex(
            "FF FF FF FF FF FF FF FF 00 00 C0 A0 26 59 41 31 \
             06 00 C0 A0 26 59 41 31 02 00 C0 A0 26 59 41 31 \
             FF FF FF BF 26 59 41 31 FF FF FF FF FF FF FF FF \
             02 00 C0 A0 26 59 41 31 07 00 C0 A0 26 59 41 31",
        );
        let locs = [0x8, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40];
        let addr = AbsoluteAddress::new(Bitness::Bit64, 0x3141_5926_A000_0000).unwrap();
        let ex = Abs32RvaExtractorWin32::new(&data, addr, &locs, 0x10, 0x38).unwrap();
        let tr = shift_translator(data.len(), 0x00C0_0000);
        let mut reader = Abs32ReaderWin32::new(ex, &tr);
        let mut got = Vec::new();
        while let Some(x) = reader.get_next() {
            got.push(x);
        }
        assert_eq!(got, vec![r(0x10, 6), r(0x18, 2), r(0x30, 2)]);
    }

    #[test]
    fn win32_read_fail() {
        let data = vec![0xFFu8; 32];
        let try_make = |bitness: Bitness, locs: &[u32], lo: u32, hi: u32| -> bool {
            let addr = AbsoluteAddress::new(bitness, 0xA000_0000).unwrap();
            Abs32RvaExtractorWin32::new(&data, addr, locs, lo, hi).is_ok()
        };
        let b32 = Bitness::Bit32;
        assert!(try_make(b32, &[8, 24], 0, 32));
        assert!(!try_make(b32, &[4, 24], 32, 0));
        assert!(try_make(b32, &[8, 24], 0, 12));
        assert!(try_make(b32, &[8, 24], 0, 28));
        assert!(try_make(b32, &[8, 24], 8, 32));
        assert!(try_make(b32, &[8, 24], 24, 32));
        assert!(!try_make(b32, &[8, 24], 0, 11));
        assert!(!try_make(b32, &[8, 24], 26, 32));
        assert!(try_make(b32, &[8, 24], 12, 24));
        let b64 = Bitness::Bit64;
        assert!(try_make(b64, &[6, 22], 0, 32));
        assert!(!try_make(b64, &[], 32, 31));
        assert!(try_make(b64, &[6, 22], 0, 14));
        assert!(try_make(b64, &[6, 22], 0, 30));
        assert!(try_make(b64, &[6, 22], 6, 32));
        assert!(try_make(b64, &[6, 22], 22, 32));
        assert!(!try_make(b64, &[6, 22], 0, 29));
        assert!(!try_make(b64, &[6, 22], 7, 32));
        assert!(try_make(b64, &[6, 22], 14, 20));
        assert!(try_make(b64, &[16], 16, 24));
        assert!(!try_make(b64, &[16], 18, 18));
    }

    #[test]
    fn win32_write32() {
        let mut data = vec![0xFFu8; 0x30];
        let addr = AbsoluteAddress::new(Bitness::Bit32, 0xA000_0000).unwrap();
        let tr = shift_translator(data.len(), 0x00C0_0000);
        let mut w = Abs32WriterWin32::new(addr, tr);
        for (l, t) in [(0x02, 0x10), (0x0B, 0x21), (0x16, 0x10), (0x2C, 0x00)] {
            w.put_next(&mut data, r(l, t));
        }
        for (l, t) in [(0x2D, 0x20), (0x8000_0000, 0x20), (0xFFFF_FFFF, 0x20), (0x1C, 0x1111), (0x10, 0xFFFF_FF00)] {
            w.put_next(&mut data, r(l, t));
        }
        let exp = hex(
            "FF FF 10 00 C0 A0 FF FF FF FF FF 21 00 C0 A0 FF \
             FF FF FF FF FF FF 10 00 C0 A0 FF FF FF FF FF FF \
             FF FF FF FF FF FF FF FF FF FF FF FF 00 00 C0 A0",
        );
        assert_eq!(data, exp);
    }

    #[test]
    fn win32_write64() {
        let mut data = vec![0xFFu8; 0x30];
        let addr = AbsoluteAddress::new(Bitness::Bit64, 0x3141_5926_A000_0000).unwrap();
        let tr = shift_translator(data.len(), 0x00C0_0000);
        let mut w = Abs32WriterWin32::new(addr, tr);
        for (l, t) in [(0x02, 0x10), (0x0B, 0x21), (0x16, 0x10), (0x28, 0x00)] {
            w.put_next(&mut data, r(l, t));
        }
        for (l, t) in [(0x29, 0x20), (0x8000_0000, 0x20), (0xFFFF_FFFF, 0x20), (0x1C, 0x1111), (0x10, 0xFFFF_FF00)] {
            w.put_next(&mut data, r(l, t));
        }
        let exp = hex(
            "FF FF 10 00 C0 A0 26 59 41 31 FF 21 00 C0 A0 26 \
             59 41 31 FF FF FF 10 00 C0 A0 26 59 41 31 FF FF \
             FF FF FF FF FF FF FF FF 00 00 C0 A0 26 59 41 31",
        );
        assert_eq!(data, exp);
    }

    #[test]
    fn remove_untranslatable() {
        let mut translator = AddressTranslator::new();
        let st = translator.initialize(vec![
            Unit { offset_begin: 0x04, offset_size: 0x28, rva_begin: 0x1A00, rva_size: 0x28 },
            Unit { offset_begin: 0x30, offset_size: 0x30, rva_begin: 0x3A00, rva_size: 0x600 },
        ]);
        assert_eq!(st, crate::disasm::address_translator::TranslatorStatus::Success);
        let data = hex(
            "FF FF FF FF  0B 3A CD 2B  00 00 00  04 3A CD 2B  00 \
             FC 3F CD 2B  14 1A CD 2B  44 00 00 00  CC 00 00 00 \
             00 00 55 00  00 00  1E 1A CD 2B  00 99  FF FF FF FF \
             10 3A CD 2B  22 00 00 00  00 00 00 11  00 00 00 00 \
             66 00 00 00  28 1A CD 2B  00 00 CD 2B  27 1A CD 2B \
             FF 39 CD 2B  00 00 00 00  18 1A CD 2B  00 00 00 00 \
             FF FF FF FF  FF FF FF FF",
        );
        let mut locations = vec![0x04, 0x0B, 0x10, 0x14, 0x26, 0x30, 0x44, 0x48, 0x4C, 0x50, 0x54, 0x58];
        let exp = vec![0x04, 0x0B, 0x10, 0x14, 0x26, 0x30, 0x4C, 0x58];
        let addr = AbsoluteAddress::new(Bitness::Bit32, 0x2BCD_0000).unwrap();
        let removed = remove_untranslatable_abs32(&data, addr, &translator, &mut locations).unwrap();
        assert_eq!(removed, 4);
        assert_eq!(locations, exp);
    }

    #[test]
    fn remove_overlapping() {
        let run = |width: u32, exp: &[u32], locs: &[u32]| {
            let mut l = locs.to_vec();
            let removed = remove_overlapping_abs32_locations(width, &mut l);
            assert_eq!(removed, locs.len() - exp.len(), "{locs:?}");
            assert_eq!(l, exp, "{locs:?}");
        };
        run(4, &[], &[]);
        run(4, &[4], &[4]);
        run(4, &[4, 10], &[4, 10]);
        run(4, &[4, 8], &[4, 8]);
        run(4, &[4], &[4, 7]);
        run(4, &[4], &[4, 4]);
        run(4, &[4, 8], &[4, 7, 8]);
        run(4, &[4, 10], &[4, 7, 10]);
        run(4, &[4, 9], &[4, 9, 10]);
        run(4, &[3], &[3, 5, 6]);
        run(4, &[3, 7], &[3, 4, 5, 6, 7, 8, 9, 10]);
        run(4, &[3, 7, 11], &[3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        run(4, &[4, 8, 12], &[4, 6, 8, 10, 12]);
        run(4, &[4, 8, 12, 16], &[4, 8, 12, 16]);
        run(4, &[4, 8, 12], &[4, 8, 9, 12]);
        run(4, &[4], &[4, 4, 4, 4, 4, 4]);
        run(4, &[3], &[3, 4, 4, 4, 5, 5]);
        run(4, &[3, 7], &[3, 4, 4, 4, 7, 7, 8]);
        run(4, &[10, 20, 30, 40], &[10, 20, 22, 22, 30, 40]);
        run(4, &[1000000, 1000004], &[1000000, 1000004]);
        run(4, &[1000000], &[1000000, 1000002]);

        run(8, &[], &[]);
        run(8, &[4], &[4]);
        run(8, &[4, 20], &[4, 20]);
        run(8, &[4, 12], &[4, 12]);
        run(8, &[4], &[4, 11]);
        run(8, &[4], &[4, 5]);
        run(8, &[4], &[4, 4]);
        run(8, &[4, 12, 20], &[4, 12, 20]);
        run(8, &[1, 9, 17], &[1, 9, 17]);
        run(8, &[1, 17], &[1, 8, 17]);
        run(8, &[1, 10], &[1, 10, 17]);
        run(8, &[3, 11], &[3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        run(8, &[4, 12], &[4, 6, 8, 10, 12]);
        run(8, &[4, 12], &[4, 12, 16]);
        run(8, &[4, 12, 20, 28], &[4, 12, 20, 28]);
        run(8, &[4], &[4, 4, 4, 4, 5, 5]);
        run(8, &[3, 11], &[3, 4, 4, 4, 11, 11, 12]);
        run(8, &[10, 20, 30, 40], &[10, 20, 22, 22, 30, 40]);
        run(8, &[1000000, 1000008], &[1000000, 1000008]);
        run(8, &[1000000], &[1000000, 1000004]);
    }
}
