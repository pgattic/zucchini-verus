//! Port of the x86 parts of `rel32_utils.{h,cc}`.

use crate::status::{Error, Status};
use crate::types::{Offset, Reference};

use super::address_translator::AddressTranslator;
use super::type_win_pe::read_u32;

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// `Rel32ReaderX86`: reads rel32 references at sorted `locations` in
/// `[lo, hi)` (by location start only, as in C++).
#[derive(Debug, Clone)]
pub struct Rel32ReaderX86<'a> {
    image: &'a [u8],
    translator: &'a AddressTranslator,
    hi: Offset,
    locations: &'a [Offset],
    current: usize,
}

impl<'a> Rel32ReaderX86<'a> {
    pub fn new(
        image: &'a [u8],
        lo: Offset,
        hi: Offset,
        locations: &'a [Offset],
        translator: &'a AddressTranslator,
    ) -> Self {
        let current = super::std_partition_point(locations, |&l| l < lo);
        Rel32ReaderX86 { image, translator, hi, locations, current }
    }

    pub fn get_next(&mut self) -> Option<Reference> {
        while self.current < self.locations.len() && self.locations[self.current] < self.hi {
            let loc_offset = self.locations[self.current];
            self.current += 1;
            // Locations are valid by assumption; C++ would abort otherwise.
            let disp = match read_u32(self.image, loc_offset as usize) {
                Some(d) => d,
                None => continue,
            };
            let loc_rva = self.translator.offset_to_rva(loc_offset);
            let target_rva = loc_rva.wrapping_add(4).wrapping_add(disp);
            let target_offset = self.translator.rva_to_offset(target_rva);
            return Some(Reference { location: loc_offset, target: target_offset });
        }
        None
    }
}

/// `Rel32WriterX86`. Owns its translator; the image is passed to `put_next`.
#[derive(Debug, Clone)]
pub struct Rel32WriterX86 {
    translator: AddressTranslator,
}

impl Rel32WriterX86 {
    pub fn new(translator: AddressTranslator) -> Self {
        Rel32WriterX86 { translator }
    }

    /// `Err` where C++ would abort (location outside the image).
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        let target_rva = self.translator.offset_to_rva(r.target);
        let loc_rva = self.translator.offset_to_rva(r.location);
        // Subtraction underflow is okay.
        let code = target_rva.wrapping_sub(loc_rva.wrapping_add(4));
        let loc = r.location as usize;
        let end = loc.checked_add(4).ok_or(fatal("rel32 writer: overflow"))?;
        let slot = image.get_mut(loc..end).ok_or(fatal("rel32 writer: out of bounds"))?;
        slot.copy_from_slice(&code.to_le_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::address_translator::{TranslatorStatus, Unit};

    fn translator() -> AddressTranslator {
        let mut t = AddressTranslator::new();
        let st = t.initialize(vec![Unit {
            offset_begin: 0,
            offset_size: 0x0010_0000,
            rva_begin: 0x0003_0000,
            rva_size: 0x0010_0000,
        }]);
        assert_eq!(st, TranslatorStatus::Success);
        t
    }

    fn r(l: u32, t: u32) -> Reference {
        Reference { location: l, target: t }
    }

    fn collect(mut rd: Rel32ReaderX86<'_>) -> Vec<Reference> {
        let mut v = Vec::new();
        while let Some(x) = rd.get_next() {
            v.push(x);
        }
        v
    }

    #[test]
    fn reader_x86() {
        let tr = translator();
        let bytes: Vec<u8> = vec![
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xF4, 0xFF, 0xFF, 0xFF, 0xE4, 0xFF, 0xFF, 0xFF,
        ];
        let locs = [0x08, 0x10, 0x18, 0x1C];
        assert_eq!(
            collect(Rel32ReaderX86::new(&bytes, 0, 0x20, &locs, &tr)),
            vec![r(8, 0x10), r(0x10, 0x14), r(0x18, 0x10), r(0x1C, 4)]
        );
        assert_eq!(
            collect(Rel32ReaderX86::new(&bytes, 0, 0x1C, &locs, &tr)),
            vec![r(8, 0x10), r(0x10, 0x14), r(0x18, 0x10)]
        );
        assert_eq!(collect(Rel32ReaderX86::new(&bytes, 0x0C, 0x18, &locs, &tr)), vec![r(0x10, 0x14)]);
    }

    #[test]
    fn writer_x86() {
        let mut w = Rel32WriterX86::new(translator());
        let mut bytes = vec![0xFFu8; 32];
        let rd = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        w.put_next(&mut bytes, r(8, 0x10)).unwrap();
        assert_eq!(rd(&bytes, 8), 4);
        w.put_next(&mut bytes, r(0x10, 0x14)).unwrap();
        assert_eq!(rd(&bytes, 0x10), 0);
        w.put_next(&mut bytes, r(0x18, 0x10)).unwrap();
        assert_eq!(rd(&bytes, 0x18), 0xFFFF_FFF4);
        w.put_next(&mut bytes, r(0x1C, 4)).unwrap();
        assert_eq!(rd(&bytes, 0x1C), 0xFFFF_FFE4);
        let exp: Vec<u8> = vec![
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xF4, 0xFF, 0xFF, 0xFF, 0xE4, 0xFF, 0xFF, 0xFF,
        ];
        assert_eq!(bytes, exp);
        assert!(w.put_next(&mut bytes, r(0x1E, 0x10)).is_err());
    }
}
