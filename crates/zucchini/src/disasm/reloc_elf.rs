//! Port of `reloc_elf.{h,cc}`: reading / writing the `r_offset` of ELF
//! relocation structs (`Elf_Rel`, and `Elf_Rela` through its `Elf_Rel` prefix).

use crate::status::{Error, Status};
use crate::types::{BufferRegion, Offset, Reference, INVALID_OFFSET};

use super::abs32_utils::Bitness;
use super::address_translator::{AddressTranslator, Rva, INVALID_RVA};
use super::type_win_pe::{read_u32, read_u64};

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// `AlignCeil<offset_t>` with u32 wraparound as in C++.
fn align_ceil(x: Offset, m: Offset) -> Offset {
    if m == 0 {
        return 0;
    }
    (x.wrapping_add(m).wrapping_sub(1) / m).wrapping_mul(m)
}

/// `SectionDimensionsElf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionDimensionsElf {
    pub region: BufferRegion,
    /// Varies across REL / RELA sections.
    pub entry_size: Offset,
}

impl SectionDimensionsElf {
    pub fn new(offset: usize, size: usize, entry_size: Offset) -> Self {
        SectionDimensionsElf { region: BufferRegion { offset, size }, entry_size }
    }

    /// `operator<`: by increasing offset, then *decreasing* size. Returns the
    /// ordering for a stable sort (C++ `std::sort` is unstable; ties are
    /// pathological and removed by `resolve_overlaps`, keeping the first).
    pub fn cmp_for_sort(a: &Self, b: &Self) -> core::cmp::Ordering {
        a.region.offset.cmp(&b.region.offset).then(b.region.size.cmp(&a.region.size))
    }

    /// `ResolveOverlaps`: greedily drops overlapping and zero-sized entries
    /// from a sorted list.
    pub fn resolve_overlaps(sorted_dims: &mut Vec<SectionDimensionsElf>) {
        let mut hi = 0usize;
        sorted_dims.retain(|v| {
            if v.region.size > 0 && v.region.lo() >= hi {
                hi = v.region.hi();
                true
            } else {
                false
            }
        });
    }
}

/// `RelocReaderElf`: visits all reloc structs located in `[lo, hi)` (excluding
/// a truncated struct at `lo`, including a truncated struct at `hi`) and emits
/// References for those of type `rel_type`.
#[derive(Debug, Clone)]
pub struct RelocReaderElf<'a> {
    image: &'a [u8],
    bitness: Bitness,
    rel_type: u32,
    dims: &'a [SectionDimensionsElf],
    translator: &'a AddressTranslator,
    cur: usize,
    hi: Offset,
    cursor: Offset,
}

impl<'a> RelocReaderElf<'a> {
    /// `dims` must be non-empty (the caller uses an empty reader otherwise).
    pub fn new(
        image: &'a [u8],
        bitness: Bitness,
        dims: &'a [SectionDimensionsElf],
        rel_type: u32,
        lo: Offset,
        hi: Offset,
        translator: &'a AddressTranslator,
    ) -> Result<Self, Error> {
        if dims.is_empty() {
            return Err(fatal("reloc reader: no sections"));
        }
        let to_off = |v: usize| Offset::try_from(v).map_err(|_| fatal("reloc section offset too large"));
        // Find the relocation section at or right before |lo|.
        let mut cur = dims.partition_point(|d| (d.region.offset as u64) <= lo as u64);
        cur = cur.saturating_sub(1);
        let mut cursor = to_off(dims[cur].region.offset)?;
        if cursor < lo {
            cursor = cursor.wrapping_add(align_ceil(lo - cursor, dims[cur].entry_size));
        }
        let mut hi_ = hi;
        let end_idx = dims.partition_point(|d| (d.region.offset as u64) <= hi_ as u64);
        if end_idx != 0 {
            let end_section = &dims[end_idx - 1];
            if (hi_ as u64).wrapping_sub(end_section.region.offset as u64) < end_section.region.size as u64 {
                let end_region_offset = to_off(end_section.region.offset)?;
                hi_ = end_region_offset
                    .wrapping_add(align_ceil(hi_.wrapping_sub(end_region_offset), end_section.entry_size));
            }
        }
        Ok(RelocReaderElf { image, bitness, rel_type, dims, translator, cur, hi: hi_, cursor })
    }

    /// `GetRelocationTarget`: the RVA in `r_offset` if the type matches,
    /// otherwise `INVALID_RVA`. `Err` where C++ would abort (read past image).
    fn relocation_target(&self, at: Offset) -> Result<Rva, Error> {
        let at = at as usize;
        match self.bitness {
            Bitness::Bit32 => {
                let r_offset = read_u32(self.image, at).ok_or(fatal("reloc read out of bounds"))?;
                let r_info = read_u32(self.image, at + 4).ok_or(fatal("reloc read out of bounds"))?;
                Ok(if (r_info & 0xFF) == self.rel_type { r_offset } else { INVALID_RVA })
            }
            Bitness::Bit64 => {
                let r_offset = read_u64(self.image, at).ok_or(fatal("reloc read out of bounds"))?;
                let r_info = read_u64(self.image, at + 8).ok_or(fatal("reloc read out of bounds"))?;
                if (r_info & 0xFFFF_FFFF) as u32 == self.rel_type {
                    // Assume |r_offset| fits within 32-bit integer.
                    if (r_offset & 0xFFFF_FFFF) == r_offset {
                        return Ok(r_offset as Rva);
                    }
                }
                Ok(INVALID_RVA)
            }
        }
    }

    pub fn get_next(&mut self) -> Result<Option<Reference>, Error> {
        let mut cur_entry_size = self.dims[self.cur].entry_size;
        let to_off = |v: usize| Offset::try_from(v).map_err(|_| fatal("reloc section end too large"));
        let mut cur_end = to_off(self.dims[self.cur].region.hi())?;

        while self.cursor.wrapping_add(cur_entry_size) <= self.hi {
            while self.cursor >= cur_end {
                self.cur += 1;
                if self.cur == self.dims.len() {
                    self.cur = self.dims.len() - 1;
                    // Keep the reader exhausted: park the cursor at the end.
                    self.cursor = Offset::MAX;
                    self.hi = 0;
                    return Ok(None);
                }
                cur_entry_size = self.dims[self.cur].entry_size;
                self.cursor = to_off(self.dims[self.cur].region.offset)?;
                if self.cursor.wrapping_add(cur_entry_size) > self.hi {
                    return Ok(None);
                }
                cur_end = to_off(self.dims[self.cur].region.hi())?;
            }
            let target_rva = self.relocation_target(self.cursor)?;
            let step = cur_entry_size;
            if target_rva != INVALID_RVA {
                let target = self.translator.rva_to_offset(target_rva);
                // |target| is used to obtain abs32 references, so it must lie
                // inside the image.
                if target != INVALID_OFFSET
                    && (BufferRegion { offset: target as usize, size: self.bitness.width() as usize })
                        .fits_in(self.image.len())
                {
                    let location = self.cursor;
                    self.cursor = self.cursor.wrapping_add(step);
                    return Ok(Some(Reference { location, target }));
                }
            }
            self.cursor = self.cursor.wrapping_add(step);
        }
        Ok(None)
    }

    /// Drains the reader.
    pub fn read_all(&mut self) -> Result<Vec<Reference>, Error> {
        let mut v = Vec::new();
        while let Some(r) = self.get_next()? {
            v.push(r);
        }
        Ok(v)
    }
}

/// `RelocWriterElf`.
#[derive(Debug, Clone)]
pub struct RelocWriterElf {
    bitness: Bitness,
    translator: AddressTranslator,
}

impl RelocWriterElf {
    pub fn new(bitness: Bitness, translator: AddressTranslator) -> Self {
        RelocWriterElf { bitness, translator }
    }

    /// Writes `r_offset` (leaving `r_info` alone). `Err` where C++ would abort.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        let rva = self.translator.offset_to_rva(r.target);
        let loc = r.location as usize;
        let w = self.bitness.width() as usize;
        let slot = image
            .get_mut(loc..loc.checked_add(w).ok_or(fatal("reloc write overflow"))?)
            .ok_or(fatal("reloc write out of bounds"))?;
        match self.bitness {
            Bitness::Bit32 => slot.copy_from_slice(&rva.to_le_bytes()),
            Bitness::Bit64 => slot.copy_from_slice(&(rva as u64).to_le_bytes()),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::address_translator::Unit;

    pub(crate) fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
    }

    #[test]
    fn resolve_overlaps() {
        // |expected_mask| has one char per input region: '1' = kept.
        let run = |mask: &str, regions: &[(usize, usize)]| {
            assert_eq!(mask.len(), regions.len());
            let dims: Vec<_> = regions.iter().map(|&(o, s)| SectionDimensionsElf::new(o, s, 4)).collect();
            let expected: Vec<_> = dims
                .iter()
                .zip(mask.chars())
                .filter(|(_, c)| *c == '1')
                .map(|(d, _)| *d)
                .collect();
            let mut got = dims;
            SectionDimensionsElf::resolve_overlaps(&mut got);
            assert_eq!(expected, got, "{mask} {regions:?}");
        };
        run("", &[]);
        run("1", &[(0, 100)]);
        run("0", &[(100, 0)]);
        run("00", &[(100, 0), (100, 0)]);
        run("110", &[(100, 10), (110, 10), (110, 0)]);
        run("11", &[(0, 100), (200, 100)]);
        run("111", &[(100, 100), (200, 300), (500, 20)]);
        run("101", &[(101, 100), (200, 300), (500, 20)]);
        run("1101", &[(50, 20), (100, 100), (100, 100), (300, 40)]);
        run("10100", &[(1, 4), (1, 4), (7, 4), (7, 4), (7, 4)]);
        run("1101", &[(50, 20), (100, 100), (100, 40), (300, 40)]);
        run("1101", &[(50, 20), (100, 100), (170, 53), (300, 40)]);
        run("1101", &[(50, 20), (100, 100), (101, 98), (300, 40)]);
        run("101", &[(100, 50), (120, 70), (150, 100)]);
        run("100", &[(100, 100), (120, 100), (150, 100)]);
        run(
            "1000011",
            &[(100, 100), (110, 20), (130, 20), (160, 20), (190, 20), (205, 5), (210, 20)],
        );
        run("101010", &[(100, 10), (105, 95), (200, 10), (205, 95), (300, 10), (305, 95)]);
        run("010000", &[(90, 0), (100, 10), (100, 0), (104, 0), (110, 0), (120, 0)]);
    }

    struct Fake {
        data: Vec<u8>,
        dims: Vec<SectionDimensionsElf>,
        regions: Vec<(usize, usize)>,
        translator: AddressTranslator,
        bitness: Bitness,
    }

    impl Fake {
        fn new(bitness: Bitness, image_size: usize, base_rva: u32, specs: &[(usize, Vec<u8>)]) -> Self {
            let mut data = vec![0xFFu8; image_size];
            let mut translator = AddressTranslator::new();
            translator.initialize(vec![Unit {
                offset_begin: 0,
                offset_size: image_size as u32,
                rva_begin: base_rva,
                rva_size: image_size as u32,
            }]);
            let mut dims = Vec::new();
            let mut regions = Vec::new();
            for (start, d) in specs {
                data[*start..*start + d.len()].copy_from_slice(d);
                // As in the C++ test, the entry size is kVAWidth.
                dims.push(SectionDimensionsElf::new(*start, d.len(), bitness.width()));
                regions.push((*start, *start + d.len()));
            }
            Fake { data, dims, regions, translator, bitness }
        }

        fn extract(&self) -> Vec<Reference> {
            let mut r = RelocReaderElf::new(
                &self.data,
                self.bitness,
                &self.dims,
                8, // R_386_RELATIVE / R_X86_64_RELATIVE
                0,
                self.data.len() as u32,
                &self.translator,
            )
            .unwrap();
            r.read_all().unwrap()
        }
    }

    fn refs(v: &[(u32, u32)]) -> Vec<Reference> {
        v.iter().map(|&(location, target)| Reference { location, target }).collect()
    }

    #[test]
    fn read_write_32() {
        let d0 = hex("C0 10 04 00 08 00 00 00 F8 10 04 00 08 AB CD EF 00 10 04 00 00 AB CD EF 00 10 04 00 07 AB CD EF");
        let d1 = hex("BC 20 04 00 08 00 00 00 A0 20 04 00 08 AB CD EF");
        let mut f = Fake::new(Bitness::Bit32, 0x3000, 0x40000, &[(0x600, d0), (0x620, d1)]);
        assert_eq!(f.extract(), refs(&[(0x600, 0x10C0), (0x608, 0x10F8), (0x620, 0x20BC), (0x628, 0x20A0)]));

        let mut w = RelocWriterElf::new(f.bitness, f.translator.clone());
        w.put_next(&mut f.data, Reference { location: 0x608, target: 0x1F83 }).unwrap();
        let exp0 = hex("C0 10 04 00 08 00 00 00 83 1F 04 00 08 AB CD EF 00 10 04 00 00 AB CD EF 00 10 04 00 07 AB CD EF");
        assert_eq!(&f.data[f.regions[0].0..f.regions[0].1], &exp0[..]);
        w.put_next(&mut f.data, Reference { location: 0x628, target: 0x2950 }).unwrap();
        let exp1 = hex("BC 20 04 00 08 00 00 00 50 29 04 00 08 AB CD EF");
        assert_eq!(&f.data[f.regions[1].0..f.regions[1].1], &exp1[..]);
        // Out-of-bounds writes are errors, not panics.
        assert!(w.put_next(&mut f.data, Reference { location: 0x2FFE, target: 0x10 }).is_err());
        assert!(w.put_next(&mut f.data, Reference { location: u32::MAX, target: 0x10 }).is_err());
    }

    #[test]
    fn limit_32() {
        let d = hex(
            "00 00 04 00 08 00 00 00 00 10 04 00 08 00 00 00 F0 2F 04 00 08 00 00 00 \
             F8 2F 04 00 08 00 00 00 FC 2F 04 00 08 00 00 00 FD 2F 04 00 08 00 00 00 \
             FE 2F 04 00 08 00 00 00 FF 2F 04 00 08 00 00 00 00 30 04 00 08 00 00 00 \
             01 30 04 00 08 00 00 00 FC FF FF 7F 08 00 00 00 FE FF FF 7F 08 00 00 00 \
             00 00 00 80 08 00 00 00 FC FF FF FF 08 00 00 00 FF FF FF FF 08 00 00 00 \
             34 12 04 00 08 00 00 00",
        );
        let f = Fake::new(Bitness::Bit32, 0x3000, 0x40000, &[(0x600, d)]);
        assert_eq!(
            f.extract(),
            refs(&[(0x600, 0), (0x608, 0x1000), (0x610, 0x2FF0), (0x618, 0x2FF8), (0x620, 0x2FFC), (0x678, 0x1234)])
        );
    }

    #[test]
    fn limit_64() {
        let d = hex(
            "00 00 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             00 10 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             F0 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             F4 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             F8 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             F9 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             FC 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             FF 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             00 30 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             01 30 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
             FC FF FF 7F 00 00 00 00 08 00 00 00 00 00 00 00 \
             FE FF FF 7F 00 00 00 00 08 00 00 00 00 00 00 00 \
             00 00 00 80 00 00 00 00 08 00 00 00 00 00 00 00 \
             FC FF FF FF 00 00 00 00 08 00 00 00 00 00 00 00 \
             FF FF FF FF 00 00 00 00 08 00 00 00 00 00 00 00 \
             00 00 04 00 01 00 00 00 08 00 00 00 00 00 00 00 \
             FF FF FF FF FF FF FF FF 08 00 00 00 00 00 00 00 \
             F8 FF FF FF FF FF FF FF 08 00 00 00 00 00 00 00 \
             34 12 04 00 00 00 00 00 08 00 00 00 00 00 00 00",
        );
        let f = Fake::new(Bitness::Bit64, 0x3000, 0x40000, &[(0x600, d)]);
        assert_eq!(
            f.extract(),
            refs(&[(0x600, 0), (0x610, 0x1000), (0x620, 0x2FF0), (0x630, 0x2FF4), (0x640, 0x2FF8), (0x720, 0x1234)])
        );
    }
}
