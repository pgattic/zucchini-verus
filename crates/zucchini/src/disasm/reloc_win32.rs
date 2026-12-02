//! Port of `reloc_win32.{h,cc}`: reading and writing of PE base-relocation
//! entries.

use crate::status::{Error, Status};
use crate::types::{BufferRegion, Offset, Reference, INVALID_OFFSET, OFFSET_BOUND};

use super::address_translator::{AddressTranslator, Rva, INVALID_RVA};
use super::type_win_pe::{read_u16, read_u32, RELOC_HEADER_SIZE};

const RELOC_UNIT_SIZE: usize = 2;

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// `RelocUnitWin32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RelocUnitWin32 {
    pub type_: u8,
    pub location: Offset,
    pub target_rva: Rva,
}

/// `RelocRvaReaderWin32::FindRelocBlocks`: writes the offsets of each reloc
/// block in `reloc_region` to `reloc_block_offsets` and returns whether the
/// region is well formed (contents are unspecified on failure).
pub fn find_reloc_blocks(
    image: &[u8],
    reloc_region: BufferRegion,
    reloc_block_offsets: &mut Vec<Offset>,
) -> bool {
    // CHECK_LT(reloc_region.size, kOffsetBound) in C++.
    if reloc_region.size >= OFFSET_BOUND as usize || !reloc_region.fits_in(image.len()) {
        return false;
    }
    reloc_block_offsets.clear();
    let mut pos = reloc_region.offset;
    let end = reloc_region.offset + reloc_region.size;
    while end - pos >= RELOC_HEADER_SIZE {
        reloc_block_offsets.push(pos as Offset);
        let size = match read_u32(image, pos + 4) {
            Some(s) => s as usize,
            None => return false,
        };
        // |size| must be aligned to 4 bytes.
        if size < RELOC_HEADER_SIZE || size % 4 != 0 || size > end - pos {
            return false;
        }
        pos += size;
    }
    pos == end // Fail if trailing data exist.
}

/// `RelocRvaReaderWin32`.
#[derive(Debug, Clone)]
pub struct RelocRvaReaderWin32<'a> {
    image: &'a [u8],
    end_it: usize,
    /// Cursor and end of the unit data of the current reloc block.
    cur: usize,
    cur_end: usize,
    rva_hi_bits: Rva,
}

impl<'a> RelocRvaReaderWin32<'a> {
    pub fn new(
        image: &'a [u8],
        reloc_region: BufferRegion,
        reloc_block_offsets: &[Offset],
        lo: Offset,
        hi: Offset,
    ) -> Result<Self, Error> {
        if lo > hi {
            return Err(fatal("reloc reader: lo > hi"));
        }
        let clamp = |v: usize| v.clamp(reloc_region.lo(), reloc_region.hi());
        let lo = clamp(lo as usize);
        let hi = clamp(hi as usize);
        let end_it = hi.min(image.len());
        let mut r = RelocRvaReaderWin32 {
            image,
            end_it,
            cur: end_it,
            cur_end: end_it,
            rva_hi_bits: 0,
        };
        if reloc_block_offsets.is_empty() {
            return Ok(r);
        }
        // Find the block that contains |lo|.
        let idx = super::std_partition_point(reloc_block_offsets, |&o| (o as usize) <= lo);
        if idx == 0 {
            return Err(fatal("reloc reader: no block before lo"));
        }
        let block_begin = reloc_block_offsets[idx - 1] as usize;
        if !r.load_reloc_block(block_begin) {
            return Ok(r);
        }
        // Skip to |lo|, rounding up to a unit boundary.
        if lo > r.cur {
            let diff = lo - r.cur;
            let delta = diff.div_ceil(RELOC_UNIT_SIZE) * RELOC_UNIT_SIZE;
            // Okay if this empties the units. A skip past the end moves the
            // cursor to the end (BufferSource::Skip).
            r.cur = r.cur.saturating_add(delta).min(r.cur_end);
        }
        Ok(r)
    }

    fn load_reloc_block(&mut self, block_begin: usize) -> bool {
        // Need enough data for a header and at least one reloc unit.
        if self.end_it < block_begin || self.end_it - block_begin < RELOC_HEADER_SIZE + RELOC_UNIT_SIZE {
            return false;
        }
        let (rva_hi, block_size) =
            match (read_u32(self.image, block_begin), read_u32(self.image, block_begin + 4)) {
                (Some(a), Some(b)) => (a, b as usize),
                _ => return false,
            };
        self.rva_hi_bits = rva_hi;
        if block_size < RELOC_HEADER_SIZE {
            return false;
        }
        if !(block_size - RELOC_HEADER_SIZE).is_multiple_of(RELOC_UNIT_SIZE) {
            return false;
        }
        let block_end = match block_begin.checked_add(block_size) {
            Some(e) if e <= self.image.len() => e,
            _ => return false,
        };
        self.cur = block_begin + RELOC_HEADER_SIZE;
        self.cur_end = block_end;
        true
    }

    pub fn get_next(&mut self) -> Option<RelocUnitWin32> {
        // "Outer loop" to find a non-empty reloc block.
        while self.cur_end - self.cur < RELOC_UNIT_SIZE {
            let next = self.cur_end;
            if !self.load_reloc_block(next) {
                return None;
            }
        }
        if self.end_it < self.cur || self.end_it - self.cur < RELOC_UNIT_SIZE {
            return None;
        }
        let location = self.cur as Offset;
        let entry = read_u16(self.image, self.cur)?;
        let type_ = (entry >> 12) as u8;
        let rva = self.rva_hi_bits.wrapping_add((entry & 0xFFF) as u32);
        self.cur += RELOC_UNIT_SIZE;
        Some(RelocUnitWin32 { type_, location, target_rva: rva })
    }
}

/// `RelocReaderWin32`: yields (location, target offset) of relocs of a given type.
#[derive(Debug, Clone)]
pub struct RelocReaderWin32<'a> {
    reloc_rva_reader: RelocRvaReaderWin32<'a>,
    reloc_type: u16,
    offset_bound: Offset,
    translator: &'a AddressTranslator,
}

impl<'a> RelocReaderWin32<'a> {
    pub fn new(
        reloc_rva_reader: RelocRvaReaderWin32<'a>,
        reloc_type: u16,
        offset_bound: Offset,
        translator: &'a AddressTranslator,
    ) -> Self {
        RelocReaderWin32 { reloc_rva_reader, reloc_type, offset_bound, translator }
    }

    pub fn get_next(&mut self) -> Option<Reference> {
        while let Some(unit) = self.reloc_rva_reader.get_next() {
            if unit.type_ as u16 != self.reloc_type {
                continue;
            }
            let target = self.translator.rva_to_offset(unit.target_rva);
            if target == INVALID_OFFSET {
                continue;
            }
            // Ensure |target| (an abs32 reference) lies entirely within the image.
            if target >= self.offset_bound {
                continue;
            }
            return Some(Reference { location: unit.location, target });
        }
        None
    }
}

/// `RelocWriterWin32`. Owns its context; the image is passed to `put_next`.
#[derive(Debug, Clone)]
pub struct RelocWriterWin32 {
    reloc_type: u16,
    reloc_block_offsets: Vec<Offset>,
    translator: AddressTranslator,
}

impl RelocWriterWin32 {
    pub fn new(reloc_type: u16, reloc_block_offsets: Vec<Offset>, translator: AddressTranslator) -> Self {
        RelocWriterWin32 { reloc_type, reloc_block_offsets, translator }
    }

    /// C++ aborts (CHECK / out-of-bounds) where this returns `Err`; an invalid
    /// RVA is logged and skipped (`Ok`).
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        let idx = super::std_partition_point(&self.reloc_block_offsets, |&o| o <= r.location);
        if idx == 0 {
            return Err(fatal("reloc writer: location before first block"));
        }
        let block = self.reloc_block_offsets[idx - 1] as usize;
        let rva_hi_bits = read_u32(image, block).ok_or(fatal("reloc writer: bad block"))?;
        let target_rva = self.translator.offset_to_rva(r.target);
        let rva_lo_bits = target_rva.wrapping_sub(rva_hi_bits) & 0xFFF;
        if target_rva != rva_hi_bits.wrapping_add(rva_lo_bits) {
            return Ok(()); // "Invalid RVA": LOG(ERROR) and skip.
        }
        let value = (rva_lo_bits as u16) | (self.reloc_type << 12);
        let loc = r.location as usize;
        let slot = image
            .get_mut(loc..loc.checked_add(2).ok_or(fatal("reloc writer: overflow"))?)
            .ok_or(fatal("reloc writer: out of bounds"))?;
        slot.copy_from_slice(&value.to_le_bytes());
        Ok(())
    }
}

#[allow(dead_code)]
const _: Rva = INVALID_RVA;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::address_translator::Unit;

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
    }

    fn ru(t: u8, l: u32, r: u32) -> RelocUnitWin32 {
        RelocUnitWin32 { type_: t, location: l, target_rva: r }
    }

    struct Fx {
        image: Vec<u8>,
        region: BufferRegion,
        offsets: Vec<Offset>,
    }

    impl Fx {
        fn init(image: Vec<u8>, region: BufferRegion) -> (Fx, bool) {
            let mut offsets = Vec::new();
            let ok = find_reloc_blocks(&image, region, &mut offsets);
            (Fx { image, region, offsets }, ok)
        }
        fn emit_all(&self, lo: u32, hi: u32) -> Vec<RelocUnitWin32> {
            let mut r =
                RelocRvaReaderWin32::new(&self.image, self.region, &self.offsets, lo, hi).unwrap();
            let mut v = Vec::new();
            while let Some(u) = r.get_next() {
                v.push(u);
            }
            v
        }
    }

    fn sub(v: &[RelocUnitWin32], a: usize, b: usize) -> Vec<RelocUnitWin32> {
        v[a..b].to_vec()
    }

    fn cat(a: &[RelocUnitWin32], b: &[RelocUnitWin32]) -> Vec<RelocUnitWin32> {
        let mut v = a.to_vec();
        v.extend_from_slice(b);
        v
    }

    #[test]
    fn rva_reader_empty() {
        let (fx, ok) = Fx::init(vec![], BufferRegion { offset: 0, size: 0 });
        assert!(ok);
        assert!(fx.offsets.is_empty());
        assert!(fx.emit_all(0, 0).is_empty());

        let (fx, ok) = Fx::init(hex("AA BB CC DD EE FF"), BufferRegion { offset: 2, size: 0 });
        assert!(ok);
        assert!(fx.offsets.is_empty());
        assert!(fx.emit_all(2, 2).is_empty());

        let img = hex("00 C0 00 00 08 00 00 00");
        let n = img.len();
        let (fx, ok) = Fx::init(img, BufferRegion { offset: 0, size: n });
        assert!(ok);
        assert_eq!(fx.offsets, vec![0]);
        assert!(fx.emit_all(0, 8).is_empty());
    }

    #[test]
    fn rva_reader_bad() {
        for s in [
            "00 C0 00 00 07 00 00",
            "00 C0 00 00 08 00 00",
            "00 C0 00 00 0A 00 00 00 66 31",
            "00 C0 00 00 0C 00 00 00 66 31 88 31 FF",
        ] {
            let img = hex(s);
            let n = img.len();
            let (_, ok) = Fx::init(img, BufferRegion { offset: 0, size: n });
            assert!(!ok, "{s}");
        }
    }

    #[test]
    fn rva_reader_single() {
        let img = hex(
            "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF \
             00 C0 00 00 10 00 00 00 66 31 88 32 42 33 FF 0F \
             FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF",
        );
        let b0 = 16u32;
        let exp0 = [ru(3, b0 + 8, 0xC166), ru(3, b0 + 10, 0xC288), ru(3, b0 + 12, 0xC342), ru(0, b0 + 14, 0xCFFF)];
        let (fx, ok) = Fx::init(img, BufferRegion { offset: 16, size: 16 });
        assert!(ok);
        assert_eq!(fx.emit_all(b0, b0 + 16), exp0.to_vec());
        assert!(fx.emit_all(b0, b0).is_empty());
        assert!(fx.emit_all(b0, b0 + 8).is_empty());
        assert!(fx.emit_all(b0, b0 + 9).is_empty());
        assert_eq!(fx.emit_all(b0, b0 + 10), sub(&exp0, 0, 1));
        assert_eq!(fx.emit_all(b0 + 8, b0 + 10), sub(&exp0, 0, 1));
        assert!(fx.emit_all(b0 + 9, b0 + 10).is_empty());
        assert_eq!(fx.emit_all(b0, b0 + 15), sub(&exp0, 0, 3));
        assert_eq!(fx.emit_all(b0 + 11, b0 + 15), sub(&exp0, 2, 3));
    }

    #[test]
    fn rva_reader_multi() {
        let img = hex(
            "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF \
             00 C0 00 00 10 00 00 00 66 31 88 32 42 33 FF 0F \
             00 20 01 00 0C 00 00 00 66 31 88 32 \
             00 40 02 00 14 00 00 00 00 A0 10 A0 20 A0 28 A0 3C A0 70 A1 \
             FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF",
        );
        let image_size = img.len() as u32;
        let b0 = 16u32;
        let b1 = b0 + 16;
        let b2 = b1 + 12;
        let be = b2 + 20;
        let exp0 = [ru(3, b0 + 8, 0xC166), ru(3, b0 + 10, 0xC288), ru(3, b0 + 12, 0xC342), ru(0, b0 + 14, 0xCFFF)];
        let exp1 = [ru(3, b0 + 24, 0x12166), ru(3, b0 + 26, 0x12288)];
        let exp2 = [
            ru(10, b0 + 36, 0x24000),
            ru(10, b0 + 38, 0x24010),
            ru(10, b0 + 40, 0x24020),
            ru(10, b0 + 42, 0x24028),
            ru(10, b0 + 44, 0x2403C),
            ru(10, b0 + 46, 0x24170),
        ];
        let (fx, ok) = Fx::init(img, BufferRegion { offset: b0 as usize, size: (be - b0) as usize });
        assert!(ok);
        assert_eq!(fx.offsets, vec![b0, b1, b2]);
        let all = cat(&cat(&exp0, &exp1), &exp2);
        assert_eq!(fx.emit_all(b0, be), all);
        assert_eq!(fx.emit_all(0, image_size), all);
        assert_eq!(fx.emit_all(b0, b1), exp0.to_vec());
        assert_eq!(fx.emit_all(b1, b2), exp1.to_vec());
        assert_eq!(fx.emit_all(b2, be), exp2.to_vec());
        assert!(fx.emit_all(0, b0).is_empty());
        assert!(fx.emit_all(be, image_size).is_empty());
        assert_eq!(fx.emit_all(b0 + 5, b1), exp0.to_vec());
        assert_eq!(fx.emit_all(b0 + 8, b1), exp0.to_vec());
        assert_eq!(fx.emit_all(b0 + 9, b1), sub(&exp0, 1, 4));
        assert_eq!(fx.emit_all(b0, b0 + 15), sub(&exp0, 0, 3));
        assert_eq!(fx.emit_all(b0, b0 + 14), sub(&exp0, 0, 3));
        assert_eq!(fx.emit_all(b0 + 8, b0 + 10), sub(&exp0, 0, 1));
        assert_eq!(fx.emit_all(b1 + 10, b1 + 12), sub(&exp1, 1, 2));
        assert_eq!(fx.emit_all(b2 + 12, b2 + 16), sub(&exp2, 2, 4));
        assert!(fx.emit_all(b0, b0).is_empty());
        assert!(fx.emit_all(b0, b0 + 8).is_empty());
        assert!(fx.emit_all(b2 + 10, b2 + 11).is_empty());
        assert!(fx.emit_all(b2 + 11, b2 + 12).is_empty());
        assert_eq!(fx.emit_all(b0 - 5, be), all);
        assert_eq!(fx.emit_all(b0 + 6, be), all);
        assert_eq!(fx.emit_all(b0 + 6, b2 + 18), cat(&cat(&exp0, &exp1), &sub(&exp2, 0, 5)));
        let tail = cat(&sub(&exp0, 2, 4), &sub(&exp1, 0, 1));
        assert_eq!(fx.emit_all(b0 + 12, b1 + 10), tail);
        assert_eq!(fx.emit_all(b0 + 11, b1 + 10), tail);
        assert_eq!(fx.emit_all(b0 + 12, b1 + 11), tail);
        assert_eq!(fx.emit_all(b1 + 10, b2 + 5), sub(&exp1, 1, 2));
        assert_eq!(fx.emit_all(b1 + 10, be + 5), cat(&sub(&exp1, 1, 2), &exp2));
        assert!(fx.emit_all(b0 + 15, b1 + 9).is_empty());
    }

    #[test]
    fn read_write() {
        let base_rva = 0x40000u32;
        let mut image = vec![0xFFu8; 0x3000];
        let reloc = hex(
            "00 10 04 00 10 00 00 00 C0 32 18 A3 F8 A7 FF 0F \
             00 20 04 00 10 00 00 00 80 A0 65 31 F8 37 BC 3A",
        );
        let region = BufferRegion { offset: 0x600, size: reloc.len() };
        image[0x600..0x600 + reloc.len()].copy_from_slice(&reloc);
        let size = image.len() as u32;
        let mut translator = AddressTranslator::new();
        translator.initialize(vec![Unit { offset_begin: 0, offset_size: size, rva_begin: base_rva, rva_size: size }]);
        let mut offsets = Vec::new();
        assert!(find_reloc_blocks(&image, region, &mut offsets));
        assert_eq!(offsets, vec![0x600, 0x610]);

        let rr = RelocRvaReaderWin32::new(&image, region, &offsets, 0, size).unwrap();
        let mut reader = RelocReaderWin32::new(rr, 3, size - 4 + 1, &translator);
        let mut refs = Vec::new();
        while let Some(r) = reader.get_next() {
            refs.push(r);
        }
        let exp: Vec<Reference> = [(0x608, 0x12C0), (0x61A, 0x2165), (0x61C, 0x27F8), (0x61E, 0x2ABC)]
            .iter()
            .map(|&(l, t)| Reference { location: l, target: t })
            .collect();
        assert_eq!(refs, exp);

        let mut writer = RelocWriterWin32::new(3, offsets.clone(), translator.clone());
        writer.put_next(&mut image, Reference { location: 0x608, target: 0x1F83 }).unwrap();
        let exp1 = hex(
            "00 10 04 00 10 00 00 00 83 3F 18 A3 F8 A7 FF 0F \
             00 20 04 00 10 00 00 00 80 A0 65 31 F8 37 BC 3A",
        );
        assert_eq!(&image[0x600..0x620], &exp1[..]);
        writer.put_next(&mut image, Reference { location: 0x61C, target: 0x2950 }).unwrap();
        let exp2 = hex(
            "00 10 04 00 10 00 00 00 83 3F 18 A3 F8 A7 FF 0F \
             00 20 04 00 10 00 00 00 80 A0 65 31 50 39 BC 3A",
        );
        assert_eq!(&image[0x600..0x620], &exp2[..]);
    }
}
