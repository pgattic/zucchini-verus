//! Verified port of `reloc_win32.{h,cc}`: reading and writing of PE
//! base-relocation entries (T1: total, no panic).

use vstd::prelude::*;

use super::address_translator::{AddressTranslator, INVALID_OFFSET};
use super::type_win_pe::{read_u16, read_u32, RELOC_HEADER_SIZE};
use super::{upper_bound, Fatal};
use crate::disasm_model::Reference;

verus! {

pub const OFFSET_BOUND_USIZE: usize = 0x7FFF_FFFF;
const RELOC_UNIT_SIZE: usize = 2;

/// `BufferRegion`.
#[derive(Clone, Copy)]
pub struct Region {
    pub offset: usize,
    pub size: usize,
}

impl Region {
    /// `lo()`.
    pub fn lo(&self) -> (r: usize) {
        self.offset
    }

    /// `hi()`, saturating.
    pub fn hi(&self) -> (r: usize) {
        if self.size > usize::MAX - self.offset {
            usize::MAX
        } else {
            self.offset + self.size
        }
    }

    /// `FitsIn`.
    pub fn fits_in(&self, container_size: usize) -> (r: bool)
        ensures
            r ==> self.offset + self.size <= container_size,
    {
        self.offset <= container_size && container_size - self.offset >= self.size
    }
}

/// `RelocUnitWin32`.
#[derive(Clone, Copy)]
pub struct RelocUnitWin32 {
    pub type_: u8,
    pub location: u32,
    pub target_rva: u32,
}

/// `RelocRvaReaderWin32::FindRelocBlocks`: fills `reloc_block_offsets` with
/// the offset of each reloc block in `reloc_region`; false if the region is
/// malformed (contents unspecified on failure).
pub fn find_reloc_blocks(image: &[u8], reloc_region: Region, reloc_block_offsets: &mut Vec<u32>) -> (r: bool) {
    // CHECK_LT(reloc_region.size, kOffsetBound) in C++.
    if reloc_region.size >= OFFSET_BOUND_USIZE || !reloc_region.fits_in(image.len()) {
        return false;
    }
    reloc_block_offsets.clear();
    let mut pos = reloc_region.offset;
    let end = reloc_region.offset + reloc_region.size;
    while end - pos >= RELOC_HEADER_SIZE
        invariant
            pos <= end,
            end <= image.len(),
        decreases end - pos,
    {
        reloc_block_offsets.push(pos as u32);
        let size = match read_u32(image, pos + 4) {
            Some(s) => s as usize,
            None => {
                return false;
            },
        };
        // |size| must be aligned to 4 bytes.
        if size < RELOC_HEADER_SIZE || size % 4 != 0 || size > end - pos {
            return false;
        }
        pos += size;
    }
    pos == end  // Fail if trailing data exist.

}

/// `RelocRvaReaderWin32`. `cur .. cur_end` is the unit data of the current
/// reloc block.
#[derive(Clone, Copy)]
pub struct RelocRvaReaderWin32<'a> {
    pub image: &'a [u8],
    pub end_it: usize,
    pub cur: usize,
    pub cur_end: usize,
    pub rva_hi_bits: u32,
}

impl<'a> RelocRvaReaderWin32<'a> {
    pub open spec fn wf(&self) -> bool {
        &&& self.end_it <= self.image.len()
        &&& self.cur <= self.cur_end
        &&& self.cur_end <= self.image.len()
    }

    /// `lo > hi` is a C++ `CHECK` (`Err`), as is a missing block before `lo`.
    pub fn new(
        image: &'a [u8],
        reloc_region: Region,
        reloc_block_offsets: &[u32],
        lo: u32,
        hi: u32,
    ) -> (r: Result<Self, Fatal>)
        ensures
            r matches Ok(x) ==> x.wf() && x.image == image,
    {
        if lo > hi {
            return Err(Fatal {});
        }
        let rlo = reloc_region.lo();
        let rhi = reloc_region.hi();
        let lo: usize = if (lo as usize) < rlo {
            rlo
        } else if (lo as usize) > rhi {
            rhi
        } else {
            lo as usize
        };
        let hi: usize = if (hi as usize) < rlo {
            rlo
        } else if (hi as usize) > rhi {
            rhi
        } else {
            hi as usize
        };
        let end_it = if hi < image.len() {
            hi
        } else {
            image.len()
        };
        let mut r = RelocRvaReaderWin32 { image, end_it, cur: end_it, cur_end: end_it, rva_hi_bits: 0 };
        if reloc_block_offsets.len() == 0 {
            return Ok(r);
        }
        // Find the block that contains |lo|.
        let idx = upper_bound(reloc_block_offsets, lo);
        if idx == 0 {
            return Err(Fatal {});
        }
        let block_begin = reloc_block_offsets[idx - 1] as usize;
        if !r.load_reloc_block(block_begin) {
            return Ok(r);
        }
        // Skip to |lo|, rounding up to a unit boundary.
        if lo > r.cur {
            let diff = lo - r.cur;
            let rem = r.cur_end - r.cur;
            // Okay if this empties the units. A skip past the end moves the
            // cursor to the end (BufferSource::Skip).
            if diff >= rem {
                r.cur = r.cur_end;
            } else {
                let delta = diff + diff % 2;
                r.cur = if delta >= rem {
                    r.cur_end
                } else {
                    r.cur + delta
                };
            }
        }
        Ok(r)
    }

    fn load_reloc_block(&mut self, block_begin: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).image == old(self).image,
            final(self).end_it == old(self).end_it,
            r ==> final(self).cur_end > block_begin && final(self).cur == block_begin + 8,
            !r ==> final(self).cur == old(self).cur && final(self).cur_end == old(self).cur_end,
    {
        // Need enough data for a header and at least one reloc unit.
        if self.end_it < block_begin || self.end_it - block_begin < RELOC_HEADER_SIZE + RELOC_UNIT_SIZE {
            return false;
        }
        let rva_hi = match read_u32(self.image, block_begin) {
            Some(a) => a,
            None => {
                return false;
            },
        };
        let block_size = match read_u32(self.image, block_begin + 4) {
            Some(b) => b as usize,
            None => {
                return false;
            },
        };
        self.rva_hi_bits = rva_hi;
        if block_size < RELOC_HEADER_SIZE {
            return false;
        }
        if (block_size - RELOC_HEADER_SIZE) % RELOC_UNIT_SIZE != 0 {
            return false;
        }
        if block_size > self.image.len() - block_begin {
            return false;
        }
        self.cur = block_begin + RELOC_HEADER_SIZE;
        self.cur_end = block_begin + block_size;
        true
    }

    pub fn get_next(&mut self) -> (r: Option<RelocUnitWin32>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).image == old(self).image,
            final(self).end_it == old(self).end_it,
            final(self).cur >= old(self).cur,
            r matches Some(u) ==> final(self).cur > old(self).cur && u.location as int + 2
                <= final(self).end_it,
    {
        // "Outer loop" to find a non-empty reloc block.
        while self.cur_end - self.cur < RELOC_UNIT_SIZE
            invariant
                self.wf(),
                self.image == old(self).image,
                self.end_it == old(self).end_it,
                self.cur >= old(self).cur,
            decreases self.image.len() - self.cur_end,
        {
            let next = self.cur_end;
            if !self.load_reloc_block(next) {
                return None;
            }
        }
        if self.end_it < self.cur || self.end_it - self.cur < RELOC_UNIT_SIZE {
            return None;
        }
        let location = self.cur as u32;
        let entry = match read_u16(self.image, self.cur) {
            Some(e) => e,
            None => {
                return None;
            },
        };
        let type_ = (entry >> 12u16) as u8;
        let rva = self.rva_hi_bits.wrapping_add((entry & 0xFFF) as u32);
        self.cur += RELOC_UNIT_SIZE;
        Some(RelocUnitWin32 { type_, location, target_rva: rva })
    }
}

/// `RelocReaderWin32`: yields (location, target offset) of relocs of a type.
#[derive(Clone, Copy)]
pub struct RelocReaderWin32<'a> {
    pub reloc_rva_reader: RelocRvaReaderWin32<'a>,
    pub reloc_type: u16,
    pub offset_bound: u32,
    pub translator: &'a AddressTranslator,
}

impl<'a> RelocReaderWin32<'a> {
    pub open spec fn wf(&self) -> bool {
        self.reloc_rva_reader.wf()
    }

    pub fn new(
        reloc_rva_reader: RelocRvaReaderWin32<'a>,
        reloc_type: u16,
        offset_bound: u32,
        translator: &'a AddressTranslator,
    ) -> (r: Self)
        ensures
            r.reloc_rva_reader == reloc_rva_reader,
    {
        RelocReaderWin32 { reloc_rva_reader, reloc_type, offset_bound, translator }
    }

    pub fn get_next(&mut self) -> (r: Option<Reference>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).reloc_rva_reader.image == old(self).reloc_rva_reader.image,
            final(self).reloc_rva_reader.end_it == old(self).reloc_rva_reader.end_it,
            final(self).reloc_rva_reader.cur >= old(self).reloc_rva_reader.cur,
            r matches Some(x) ==> final(self).reloc_rva_reader.cur > old(self).reloc_rva_reader.cur
                && x.location as int + 2 <= final(self).reloc_rva_reader.end_it,
    {
        loop
            invariant
                self.wf(),
                self.reloc_rva_reader.image == old(self).reloc_rva_reader.image,
                self.reloc_rva_reader.end_it == old(self).reloc_rva_reader.end_it,
                self.reloc_rva_reader.cur >= old(self).reloc_rva_reader.cur,
                self.reloc_type == old(self).reloc_type,
                self.offset_bound == old(self).offset_bound,
            decreases self.reloc_rva_reader.image.len() - self.reloc_rva_reader.cur,
        {
            match self.reloc_rva_reader.get_next() {
                None => {
                    return None;
                },
                Some(unit) => {
                    if unit.type_ as u16 != self.reloc_type {
                        continue ;
                    }
                    let target = self.translator.rva_to_offset(unit.target_rva);
                    if target == INVALID_OFFSET {
                        continue ;
                    }
                    // Ensure |target| (an abs32 reference) lies entirely within the image.
                    if target >= self.offset_bound {
                        continue ;
                    }
                    return Some(Reference { location: unit.location, target });
                },
            }
        }
    }
}

/// `RelocWriterWin32`. Owns its context; the image is passed to `put_next`.
pub struct RelocWriterWin32 {
    pub reloc_type: u16,
    pub reloc_block_offsets: Vec<u32>,
    pub translator: AddressTranslator,
}

impl RelocWriterWin32 {
    pub fn new(reloc_type: u16, reloc_block_offsets: Vec<u32>, translator: AddressTranslator) -> (r: Self) {
        RelocWriterWin32 { reloc_type, reloc_block_offsets, translator }
    }

    /// C++ aborts (CHECK / out-of-bounds) where this returns `Err`; an invalid
    /// RVA is logged and skipped (`Ok`). Only `image[location .. location+2]`
    /// is ever modified.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> (res: Result<(), Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(r.location <= j < r.location as int + 2)
                    ==> #[trigger] final(image)@[j] == old(image)@[j],
    {
        let idx = upper_bound(self.reloc_block_offsets.as_slice(), r.location as usize);
        if idx == 0 {
            return Err(Fatal {});
        }
        let block = self.reloc_block_offsets[idx - 1] as usize;
        let rva_hi_bits = match read_u32(image, block) {
            Some(v) => v,
            None => {
                return Err(Fatal {});
            },
        };
        let target_rva = self.translator.offset_to_rva(r.target);
        let rva_lo_bits = target_rva.wrapping_sub(rva_hi_bits) & 0xFFF;
        if target_rva != rva_hi_bits.wrapping_add(rva_lo_bits) {
            return Ok(());  // "Invalid RVA": LOG(ERROR) and skip.

        }
        let value: u16 = (rva_lo_bits as u16) | (self.reloc_type << 12u16);
        let loc = r.location as usize;
        if loc > image.len() || image.len() - loc < 2 {
            return Err(Fatal {});
        }
        image[loc] = (value & 0xFF) as u8;
        image[loc + 1] = (value >> 8u16) as u8;
        Ok(())
    }
}

} // verus!
