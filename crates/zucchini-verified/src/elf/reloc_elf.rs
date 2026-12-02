//! Verified port of `reloc_elf.{h,cc}`: `SectionDimensionsElf`,
//! `ResolveOverlaps`, `RelocReaderElf` and `RelocWriterElf` (reading / writing
//! the `r_offset` of `Elf_Rel` / `Elf_Rela` structs). T1: total, no panic, no
//! overflow, terminating, in bounds.
//!
//! Differences from the unverified port that matter only for malformed
//! *callers* or for images within 24 bytes of 4 GiB, never for the dims that
//! `DisassemblerElf::parse` produces from images below that size:
//! - `RelocReaderElf::new` rejects (`Err`) dims with `entry_size == 0` or a
//!   region that does not fit `u32` (the port would not terminate / abort);
//! - if advancing the cursor by an entry size would overflow `u32` the reader
//!   is exhausted (the port wraps around and could read forever).

use vstd::prelude::*;

use crate::disasm_model::Reference;
use crate::pe::abs32_utils::Bitness;
use crate::pe::address_translator::{AddressTranslator, INVALID_OFFSET, INVALID_RVA};
use crate::pe::reloc_win32::Region;
use crate::pe::type_win_pe::{read_u32, read_u64};
use crate::pe::Fatal;

verus! {

/// `AlignCeil<offset_t>` with `u32` wraparound as in C++ (`m == 0` gives 0).
pub fn align_ceil(x: u32, m: u32) -> (r: u32) {
    if m == 0 {
        return 0;
    }
    let q: u32 = x.wrapping_add(m).wrapping_sub(1) / m;
    q.wrapping_mul(m)
}

/// `SectionDimensionsElf`.
#[derive(Clone, Copy)]
pub struct SectionDimensionsElf {
    pub region: Region,
    /// Varies across REL / RELA sections.
    pub entry_size: u32,
}

impl SectionDimensionsElf {
    pub fn new(offset: usize, size: usize, entry_size: u32) -> (r: Self)
        ensures
            r.region.offset == offset && r.region.size == size && r.entry_size == entry_size,
    {
        SectionDimensionsElf { region: Region { offset, size }, entry_size }
    }

    /// `ResolveOverlaps`: greedily drops overlapping and zero-sized entries
    /// from a list sorted by (offset, decreasing size).
    pub fn resolve_overlaps(sorted_dims: &Vec<SectionDimensionsElf>) -> (r: Vec<SectionDimensionsElf>)
        ensures
            r.len() <= sorted_dims.len(),
    {
        let n = sorted_dims.len();
        let mut out: Vec<SectionDimensionsElf> = Vec::new();
        let mut hi: usize = 0;
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == sorted_dims.len(),
                out.len() <= i,
            decreases n - i,
        {
            let v = sorted_dims[i];
            i += 1;
            if v.region.size > 0 && v.region.lo() >= hi {
                hi = v.region.hi();
                out.push(v);
            }
        }
        out
    }
}

/// Number of leading entries with `offset <= x` as libstdc++'s `std::upper_bound`
/// (`partition_point`) loop computes it. Result `<= dims.len()`.
pub fn upper_bound_dims(dims: &[SectionDimensionsElf], x: u64) -> (r: usize)
    ensures
        r <= dims.len(),
{
    let mut first: usize = 0;
    let mut len: usize = dims.len();
    while len > 0
        invariant
            first + len <= dims.len(),
        decreases len,
    {
        let half = len / 2;
        let middle = first + half;
        if x < (dims[middle].region.offset as u64) {
            len = half;
        } else {
            first = middle + 1;
            len = len - half - 1;
        }
    }
    first
}

/// `RelocReaderElf`: visits all reloc structs located in `[lo, hi)` (excluding
/// a truncated struct at `lo`, including a truncated struct at `hi`) and emits
/// references for those of type `rel_type`.
#[derive(Clone, Copy)]
pub struct RelocReaderElf<'a> {
    pub image: &'a [u8],
    pub bitness: Bitness,
    pub rel_type: u32,
    pub dims: &'a [SectionDimensionsElf],
    pub translator: &'a AddressTranslator,
    pub cur: usize,
    pub hi: u32,
    pub cursor: u32,
    pub done: bool,
}

impl<'a> RelocReaderElf<'a> {
    pub open spec fn wf(&self) -> bool {
        &&& self.cur < self.dims.len()
        &&& forall|i: int|
            0 <= i < self.dims.len() ==> {
                &&& (#[trigger] self.dims@[i]).entry_size > 0
                &&& self.dims@[i].region.offset + self.dims@[i].region.size <= 0xFFFF_FFFF
            }
    }

    /// Strictly decreases whenever `get_next` returns a reference.
    pub open spec fn measure(&self) -> int {
        if self.done {
            0int
        } else {
            (self.dims.len() - self.cur) * 0x1_0000_0000int + (0x1_0000_0000int - self.cursor as int)
        }
    }

    /// `dims` must be non-empty and sorted (`Err` otherwise; also `Err` for
    /// zero entry sizes and regions beyond `u32`, which cannot come from
    /// `DisassemblerElf::parse`).
    pub fn new(
        image: &'a [u8],
        bitness: Bitness,
        dims: &'a [SectionDimensionsElf],
        rel_type: u32,
        lo: u32,
        hi: u32,
        translator: &'a AddressTranslator,
    ) -> (r: Result<Self, Fatal>)
        ensures
            r matches Ok(x) ==> x.wf() && x.dims == dims && x.image == image,
    {
        if dims.len() == 0 {
            return Err(Fatal {});
        }
        let n = dims.len();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == dims.len(),
                forall|k: int|
                    0 <= k < i ==> {
                        &&& (#[trigger] dims@[k]).entry_size > 0
                        &&& dims@[k].region.offset + dims@[k].region.size <= 0xFFFF_FFFF
                    },
            decreases n - i,
        {
            let d = dims[i];
            if d.entry_size == 0 || d.region.offset > 0xFFFF_FFFF || d.region.size > 0xFFFF_FFFF
                || d.region.offset + d.region.size > 0xFFFF_FFFF {
                return Err(Fatal {});
            }
            i += 1;
        }
        // Find the relocation section at or right before |lo|.
        let p = upper_bound_dims(dims, lo as u64);
        let cur: usize = if p > 0 {
            p - 1
        } else {
            0
        };
        let mut cursor: u32 = dims[cur].region.offset as u32;
        if cursor < lo {
            cursor = cursor.wrapping_add(align_ceil(lo - cursor, dims[cur].entry_size));
        }
        let mut hi_: u32 = hi;
        let end_idx = upper_bound_dims(dims, hi as u64);
        if end_idx != 0 {
            let end_section = dims[end_idx - 1];
            if (hi_ as u64).wrapping_sub(end_section.region.offset as u64) < end_section.region.size as u64 {
                let end_region_offset: u32 = end_section.region.offset as u32;
                hi_ = end_region_offset.wrapping_add(
                    align_ceil(hi_.wrapping_sub(end_region_offset), end_section.entry_size),
                );
            }
        }
        Ok(RelocReaderElf { image, bitness, rel_type, dims, translator, cur, hi: hi_, cursor, done: false })
    }

    /// `GetRelocationTarget`: the RVA in `r_offset` if the type matches,
    /// otherwise `INVALID_RVA`. `Err` where C++ would abort (read past image).
    fn relocation_target(&self, at: u32) -> (r: Result<u32, Fatal>) {
        let at = at as usize;
        match self.bitness {
            Bitness::Bit32 => {
                let r_offset = match read_u32(self.image, at) {
                    Some(v) => v,
                    None => {
                        return Err(Fatal {});
                    },
                };
                let r_info = match read_u32(self.image, at + 4) {
                    Some(v) => v,
                    None => {
                        return Err(Fatal {});
                    },
                };
                Ok(if (r_info & 0xFF) == self.rel_type {
                    r_offset
                } else {
                    INVALID_RVA
                })
            },
            Bitness::Bit64 => {
                let r_offset = match read_u64(self.image, at) {
                    Some(v) => v,
                    None => {
                        return Err(Fatal {});
                    },
                };
                let r_info = match read_u64(self.image, at + 8) {
                    Some(v) => v,
                    None => {
                        return Err(Fatal {});
                    },
                };
                if (r_info & 0xFFFF_FFFF) == self.rel_type as u64 {
                    // Assume |r_offset| fits within 32-bit integer.
                    if (r_offset & 0xFFFF_FFFF) == r_offset {
                        return Ok(r_offset as u32);
                    }
                }
                Ok(INVALID_RVA)
            },
        }
    }

    pub fn get_next(&mut self) -> (r: Result<Option<Reference>, Fatal>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).dims == old(self).dims,
            final(self).image == old(self).image,
            r is Ok && r->Ok_0 is Some ==> final(self).measure() < old(self).measure(),
    {
        if self.done {
            return Ok(None);
        }
        loop
            invariant
                self.wf(),
                self.dims == old(self).dims,
                self.image == old(self).image,
                !self.done,
                self.measure() <= old(self).measure(),
            decreases self.measure(),
        {
            let entry = self.dims[self.cur].entry_size;
            if (self.cursor as u64) + (entry as u64) > self.hi as u64 {
                self.done = true;
                return Ok(None);
            }
            let cur_end: u32 = (self.dims[self.cur].region.offset + self.dims[self.cur].region.size) as u32;
            if self.cursor >= cur_end {
                // Advance to the next section.
                self.cur += 1;
                if self.cur == self.dims.len() {
                    self.cur = self.dims.len() - 1;
                    self.done = true;
                    return Ok(None);
                }
                self.cursor = self.dims[self.cur].region.offset as u32;
                continue ;
            }
            let target_rva = match self.relocation_target(self.cursor) {
                Ok(v) => v,
                Err(e) => {
                    return Err(e);
                },
            };
            let location = self.cursor;
            let next: u64 = (self.cursor as u64) + (entry as u64);
            let overflow = next > 0xFFFF_FFFF;
            if overflow {
                // Unreachable below 4 GiB - 24 bytes: exhaust the reader.
                self.done = true;
            } else {
                self.cursor = next as u32;
            }
            if target_rva != INVALID_RVA {
                let target = self.translator.rva_to_offset(target_rva);
                // |target| is used to obtain abs32 references, so it must lie
                // inside the image.
                if target != INVALID_OFFSET
                    && (Region { offset: target as usize, size: self.bitness.width() as usize }).fits_in(
                    self.image.len(),
                ) {
                    return Ok(Some(Reference { location, target }));
                }
            }
            if overflow {
                return Ok(None);
            }
        }
    }
}

/// `RelocWriterElf`.
pub struct RelocWriterElf {
    pub bitness: Bitness,
    pub translator: AddressTranslator,
}

impl RelocWriterElf {
    pub fn new(bitness: Bitness, translator: AddressTranslator) -> (r: Self) {
        RelocWriterElf { bitness, translator }
    }

    /// Writes `r_offset` (leaving `r_info` alone). `Err` where C++ would abort.
    /// Only `image[location .. location + width]` is modified.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> (res: Result<(), Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(r.location <= j < r.location as int + 8)
                    ==> #[trigger] final(image)@[j] == old(image)@[j],
    {
        let rva = self.translator.offset_to_rva(r.target);
        let loc = r.location as usize;
        let w = self.bitness.width() as usize;
        if loc > image.len() || image.len() - loc < w {
            return Err(Fatal {});
        }
        image[loc] = (rva & 0xFF) as u8;
        image[loc + 1] = ((rva >> 8u32) & 0xFF) as u8;
        image[loc + 2] = ((rva >> 16u32) & 0xFF) as u8;
        image[loc + 3] = ((rva >> 24u32) & 0xFF) as u8;
        if w == 8 {
            image[loc + 4] = 0;
            image[loc + 5] = 0;
            image[loc + 6] = 0;
            image[loc + 7] = 0;
        }
        Ok(())
    }
}

} // verus!
