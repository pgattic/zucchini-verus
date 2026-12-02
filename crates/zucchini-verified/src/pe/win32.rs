//! Verified port of `disassembler_win32.{h,cc}` (x86 and x64): `Parse`,
//! lazily parsed reloc / abs32 / rel32 locations, reference readers over
//! `[lo, hi)` and stateful writers. T1: total, no panic, no overflow,
//! terminating, in bounds. Behaviour is identical to the unverified port
//! (`crates/zucchini/src/disasm/win32.rs`), checked by differential tests.
//!
//! Quirks preserved from C++: `Parse` shrinks the disassembler's image to the
//! end of the last section; the optional header must be fully present
//! regardless of `size_of_optional_header`; rel32 reader ranges filter by
//! location start only.

use vstd::prelude::*;
use vstd::slice::{slice_subrange, slice_to_vec};

use super::abs32_utils::{
    remove_overlapping_abs32_locations, remove_untranslatable_abs32, Abs32ReaderWin32,
    Abs32RvaExtractorWin32, Abs32WriterWin32, AbsoluteAddress, Bitness,
};
use super::address_translator::{
    range_is_bounded, AddressTranslator, TranslatorStatus, Unit, INVALID_OFFSET,
};
use super::rel32_finder::{Abs32GapFinder, Rel32FinderIntel};
use super::rel32_utils::{Rel32ReaderX86, Rel32WriterX86};
use super::reloc_win32::{
    find_reloc_blocks, Region, RelocReaderWin32, RelocRvaReaderWin32, RelocWriterWin32,
};
use super::type_win_pe::{parse_pe_headers, read_sections, ImageSectionHeader, read_win32_header};
use super::Fatal;
use crate::disasm_model::Reference;
use crate::sort::sort_u32;

verus! {

/// `DisassemblerWin32::ReferenceType`.
pub const TYPE_RELOC: u8 = 0;
pub const TYPE_ABS32: u8 = 1;
pub const TYPE_REL32: u8 = 2;

/// `ReferenceTypeTraits` (width and the two tags).
#[derive(Clone, Copy)]
pub struct RefGroup {
    pub width: u32,
    pub type_tag: u8,
    pub pool_tag: u8,
}

/// `DisassemblerWin32<...>::QuickDetect`.
pub fn quick_detect_win32(image: &[u8]) -> (r: bool) {
    read_win32_header(image).is_some()
}

/// A `ReferenceWriter` (stateful, like the C++ object). `put_next` reports
/// `Err` where C++ would abort (out-of-bounds writes).
pub enum ReferenceWriter {
    /// `EmptyReferenceWriter`.
    Empty,
    Reloc(RelocWriterWin32),
    Abs32(Abs32WriterWin32),
    Rel32(Rel32WriterX86),
}

impl ReferenceWriter {
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> (res: Result<(), Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
    {
        match self {
            ReferenceWriter::Empty => Ok(()),
            ReferenceWriter::Reloc(w) => w.put_next(image, r),
            ReferenceWriter::Abs32(w) => {
                w.put_next(image, r);
                Ok(())
            },
            ReferenceWriter::Rel32(w) => w.put_next(image, r),
        }
    }
}

/// `DisassemblerWin32<Win32X86Traits>` (`x64 == false`) or
/// `<Win32X64Traits>` (`x64 == true`).
pub struct DisassemblerWin32 {
    pub x64: bool,
    /// Image contents claimed by sections (C++ shrinks `image_`).
    pub image: Vec<u8>,
    pub sections: Vec<ImageSectionHeader>,
    pub image_base: u64,
    /// `{virtual_address, size}` of the base relocation data directory.
    pub reloc_dir_rva: u32,
    pub reloc_dir_size: u32,
    pub translator: AddressTranslator,
    pub reloc_region: Option<Region>,
    pub reloc_block_offsets: Vec<u32>,
    pub abs32_locations: Vec<u32>,
    pub rel32_locations: Vec<u32>,
    pub has_parsed_relocs: bool,
    pub has_parsed_abs32: bool,
    pub has_parsed_rel32: bool,
}

impl DisassemblerWin32 {
    /// `Disassembler::Make<DisassemblerWin32<...>>`: `None` if `image` is not a
    /// well-formed PE of the requested bitness.
    pub fn parse(image: &[u8], x64: bool) -> (r: Option<Self>)
        ensures
            r matches Some(d) ==> d.image.len() <= image.len() && d.x64 == x64,
    {
        let h = match parse_pe_headers(image, x64) {
            Some(h) => h,
            None => {
                return None;
            },
        };
        let sections = match read_sections(image, h.sections_begin, h.number_of_sections) {
            Some(s) => s,
            None => {
                return None;
            },
        };
        // Exclusive upper bound of all offsets used in the image; updated as
        // sections are visited. Starts after the optional header.
        let mut offset_bound: u64 = h.sections_begin as u64;
        let n = sections.len();
        let mut units: Vec<Unit> = Vec::with_capacity(n);
        let mut has_text_section = false;
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == sections.len(),
                units.len() == i,
            decreases n - i,
        {
            let s = sections[i];
            // Strict checks on section bounds.
            let raw = Region {
                offset: s.file_offset_of_raw_data as usize,
                size: s.size_of_raw_data as usize,
            };
            if !raw.fits_in(image.len()) {
                return None;
            }
            if !range_is_bounded(s.virtual_address, s.virtual_size, h.rva_bound) {
                return None;
            }
            // (C++ only warns about unsorted RVAs.)
            units.push(
                Unit {
                    offset_begin: s.file_offset_of_raw_data,
                    offset_size: s.size_of_raw_data,
                    rva_begin: s.virtual_address,
                    rva_size: s.virtual_size,
                },
            );
            let end_offset = s.file_offset_of_raw_data.wrapping_add(s.size_of_raw_data) as u64;
            if end_offset > offset_bound {
                offset_bound = end_offset;
            }
            if s.is_code_section() {
                has_text_section = true;
            }
            i += 1;
        }
        if offset_bound > image.len() as u64 {
            return None;
        }
        if !has_text_section {
            return None;
        }
        // Any inconsistency (e.g., 2 offsets for the same RVA) invalidates the PE.
        let mut translator = AddressTranslator::new();
        match translator.initialize(units) {
            TranslatorStatus::Success => {},
            _ => {
                return None;
            },
        }
        // Keep only contents claimed by sections.
        let nb = offset_bound as usize;
        let kept = slice_to_vec(slice_subrange(image, 0, nb));
        Some(
            DisassemblerWin32 {
                x64,
                image: kept,
                sections,
                image_base: h.image_base,
                reloc_dir_rva: h.reloc_dir_rva,
                reloc_dir_size: h.reloc_dir_size,
                translator,
                reloc_region: None,
                reloc_block_offsets: Vec::new(),
                abs32_locations: Vec::new(),
                rel32_locations: Vec::new(),
                has_parsed_relocs: false,
                has_parsed_abs32: false,
                has_parsed_rel32: false,
            },
        )
    }

    /// `size()`: the (possibly shrunk) image size.
    pub fn size(&self) -> (r: usize) {
        self.image.len()
    }

    /// `num_equivalence_iterations_ = 2` for reloc -> abs32.
    pub fn num_equivalence_iterations(&self) -> (r: i32) {
        2
    }

    pub fn bitness(&self) -> (r: Bitness) {
        if self.x64 {
            Bitness::Bit64
        } else {
            Bitness::Bit32
        }
    }

    pub fn va_width(&self) -> (r: u32)
        ensures
            r == 4 || r == 8,
    {
        self.bitness().width()
    }

    pub fn reloc_type(&self) -> (r: u16) {
        if self.x64 {
            10
        } else {
            3
        }
    }

    /// `MakeReferenceGroups`: reloc, abs32, rel32 in this order.
    pub fn reference_groups(&self) -> (r: Vec<RefGroup>)
        ensures
            r.len() == 3,
    {
        let mut v: Vec<RefGroup> = Vec::with_capacity(3);
        v.push(RefGroup { width: 2, type_tag: TYPE_RELOC, pool_tag: TYPE_RELOC });
        v.push(RefGroup { width: self.va_width(), type_tag: TYPE_ABS32, pool_tag: TYPE_ABS32 });
        v.push(RefGroup { width: 4, type_tag: TYPE_REL32, pool_tag: TYPE_REL32 });
        v
    }

    /// `ParseAndStoreRelocBlocks`: non-fatal; returns whether relocs exist.
    fn parse_and_store_reloc_blocks(&mut self) -> (r: bool) {
        if self.has_parsed_relocs {
            return self.reloc_region.is_some();
        }
        self.has_parsed_relocs = true;
        let relocs_offset = self.translator.rva_to_offset(self.reloc_dir_rva);
        let temp = Region { offset: relocs_offset as usize, size: self.reloc_dir_size as usize };
        // Reject bogus relocs. It's possible to have no reloc.
        if relocs_offset == INVALID_OFFSET || !temp.fits_in(self.image.len()) {
            return false;
        }
        // Precompute offsets of all reloc blocks.
        if !find_reloc_blocks(self.image.as_slice(), temp, &mut self.reloc_block_offsets) {
            return false;
        }
        self.reloc_region = Some(temp);
        true
    }

    /// `ParseAndStoreAbs32`.
    fn parse_and_store_abs32(&mut self) {
        if self.has_parsed_abs32 {
            return ;
        }
        self.has_parsed_abs32 = true;
        // Read reloc targets as preliminary abs32 locations.
        let size = self.image.len() as u32;
        let mut locations: Vec<u32> = Vec::new();
        match self.read_relocs(0, size) {
            Ok(refs) => {
                let mut i: usize = 0;
                while i < refs.len()
                    invariant
                        i <= refs.len(),
                    decreases refs.len() - i,
                {
                    locations.push(refs[i].target);
                    i += 1;
                }
            },
            Err(_) => {},
        }
        sort_u32(&mut locations);
        // Abs32 references must have targets translatable to offsets.
        match AbsoluteAddress::new(self.bitness(), self.image_base) {
            Ok(addr) => {
                let _ = remove_untranslatable_abs32(
                    self.image.as_slice(),
                    addr,
                    &self.translator,
                    &mut locations,
                );
            },
            Err(_) => {},
        }
        // Abs32 reference bodies must not overlap.
        let width = self.va_width();
        let _ = remove_overlapping_abs32_locations(width, &mut locations);
        self.abs32_locations = locations;
    }

    /// `ParseAndStoreRel32`.
    fn parse_and_store_rel32(&mut self) {
        if self.has_parsed_rel32 {
            return ;
        }
        self.has_parsed_rel32 = true;
        self.parse_and_store_abs32();
        let mut out: Vec<u32> = Vec::new();
        let width = self.va_width() as usize;
        let n = self.sections.len();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == self.sections.len(),
                width == 4 || width == 8,
            decreases n - i,
        {
            let section = self.sections[i];
            i += 1;
            if !section.is_code_section() {
                continue ;
            }
            let start_rva = section.virtual_address;
            let end_rva = start_rva.wrapping_add(section.virtual_size);
            // |virtual_size < size_of_raw_data| is possible; do not disassemble
            // beyond |virtual_size| so rel32 location RVAs stay translatable.
            let size_to_use = if section.virtual_size < section.size_of_raw_data {
                section.virtual_size
            } else {
                section.size_of_raw_data
            } as usize;
            let begin = section.file_offset_of_raw_data as usize;
            let end = begin + size_to_use;
            if end > self.image.len() {
                continue ;
            }
            let image = self.image.as_slice();
            let mut gap_finder = Abs32GapFinder::new(
                begin,
                end,
                self.abs32_locations.as_slice(),
                width,
            );
            let mut rel_finder = Rel32FinderIntel::new(self.x64);
            // Iterate over gaps between abs32 references, to avoid collision.
            loop
                invariant
                    gap_finder.wf(),
                    rel_finder.wf(),
                    width == 4 || width == 8,
                decreases gap_finder.measure(),
            {
                if !gap_finder.find_next() {
                    break ;
                }
                rel_finder.set_region(gap_finder.gap_lo, gap_finder.gap_hi);
                // Heuristically detect rel32 references, store if valid.
                loop
                    invariant
                        rel_finder.wf(),
                    decreases rel_finder.region_end - rel_finder.region_begin,
                {
                    if !rel_finder.find_next(image, &self.translator) {
                        break ;
                    }
                    let rel32 = rel_finder.rel32;
                    if self.translator.is_rva_valid(rel32.target_rva)
                        && (rel32.can_point_outside_section || (start_rva <= rel32.target_rva
                        && rel32.target_rva < end_rva)) {
                        rel_finder.accept();
                        out.push(rel32.location);
                    }
                }
            }
        }
        // |sections| are usually sorted by offset, but there's no guarantee.
        sort_u32(&mut out);
        self.rel32_locations = out;
    }

    /// `MakeReadRelocs` + draining the reader. `Err` where C++ would abort.
    fn read_relocs(&mut self, lo: u32, hi: u32) -> (r: Result<Vec<Reference>, Fatal>) {
        if !self.parse_and_store_reloc_blocks() {
            return Ok(Vec::new());
        }
        let region = match self.reloc_region {
            Some(r) => r,
            None => {
                return Err(Fatal {});
            },
        };
        let rva_reader = match RelocRvaReaderWin32::new(
            self.image.as_slice(),
            region,
            self.reloc_block_offsets.as_slice(),
            lo,
            hi,
        ) {
            Ok(r) => r,
            Err(e) => {
                return Err(e);
            },
        };
        let width = self.va_width() as usize;
        if self.image.len() < width {
            return Err(Fatal {});
        }
        let ob = self.image.len() - width + 1;
        if ob > 0xFFFF_FFFF {
            return Err(Fatal {});
        }
        let mut reader = RelocReaderWin32::new(rva_reader, self.reloc_type(), ob as u32, &self.translator);
        let mut v: Vec<Reference> = Vec::new();
        loop
            invariant
                reader.wf(),
            decreases reader.reloc_rva_reader.image.len() - reader.reloc_rva_reader.cur,
        {
            match reader.get_next() {
                None => {
                    break ;
                },
                Some(r) => {
                    v.push(r);
                },
            }
        }
        Ok(v)
    }

    fn read_abs32(&mut self, lo: u32, hi: u32) -> (r: Result<Vec<Reference>, Fatal>) {
        self.parse_and_store_abs32();
        let addr = match AbsoluteAddress::new(self.bitness(), self.image_base) {
            Ok(a) => a,
            Err(e) => {
                return Err(e);
            },
        };
        let extractor = match Abs32RvaExtractorWin32::new(
            self.image.as_slice(),
            addr,
            self.abs32_locations.as_slice(),
            lo,
            hi,
        ) {
            Ok(e) => e,
            Err(e) => {
                return Err(e);
            },
        };
        let mut reader = Abs32ReaderWin32::new(extractor, &self.translator);
        let mut v: Vec<Reference> = Vec::new();
        loop
            invariant
                reader.wf(),
            decreases reader.extractor.locations.len() - reader.extractor.cur,
        {
            match reader.get_next() {
                None => {
                    break ;
                },
                Some(r) => {
                    v.push(r);
                },
            }
        }
        Ok(v)
    }

    fn read_rel32(&mut self, lo: u32, hi: u32) -> (r: Result<Vec<Reference>, Fatal>) {
        self.parse_and_store_rel32();
        let mut reader = Rel32ReaderX86::new(
            self.image.as_slice(),
            lo,
            hi,
            self.rel32_locations.as_slice(),
            &self.translator,
        );
        let mut v: Vec<Reference> = Vec::new();
        loop
            invariant
                reader.wf(),
            decreases reader.locations.len() - reader.current,
        {
            match reader.get_next() {
                None => {
                    break ;
                },
                Some(r) => {
                    v.push(r);
                },
            }
        }
        Ok(v)
    }

    /// All references of `type_tag` as read by the C++ reader over `[lo, hi)`.
    /// `Err` where C++ would abort (`CHECK`); unknown tags yield no references.
    pub fn try_read_references(&mut self, type_tag: u8, lo: u32, hi: u32) -> (r: Result<
        Vec<Reference>,
        Fatal,
    >) {
        if lo > hi {
            return Err(Fatal {});
        }
        if type_tag == TYPE_RELOC {
            self.read_relocs(lo, hi)
        } else if type_tag == TYPE_ABS32 {
            self.read_abs32(lo, hi)
        } else if type_tag == TYPE_REL32 {
            self.read_rel32(lo, hi)
        } else {
            Ok(Vec::new())
        }
    }

    /// `MakeWrite*`. Reloc blocks (the only lazily parsed state a writer needs)
    /// are parsed from this disassembler's snapshot of the image, which equals
    /// the live image at the time the first writer is made (as in `apply`).
    pub fn make_writer(&mut self, type_tag: u8) -> (r: ReferenceWriter) {
        if type_tag == TYPE_RELOC {
            if !self.parse_and_store_reloc_blocks() {
                return ReferenceWriter::Empty;
            }
            ReferenceWriter::Reloc(
                RelocWriterWin32::new(
                    self.reloc_type(),
                    slice_to_vec(self.reloc_block_offsets.as_slice()),
                    self.translator.clone_translator(),
                ),
            )
        } else if type_tag == TYPE_ABS32 {
            match AbsoluteAddress::new(self.bitness(), self.image_base) {
                Ok(addr) => ReferenceWriter::Abs32(
                    Abs32WriterWin32::new(addr, self.translator.clone_translator()),
                ),
                Err(_) => ReferenceWriter::Empty,
            }
        } else if type_tag == TYPE_REL32 {
            ReferenceWriter::Rel32(Rel32WriterX86::new(self.translator.clone_translator()))
        } else {
            ReferenceWriter::Empty
        }
    }

    /// Inspection helper (`abs32_locations()` after the lazy parse).
    pub fn abs32_locations(&mut self) -> (r: &Vec<u32>) {
        self.parse_and_store_abs32();
        &self.abs32_locations
    }

    /// Inspection helper (`rel32_locations()` after the lazy parse).
    pub fn rel32_locations(&mut self) -> (r: &Vec<u32>) {
        self.parse_and_store_rel32();
        &self.rel32_locations
    }
}

/// What `element_detection.cc`'s `MakeDisassemblerWithoutFallback` does for the
/// Win32 types: tries x86 then x64 (each guarded by `QuickDetect`), and returns
/// `(x64, size())` of the first disassembler that parses and whose size is at
/// least `min_program_size` (`kMinProgramSize`).
pub fn detect_win32(image: &[u8], min_program_size: usize) -> (r: Option<(bool, usize)>) {
    if quick_detect_win32(image) {
        if let Some(d) = DisassemblerWin32::parse(image, false) {
            if d.size() >= min_program_size {
                return Some((false, d.size()));
            }
        }
    }
    if quick_detect_win32(image) {
        if let Some(d) = DisassemblerWin32::parse(image, true) {
            if d.size() >= min_program_size {
                return Some((true, d.size()));
            }
        }
    }
    None
}

} // verus!
