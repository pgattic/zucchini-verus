//! Port of `disassembler_win32.{h,cc}`: the Windows PE (x86 and x64)
//! disassembler. One struct implements both `Win32X86Traits` and
//! `Win32X64Traits`; the differences are carried as fields.
//!
//! The C++ class lazily parses reloc blocks, abs32 and rel32 locations on the
//! first reader request, and the readers/writers are stateful iterators over
//! them. Here readers return `Vec<Reference>` (identical sequences) and writers
//! are owned [`ReferenceWriter`] values that receive the image on each call.
//!
//! Quirks preserved from C++ (see `docs/PHASE3.md`): `Parse` shrinks the
//! disassembler's image to the end of the last section (apply then rejects
//! files with trailing data because `size() != image.len()`); the optional
//! header must be fully present (0xE0 / 0xF0 bytes) regardless of
//! `size_of_optional_header`, and sections are read right after that struct;
//! rel32 reader ranges filter by location start only.

use crate::status::{Error, Status};
use crate::types::{
    range_is_bounded, BufferRegion, ExecutableType, Offset, PoolTag, Reference, TypeTag,
    INVALID_OFFSET,
};

use super::abs32_utils::{
    remove_overlapping_abs32_locations, remove_untranslatable_abs32, Abs32ReaderWin32,
    Abs32RvaExtractorWin32, Abs32WriterWin32, AbsoluteAddress, Bitness,
};
use super::address_translator::{AddressTranslator, TranslatorStatus, Unit, RVA_BOUND};
use super::rel32_finder::{Abs32GapFinder, Rel32Finder};
use super::rel32_utils::{Rel32ReaderX86, Rel32WriterX86};
use super::arm_utils::{AddrTraitsA24, AddrTraitsImmd14, AddrTraitsImmd19, AddrTraitsImmd26, AddrTraitsT11, AddrTraitsT20, AddrTraitsT24, AddrTraitsT8};
use super::rel32_utils_arm::Rel32WriterArm;
use super::reloc_win32::{
    find_reloc_blocks, RelocReaderWin32, RelocRvaReaderWin32, RelocWriterWin32,
};
use super::type_win_pe::*;
use super::ReferenceTypeTraits;

/// `DisassemblerWin32::ReferenceType`.
pub const TYPE_RELOC: u8 = 0;
pub const TYPE_ABS32: u8 = 1;
pub const TYPE_REL32: u8 = 2;

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// Decides whether `image` points to a Win32 PE file (`ReadWin32Header`).
/// On success returns the offset just after the `PE\0\0` magic.
fn read_win32_header(image: &[u8]) -> Option<usize> {
    // Check "MZ" magic of the DOS header.
    if image.len() < 2 || image[0] != b'M' || image[1] != b'Z' {
        return None;
    }
    if image.len() < DOS_HEADER_SIZE {
        return None;
    }
    let e_lfanew = read_u32(image, E_LFANEW_OFFSET)?;
    // Reject on misalignment or overlap with the DOS header.
    if (e_lfanew & 7) != 0 || (e_lfanew as usize) < DOS_HEADER_SIZE {
        return None;
    }
    // Check the 'PE\0\0' magic of the PE header.
    let pe = e_lfanew as usize;
    let magic = image.get(pe..pe.checked_add(4)?)?;
    if magic != b"PE\0\0" {
        return None;
    }
    Some(pe + 4)
}

/// `DisassemblerWin32<...>::QuickDetect`: quick checks to determine whether
/// `image` *may* point to the start of a PE executable. Identical for x86 and
/// x64.
#[doc(hidden)]
pub fn quick_detect_win32_unverified(image: &[u8]) -> bool {
    read_win32_header(image).is_some()
}

/// What `element_detection.cc`'s `MakeDisassemblerWithoutFallback` does for the
/// Win32 types: tries x86 then x64 (each guarded by `QuickDetect`), and returns
/// the type and `size()` of the first disassembler that parses and whose size
/// is at least `min_program_size` (`kMinProgramSize`).
#[doc(hidden)]
pub fn detect_win32_unverified(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    for exe_type in [ExecutableType::Win32X86, ExecutableType::Win32X64] {
        if quick_detect_win32_unverified(image)
            && let Some(d) = UnverifiedWin32::parse(image, exe_type)
            && d.size() >= min_program_size
        {
            return Some((exe_type, d.size()));
        }
    }
    None
}

/// The verified Win32 writer (`zucchini_verified::pe::win32::ReferenceWriter`).
pub struct VerifiedWriter(pub zucchini_verified::pe::win32::ReferenceWriter);

impl core::fmt::Debug for VerifiedWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifiedWriter")
    }
}

/// A `ReferenceWriter` (stateful, like the C++ object). `put_next` reports
/// `Err` where C++ would abort (out-of-bounds writes).
#[derive(Debug)]
pub enum ReferenceWriter {
    /// `EmptyReferenceWriter`.
    Empty,
    Reloc(RelocWriterWin32),
    Abs32(Abs32WriterWin32),
    Rel32(Rel32WriterX86),
    /// Writer of the verified Win32 disassembler (the one used by `Disassembler`).
    Win32(VerifiedWriter),
    /// Writer of the verified ELF Intel disassemblers (Phase 7a).
    ElfVerified(super::elf_verified::VerifiedElfWriter),
    /// ELF `RelocWriterElf` (unverified ARM base).
    ElfReloc(super::reloc_elf::RelocWriterElf),
    ArmA24(Rel32WriterArm<AddrTraitsA24>),
    ArmT8(Rel32WriterArm<AddrTraitsT8>),
    ArmT11(Rel32WriterArm<AddrTraitsT11>),
    ArmT20(Rel32WriterArm<AddrTraitsT20>),
    ArmT24(Rel32WriterArm<AddrTraitsT24>),
    ArmImmd14(Rel32WriterArm<AddrTraitsImmd14>),
    ArmImmd19(Rel32WriterArm<AddrTraitsImmd19>),
    ArmImmd26(Rel32WriterArm<AddrTraitsImmd26>),
    /// DEX writers (stage 10c).
    Dex(super::dex::DexWriter),
    /// Writer of the verified DEX disassembler (the one used by `Disassembler`).
    DexVerified(super::dex_verified::VerifiedDexWriter),
    /// ZTF writers (stage 10b).
    Ztf(super::ztf::ZtfWriter),
    /// Writer of the verified ZTF disassembler (the one used by `Disassembler`).
    ZtfVerified(super::ztf_verified::VerifiedZtfWriter),
}

impl ReferenceWriter {
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        match self {
            ReferenceWriter::Empty => Ok(()),
            ReferenceWriter::Reloc(w) => w.put_next(image, r),
            ReferenceWriter::Abs32(w) => {
                w.put_next(image, r);
                Ok(())
            }
            ReferenceWriter::Rel32(w) => w.put_next(image, r),
            ReferenceWriter::Win32(w) => w.0.put_next(image, r).map_err(|_| fatal("verified win32 writer: fatal")),
            ReferenceWriter::ElfReloc(w) => w.put_next(image, r),
            ReferenceWriter::ElfVerified(w) => w.0.put_next(image, r).map_err(|_| fatal("verified elf writer: fatal")),
            ReferenceWriter::ArmA24(w) => w.put_next(image, r),
            ReferenceWriter::ArmT8(w) => w.put_next(image, r),
            ReferenceWriter::ArmT11(w) => w.put_next(image, r),
            ReferenceWriter::ArmT20(w) => w.put_next(image, r),
            ReferenceWriter::ArmT24(w) => w.put_next(image, r),
            ReferenceWriter::ArmImmd14(w) => w.put_next(image, r),
            ReferenceWriter::ArmImmd19(w) => w.put_next(image, r),
            ReferenceWriter::ArmImmd26(w) => w.put_next(image, r),
            ReferenceWriter::Dex(w) => w.put_next(image, r),
            ReferenceWriter::DexVerified(w) => w.put_next(image, r),
            ReferenceWriter::Ztf(w) => w.put_next(image, r),
            ReferenceWriter::ZtfVerified(w) => w.put_next(image, r),
        }
    }
}

/// The unverified port of `DisassemblerWin32`: kept only as the differential
/// reference for the verified implementation (`zucchini_verified::pe::win32`).
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct UnverifiedWin32 {
    exe_type: ExecutableType,
    x64: bool,
    /// Image contents claimed by sections (C++ shrinks `image_`).
    image: Vec<u8>,
    sections: Vec<ImageSectionHeader>,
    image_base: u64,
    /// `{virtual_address, size}` of the base relocation data directory.
    base_relocation_table: (u32, u32),
    translator: AddressTranslator,
    reloc_region: Option<BufferRegion>,
    reloc_block_offsets: Vec<Offset>,
    abs32_locations: Vec<Offset>,
    rel32_locations: Vec<Offset>,
    has_parsed_relocs: bool,
    has_parsed_abs32: bool,
    has_parsed_rel32: bool,
}

impl UnverifiedWin32 {
    /// `Disassembler::Make<DisassemblerWin32<...>>`: `None` if `image` is not a
    /// well-formed PE of `exe_type` (`Win32X86` or `Win32X64`).
    pub fn parse(image: &[u8], exe_type: ExecutableType) -> Option<Self> {
        let x64 = match exe_type {
            ExecutableType::Win32X86 => false,
            ExecutableType::Win32X64 => true,
            _ => return None,
        };
        let (magic_expected, data_dir_base, opt_size, num_dirs_off, image_base_off) = if x64 {
            (0x20Bu16, DATA_DIR_BASE_64, OPTIONAL_HEADER_64_SIZE, 0x6C, 0x18)
        } else {
            (0x10Bu16, DATA_DIR_BASE_32, OPTIONAL_HEADER_32_SIZE, 0x5C, 0x1C)
        };

        let coff = read_win32_header(image)?;
        // ImageFileHeader.
        if image.len() < coff.checked_add(FILE_HEADER_SIZE)? {
            return None;
        }
        let number_of_sections = read_u16(image, coff + 2)? as usize;
        let size_of_optional_header = read_u16(image, coff + 16)? as usize;
        if size_of_optional_header < data_dir_base {
            return None;
        }
        // The full optional header struct must be readable.
        let opt = coff + FILE_HEADER_SIZE;
        if image.len() < opt.checked_add(opt_size)? {
            return None;
        }
        if read_u16(image, opt)? != magic_expected {
            return None;
        }
        // Check |number_of_rva_and_sizes|.
        let data_dir_size = size_of_optional_header - data_dir_base;
        let num_data_dir = data_dir_size / IMAGE_DATA_DIRECTORY_SIZE;
        if num_data_dir != read_u32(image, opt + num_dirs_off)? as usize
            || num_data_dir * IMAGE_DATA_DIRECTORY_SIZE != data_dir_size
            || num_data_dir > IMAGE_NUMBER_OF_DIRECTORY_ENTRIES
        {
            return None;
        }
        if num_data_dir <= INDEX_OF_BASE_RELOCATION_TABLE {
            return None;
        }
        let reloc_dir = opt + data_dir_base + INDEX_OF_BASE_RELOCATION_TABLE * IMAGE_DATA_DIRECTORY_SIZE;
        let base_relocation_table = (read_u32(image, reloc_dir)?, read_u32(image, reloc_dir + 4)?);

        let image_base = if x64 {
            read_u64(image, opt + image_base_off)?
        } else {
            read_u32(image, opt + image_base_off)? as u64
        };

        // |size_of_image| is the size in memory, not on disk.
        let rva_bound = read_u32(image, opt + 0x38)?;
        if rva_bound >= RVA_BOUND {
            return None;
        }

        // Exclusive upper bound of all offsets used in the image; updated as
        // sections are visited. Starts after the optional header.
        let sections_begin = opt + opt_size;
        let mut offset_bound: u64 = sections_begin as u64;

        // Extract |sections|.
        let remaining = image.len() - sections_begin.min(image.len());
        if sections_begin > image.len()
            || remaining / SECTION_HEADER_SIZE < number_of_sections
            || number_of_sections == 0
        {
            return None;
        }
        let mut sections = Vec::with_capacity(number_of_sections);
        let mut i = 0;
        while i < number_of_sections {
            sections.push(ImageSectionHeader::parse(image, sections_begin + i * SECTION_HEADER_SIZE)?);
            i += 1;
        }

        let mut units = Vec::with_capacity(sections.len());
        let mut has_text_section = false;
        for section in &sections {
            // Strict checks on section bounds.
            let raw = BufferRegion {
                offset: section.file_offset_of_raw_data as usize,
                size: section.size_of_raw_data as usize,
            };
            if !raw.fits_in(image.len()) {
                return None;
            }
            if !range_is_bounded(section.virtual_address, section.virtual_size, rva_bound as usize) {
                return None;
            }
            // (C++ only warns about unsorted RVAs.)
            units.push(Unit {
                offset_begin: section.file_offset_of_raw_data,
                offset_size: section.size_of_raw_data,
                rva_begin: section.virtual_address,
                rva_size: section.virtual_size,
            });
            let end_offset =
                section.file_offset_of_raw_data.wrapping_add(section.size_of_raw_data) as u64;
            offset_bound = offset_bound.max(end_offset);
            if section.is_code_section() {
                has_text_section = true;
            }
        }
        if offset_bound > image.len() as u64 {
            return None;
        }
        if !has_text_section {
            return None;
        }

        // Any inconsistency (e.g., 2 offsets for the same RVA) invalidates the PE.
        let mut translator = AddressTranslator::new();
        if translator.initialize(units) != TranslatorStatus::Success {
            return None;
        }

        // Keep only contents claimed by sections.
        let image = image[..offset_bound as usize].to_vec();
        Some(UnverifiedWin32 {
            exe_type,
            x64,
            image,
            sections,
            image_base,
            base_relocation_table,
            translator,
            reloc_region: None,
            reloc_block_offsets: Vec::new(),
            abs32_locations: Vec::new(),
            rel32_locations: Vec::new(),
            has_parsed_relocs: false,
            has_parsed_abs32: false,
            has_parsed_rel32: false,
        })
    }

    pub fn exe_type(&self) -> ExecutableType {
        self.exe_type
    }

    /// `size()`: the (possibly shrunk) image size.
    pub fn size(&self) -> usize {
        self.image.len()
    }

    /// `num_equivalence_iterations_ = 2` for reloc -> abs32.
    pub fn num_equivalence_iterations(&self) -> i32 {
        2
    }

    fn bitness(&self) -> Bitness {
        if self.x64 { Bitness::Bit64 } else { Bitness::Bit32 }
    }

    fn va_width(&self) -> u32 {
        self.bitness().width()
    }

    fn reloc_type(&self) -> u16 {
        if self.x64 { 10 } else { 3 }
    }

    /// `MakeReferenceGroups`: reloc, abs32, rel32 in this order.
    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        vec![
            ReferenceTypeTraits { width: 2, type_tag: TypeTag(TYPE_RELOC), pool_tag: PoolTag(TYPE_RELOC) },
            ReferenceTypeTraits {
                width: self.va_width(),
                type_tag: TypeTag(TYPE_ABS32),
                pool_tag: PoolTag(TYPE_ABS32),
            },
            ReferenceTypeTraits { width: 4, type_tag: TypeTag(TYPE_REL32), pool_tag: PoolTag(TYPE_REL32) },
        ]
    }

    /// `ParseAndStoreRelocBlocks`: non-fatal; returns whether relocs exist.
    fn parse_and_store_reloc_blocks(&mut self) -> bool {
        if self.has_parsed_relocs {
            return self.reloc_region.is_some();
        }
        self.has_parsed_relocs = true;

        let relocs_offset = self.translator.rva_to_offset(self.base_relocation_table.0);
        let relocs_size = self.base_relocation_table.1 as usize;
        let temp = BufferRegion { offset: relocs_offset as usize, size: relocs_size };

        // Reject bogus relocs. It's possible to have no reloc.
        if relocs_offset == INVALID_OFFSET || !temp.fits_in(self.image.len()) {
            return false;
        }
        // Precompute offsets of all reloc blocks.
        if !find_reloc_blocks(&self.image, temp, &mut self.reloc_block_offsets) {
            return false;
        }
        self.reloc_region = Some(temp);
        true
    }

    /// `ParseAndStoreAbs32`.
    fn parse_and_store_abs32(&mut self) {
        if self.has_parsed_abs32 {
            return;
        }
        self.has_parsed_abs32 = true;

        // Read reloc targets as preliminary abs32 locations.
        let size = self.image.len() as Offset;
        let mut locations: Vec<Offset> = match self.read_relocs(0, size) {
            Ok(refs) => refs.iter().map(|r| r.target).collect(),
            Err(_) => Vec::new(),
        };
        locations.sort_unstable();

        // Abs32 references must have targets translatable to offsets.
        if let Ok(addr) = AbsoluteAddress::new(self.bitness(), self.image_base) {
            let _ = remove_untranslatable_abs32(&self.image, addr, &self.translator, &mut locations);
        }
        // Abs32 reference bodies must not overlap.
        remove_overlapping_abs32_locations(self.va_width(), &mut locations);
        self.abs32_locations = locations;
    }

    /// `ParseAndStoreRel32`.
    fn parse_and_store_rel32(&mut self) {
        if self.has_parsed_rel32 {
            return;
        }
        self.has_parsed_rel32 = true;
        self.parse_and_store_abs32();

        let mut out: Vec<Offset> = Vec::new();
        for section in &self.sections {
            if !section.is_code_section() {
                continue;
            }
            let start_rva = section.virtual_address;
            let end_rva = start_rva.wrapping_add(section.virtual_size);

            // |virtual_size < size_of_raw_data| is possible; do not disassemble
            // beyond |virtual_size| so rel32 location RVAs stay translatable.
            let size_to_use = section.virtual_size.min(section.size_of_raw_data) as usize;
            let begin = section.file_offset_of_raw_data as usize;
            let end = match begin.checked_add(size_to_use) {
                Some(e) if e <= self.image.len() => e,
                _ => continue,
            };
            let mut gap_finder =
                Abs32GapFinder::new((begin, end), &self.abs32_locations, self.va_width() as usize);
            let mut rel_finder = if self.x64 {
                Rel32Finder::new_x64(&self.image, &self.translator)
            } else {
                Rel32Finder::new_x86(&self.image, &self.translator)
            };
            // Iterate over gaps between abs32 references, to avoid collision.
            while gap_finder.find_next() {
                rel_finder.set_region(gap_finder.gap());
                // Heuristically detect rel32 references, store if valid.
                while rel_finder.find_next() {
                    let rel32 = rel_finder.rel32();
                    if self.translator.is_rva_valid(rel32.target_rva)
                        && (rel32.can_point_outside_section
                            || (start_rva <= rel32.target_rva && rel32.target_rva < end_rva))
                    {
                        rel_finder.accept();
                        out.push(rel32.location);
                    }
                }
            }
        }
        // |sections| are usually sorted by offset, but there's no guarantee.
        out.sort_unstable();
        self.rel32_locations = out;
    }

    /// `MakeReadRelocs` + draining the reader. `Err` where C++ would abort.
    fn read_relocs(&mut self, lo: Offset, hi: Offset) -> Result<Vec<Reference>, Error> {
        if !self.parse_and_store_reloc_blocks() {
            return Ok(Vec::new());
        }
        let region = self.reloc_region.ok_or(fatal("no reloc region"))?;
        let rva_reader =
            RelocRvaReaderWin32::new(&self.image, region, &self.reloc_block_offsets, lo, hi)?;
        let width = self.va_width() as usize;
        if self.image.len() < width {
            return Err(fatal("image smaller than abs32 width"));
        }
        let offset_bound = Offset::try_from(self.image.len() - width + 1)
            .map_err(|_| fatal("image too large"))?;
        let mut reader =
            RelocReaderWin32::new(rva_reader, self.reloc_type(), offset_bound, &self.translator);
        let mut v = Vec::new();
        while let Some(r) = reader.get_next() {
            v.push(r);
        }
        Ok(v)
    }

    fn read_abs32(&mut self, lo: Offset, hi: Offset) -> Result<Vec<Reference>, Error> {
        self.parse_and_store_abs32();
        let addr = AbsoluteAddress::new(self.bitness(), self.image_base)?;
        let extractor =
            Abs32RvaExtractorWin32::new(&self.image, addr, &self.abs32_locations, lo, hi)?;
        let mut reader = Abs32ReaderWin32::new(extractor, &self.translator);
        let mut v = Vec::new();
        while let Some(r) = reader.get_next() {
            v.push(r);
        }
        Ok(v)
    }

    fn read_rel32(&mut self, lo: Offset, hi: Offset) -> Result<Vec<Reference>, Error> {
        self.parse_and_store_rel32();
        let mut reader =
            Rel32ReaderX86::new(&self.image, lo, hi, &self.rel32_locations, &self.translator);
        let mut v = Vec::new();
        while let Some(r) = reader.get_next() {
            v.push(r);
        }
        Ok(v)
    }

    /// All references of `type_tag` as read by the C++ reader over `[lo, hi)`.
    /// `Err` where C++ would abort (`CHECK`); unknown tags yield no references.
    pub fn try_read_references(
        &mut self,
        type_tag: TypeTag,
        lo: Offset,
        hi: Offset,
    ) -> Result<Vec<Reference>, Error> {
        if lo > hi {
            return Err(fatal("reader: lo > hi"));
        }
        match type_tag.value() {
            TYPE_RELOC => self.read_relocs(lo, hi),
            TYPE_ABS32 => self.read_abs32(lo, hi),
            TYPE_REL32 => self.read_rel32(lo, hi),
            _ => Ok(Vec::new()),
        }
    }

    /// `MakeWrite*`. Reloc blocks (the only lazily parsed state a writer needs)
    /// are parsed from this disassembler's snapshot of the image, which equals
    /// the live image at the time the first writer is made (as in `apply`).
    pub fn make_writer(&mut self, type_tag: TypeTag) -> ReferenceWriter {
        match type_tag.value() {
            TYPE_RELOC => {
                if !self.parse_and_store_reloc_blocks() {
                    return ReferenceWriter::Empty;
                }
                ReferenceWriter::Reloc(RelocWriterWin32::new(
                    self.reloc_type(),
                    self.reloc_block_offsets.clone(),
                    self.translator.clone(),
                ))
            }
            TYPE_ABS32 => match AbsoluteAddress::new(self.bitness(), self.image_base) {
                Ok(addr) => ReferenceWriter::Abs32(Abs32WriterWin32::new(addr, self.translator.clone())),
                Err(_) => ReferenceWriter::Empty,
            },
            TYPE_REL32 => ReferenceWriter::Rel32(Rel32WriterX86::new(self.translator.clone())),
            _ => ReferenceWriter::Empty,
        }
    }

    /// Test/inspection helpers.
    pub fn translator(&self) -> &AddressTranslator {
        &self.translator
    }

    pub fn abs32_locations(&mut self) -> &[Offset] {
        self.parse_and_store_abs32();
        &self.abs32_locations
    }

    pub fn rel32_locations(&mut self) -> &[Offset] {
        self.parse_and_store_rel32();
        &self.rel32_locations
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a tiny PE with one code section. `x64` selects the layout.
    fn build_pe(x64: bool, code: &[u8], reloc: &[u8]) -> Vec<u8> {
        let opt_size = if x64 { OPTIONAL_HEADER_64_SIZE } else { OPTIONAL_HEADER_32_SIZE };
        let data_dir_base = if x64 { DATA_DIR_BASE_64 } else { DATA_DIR_BASE_32 };
        let mut img = vec![0u8; 0x40];
        img[0] = b'M';
        img[1] = b'Z';
        img[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        img.extend_from_slice(b"PE\0\0");
        // COFF header.
        let mut coff = vec![0u8; FILE_HEADER_SIZE];
        coff[2..4].copy_from_slice(&2u16.to_le_bytes()); // two sections
        coff[16..18].copy_from_slice(&(opt_size as u16).to_le_bytes());
        img.extend_from_slice(&coff);
        let mut opt = vec![0u8; opt_size];
        opt[0..2].copy_from_slice(&(if x64 { 0x20Bu16 } else { 0x10B }).to_le_bytes());
        if x64 {
            opt[0x18..0x20].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        } else {
            opt[0x1C..0x20].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        }
        opt[0x38..0x3C].copy_from_slice(&0x4000u32.to_le_bytes());
        let ndirs_off = if x64 { 0x6C } else { 0x5C };
        opt[ndirs_off..ndirs_off + 4].copy_from_slice(&16u32.to_le_bytes());
        let reloc_dir = data_dir_base + 5 * 8;
        opt[reloc_dir..reloc_dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        opt[reloc_dir + 4..reloc_dir + 8].copy_from_slice(&(reloc.len() as u32).to_le_bytes());
        img.extend_from_slice(&opt);
        let code_off = 0x200u32;
        let reloc_off = code_off + code.len() as u32;
        let section = |va: u32, vsize: u32, off: u32, size: u32, ch: u32| {
            let mut s = vec![0u8; SECTION_HEADER_SIZE];
            s[8..12].copy_from_slice(&vsize.to_le_bytes());
            s[12..16].copy_from_slice(&va.to_le_bytes());
            s[16..20].copy_from_slice(&size.to_le_bytes());
            s[20..24].copy_from_slice(&off.to_le_bytes());
            s[36..40].copy_from_slice(&ch.to_le_bytes());
            s
        };
        img.extend(section(0x1000, code.len() as u32, code_off, code.len() as u32, CODE_CHARACTERISTICS));
        img.extend(section(0x2000, reloc.len() as u32, reloc_off, reloc.len() as u32, IMAGE_SCN_MEM_READ));
        img.resize(code_off as usize, 0);
        img.extend_from_slice(code);
        img.extend_from_slice(reloc);
        img
    }

    #[test]
    fn parse_and_rel32_x86() {
        // call +0 at rva 0x1000: target = 0x1005.
        let code = [0xE8, 0, 0, 0, 0, 0x90, 0x90, 0x90];
        let reloc = [0u8; 0];
        let img = build_pe(false, &code, &reloc);
        assert!(quick_detect_win32_unverified(&img));
        let mut d = UnverifiedWin32::parse(&img, ExecutableType::Win32X86).unwrap();
        assert_eq!(d.size(), img.len());
        assert!(UnverifiedWin32::parse(&img, ExecutableType::Win32X64).is_none());
        assert_eq!(d.rel32_locations(), &[0x201]);
        let refs = d.try_read_references(TypeTag(TYPE_REL32), 0, img.len() as u32).unwrap();
        assert_eq!(refs, vec![Reference { location: 0x201, target: 0x205 }]);
        // Writer round trip.
        let mut copy = img.clone();
        let mut w = d.make_writer(TypeTag(TYPE_REL32));
        w.put_next(&mut copy, Reference { location: 0x201, target: 0x207 }).unwrap();
        assert_eq!(&copy[0x201..0x205], &[2, 0, 0, 0]);
        assert_eq!(detect_win32_unverified(&img, 1), Some((ExecutableType::Win32X86, img.len())));
        assert_eq!(detect_win32_unverified(&img, img.len() + 1), None);
    }

    #[test]
    fn parse_x64_and_reject_garbage() {
        let code = [0xFF, 0x15, 0, 0, 0, 0, 0x90, 0x90];
        let img = build_pe(true, &code, &[]);
        let mut d = UnverifiedWin32::parse(&img, ExecutableType::Win32X64).unwrap();
        assert_eq!(d.rel32_locations(), &[0x202]);
        assert!(UnverifiedWin32::parse(&img, ExecutableType::Win32X86).is_none());
        assert_eq!(d.num_equivalence_iterations(), 2);
        assert_eq!(d.reference_groups().len(), 3);
        assert_eq!(d.reference_groups()[1].width, 8);
        // Truncations never panic.
        for n in 0..img.len() {
            let _ = UnverifiedWin32::parse(&img[..n], ExecutableType::Win32X64);
            let _ = UnverifiedWin32::parse(&img[..n], ExecutableType::Win32X86);
        }
    }

    #[test]
    fn reloc_abs32() {
        // abs32 at code offset 0x201 holds 0x00401005 (rva 0x1005); a reloc entry
        // (type 3) in the .reloc section points at rva 0x1001.
        let code = [0x90, 0x05, 0x10, 0x40, 0x00, 0x90, 0x90, 0x90];
        let reloc = [0x00, 0x10, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x30, 0x00, 0x00];
        let mut img = build_pe(false, &code, &reloc);
        // The abs32 location is at offset 0x201 (rva 0x1001).
        let mut d = UnverifiedWin32::parse(&img, ExecutableType::Win32X86).unwrap();
        let relocs = d.try_read_references(TypeTag(TYPE_RELOC), 0, img.len() as u32).unwrap();
        assert_eq!(relocs, vec![Reference { location: 0x208 + 8, target: 0x201 }]);
        assert_eq!(d.abs32_locations(), &[0x201]);
        let abs = d.try_read_references(TypeTag(TYPE_ABS32), 0, img.len() as u32).unwrap();
        assert_eq!(abs, vec![Reference { location: 0x201, target: 0x205 }]);
        let mut w = d.make_writer(TypeTag(TYPE_ABS32));
        w.put_next(&mut img, Reference { location: 0x201, target: 0x207 }).unwrap();
        assert_eq!(&img[0x201..0x205], &0x0040_1007u32.to_le_bytes());
        let mut wr = d.make_writer(TypeTag(TYPE_RELOC));
        wr.put_next(&mut img, Reference { location: 0x210, target: 0x203 }).unwrap();
        assert_eq!(&img[0x210..0x212], &[0x03, 0x30]);
    }
}
