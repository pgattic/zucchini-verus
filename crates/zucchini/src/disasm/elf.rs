//! Port of `disassembler_elf.{h,cc}`: the generic `DisassemblerElf` base and
//! `DisassemblerElfIntel` (ElfX86 / ElfX64).
//!
//! The C++ class template over `TRAITS` becomes the [`ElfTraits`] trait
//! (layout + architecture constants) and [`DisassemblerElf<T>`]. Architecture
//! specific behavior (`ParseExecSection`, `PostProcessRel32`) is the
//! [`ElfArch`] hook trait: the base calls the hooks while parsing, passing
//! itself (immutably) so hooks can use the translator, image, abs32 locations
//! and executable section headers. An ARM disassembler would add its own
//! `ElfArch` implementation, reference-group list and readers on top of the
//! same base.
//!
//! Preserved quirks (see `docs/PHASE4.md`): the image is shrunk to the largest
//! offset used by segments / section tables / data sections; the section name
//! string table is validated; sections with `sh_addr == 0`, empty sections and
//! `.tbss` are ignored; sorting uses stable sorts where C++ uses unstable ones
//! (only differs where C++ is unspecified).

use crate::status::{Error, Status};
use crate::types::{BufferRegion, ExecutableType, Offset, PoolTag, Reference, TypeTag};

use super::abs32_utils::{
    remove_overlapping_abs32_locations, remove_untranslatable_abs32, Abs32ReaderWin32,
    Abs32RvaExtractorWin32, Abs32WriterWin32, AbsoluteAddress, Bitness,
};
use super::address_translator::{AddressTranslator, TranslatorStatus, Unit};
use super::rel32_finder::{Abs32GapFinder, Rel32Finder};
use super::rel32_utils::{Rel32ReaderX86, Rel32WriterX86};
use super::reloc_elf::{RelocReaderElf, RelocWriterElf, SectionDimensionsElf};
use super::type_elf::*;
use super::win32::ReferenceWriter;
use super::ReferenceTypeTraits;

/// `kElfImageBase`.
const ELF_IMAGE_BASE: u64 = 0;
/// `kSizeBound`.
const SIZE_BOUND: usize = 0x7FFF_0000;

/// `DisassemblerElfIntel::ReferenceType`.
pub const TYPE_RELOC: u8 = 0;
pub const TYPE_ABS32: u8 = 1;
pub const TYPE_REL32: u8 = 2;

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

// Bit fields of `JudgeSection()`.
const SECTION_BIT_SAFE: i32 = 1 << 0;
const SECTION_BIT_USEFUL_FOR_ADDRESS_TRANSLATOR: i32 = 1 << 1;
const SECTION_BIT_USEFUL_FOR_OFFSET_BOUND: i32 = 1 << 2;
const SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS: i32 = 1 << 3;
const SECTION_IS_MALFORMED: i32 = 0;
const SECTION_IS_USELESS: i32 = SECTION_BIT_SAFE;

/// Layout and architecture constants (`Elf32Traits` / `Elf64Traits` merged
/// with the architecture traits such as `Elf32IntelTraits`).
pub trait ElfTraits: Copy + core::fmt::Debug + 'static {
    const VERSION: u16 = 1;
    const BITNESS: Bitness;
    const IDENTIFICATION_CLASS: u8;
    const EXE_TYPE: ExecutableType;
    const MACHINE_VALUE: u16;
    const REL_TYPE: u32;
    /// `kVAWidth`.
    const VA_WIDTH: u32;
    const SHDR_SIZE: usize;
    const PHDR_SIZE: usize;
    const REL_SIZE: usize;
    const RELA_SIZE: usize;
    /// `sizeof(Elf_Rel::r_offset)`.
    const R_OFFSET_SIZE: u32;

    fn read_ehdr(image: &[u8], off: usize) -> Option<Ehdr>;
    fn read_shdr(image: &[u8], off: usize) -> Option<Shdr>;
    fn read_phdr(image: &[u8], off: usize) -> Option<Phdr>;
}

/// `Elf32IntelTraits`.
#[derive(Debug, Clone, Copy)]
pub struct Elf32IntelTraits;
/// `Elf64IntelTraits`.
#[derive(Debug, Clone, Copy)]
pub struct Elf64IntelTraits;

impl ElfTraits for Elf32IntelTraits {
    const BITNESS: Bitness = Bitness::Bit32;
    const IDENTIFICATION_CLASS: u8 = ELFCLASS32;
    const EXE_TYPE: ExecutableType = ExecutableType::ElfX86;
    const MACHINE_VALUE: u16 = EM_386;
    const REL_TYPE: u32 = R_386_RELATIVE;
    const VA_WIDTH: u32 = 4;
    const SHDR_SIZE: usize = ELF32_SHDR_SIZE;
    const PHDR_SIZE: usize = ELF32_PHDR_SIZE;
    const REL_SIZE: usize = ELF32_REL_SIZE;
    const RELA_SIZE: usize = ELF32_RELA_SIZE;
    const R_OFFSET_SIZE: u32 = 4;
    fn read_ehdr(image: &[u8], off: usize) -> Option<Ehdr> {
        read_ehdr32(image, off)
    }
    fn read_shdr(image: &[u8], off: usize) -> Option<Shdr> {
        read_shdr32(image, off)
    }
    fn read_phdr(image: &[u8], off: usize) -> Option<Phdr> {
        read_phdr32(image, off)
    }
}

impl ElfTraits for Elf64IntelTraits {
    const BITNESS: Bitness = Bitness::Bit64;
    const IDENTIFICATION_CLASS: u8 = ELFCLASS64;
    const EXE_TYPE: ExecutableType = ExecutableType::ElfX64;
    const MACHINE_VALUE: u16 = EM_X86_64;
    const REL_TYPE: u32 = R_X86_64_RELATIVE;
    const VA_WIDTH: u32 = 8;
    const SHDR_SIZE: usize = ELF64_SHDR_SIZE;
    const PHDR_SIZE: usize = ELF64_PHDR_SIZE;
    const REL_SIZE: usize = ELF64_REL_SIZE;
    const RELA_SIZE: usize = ELF64_RELA_SIZE;
    const R_OFFSET_SIZE: u32 = 8;
    fn read_ehdr(image: &[u8], off: usize) -> Option<Ehdr> {
        read_ehdr64(image, off)
    }
    fn read_shdr(image: &[u8], off: usize) -> Option<Shdr> {
        read_shdr64(image, off)
    }
    fn read_phdr(image: &[u8], off: usize) -> Option<Phdr> {
        read_phdr64(image, off)
    }
}

/// Marker for Intel traits: selects the x86 / x64 rel32 finder.
pub trait ElfIntelTraits: ElfTraits {
    const X64: bool;
}
impl ElfIntelTraits for Elf32IntelTraits {
    const X64: bool = false;
}
impl ElfIntelTraits for Elf64IntelTraits {
    const X64: bool = true;
}

/// Anything with an offset and size (`Elf_Shdr`, or test fakes).
pub trait SectionRange {
    fn sh_offset(&self) -> u64;
    fn sh_size(&self) -> u64;
}

impl SectionRange for Shdr {
    fn sh_offset(&self) -> u64 {
        self.sh_offset
    }
    fn sh_size(&self) -> u64 {
        self.sh_size
    }
}

/// `IsTargetOffsetInElfSectionList`: whether target `offset` is covered by a
/// section in `sorted_headers` (sorted by `sh_offset`, non-overlapping).
pub fn is_target_offset_in_elf_section_list<S: SectionRange>(sorted_headers: &[S], offset: Offset) -> bool {
    let offset = offset as u64;
    let idx = sorted_headers.partition_point(|h| h.sh_offset() <= offset);
    if idx == 0 {
        return false;
    }
    let h = &sorted_headers[idx - 1];
    // Just check offset without worrying about width, since this is a target.
    offset >= h.sh_offset() && offset - h.sh_offset() < h.sh_size()
}

/// `DisassemblerElf<TRAITS>::QuickDetect`.
pub fn quick_detect_elf<T: ElfTraits>(image: &[u8]) -> bool {
    if image.len() < 4 || image[..4] != [0x7F, b'E', b'L', b'F'] {
        return false;
    }
    let header = match T::read_ehdr(image, 0) {
        Some(h) => h,
        None => return false,
    };
    if header.e_ident[EI_CLASS] != T::IDENTIFICATION_CLASS {
        return false;
    }
    if header.e_ident[EI_DATA] != 1 {
        // Only ELFDATA2LSB is supported.
        return false;
    }
    if header.e_type != ET_EXEC && header.e_type != ET_DYN {
        return false;
    }
    if header.e_version != 1 || header.e_ident[EI_VERSION] != 1 {
        return false;
    }
    if header.e_machine != T::MACHINE_VALUE {
        return false;
    }
    if header.e_shentsize as usize != T::SHDR_SIZE {
        return false;
    }
    true
}

/// `JudgeSection`: decides how a section affects ELF parsing.
fn judge_section(image_size: usize, s: &Shdr) -> i32 {
    // Reject values that do not fit `size_t` (matters only for 32-bit hosts).
    let (Ok(addr), Ok(offset), Ok(size)) =
        (usize::try_from(s.sh_addr), usize::try_from(s.sh_offset), usize::try_from(s.sh_size))
    else {
        return SECTION_IS_MALFORMED;
    };
    // Examine RVA range: Reject if numerical overflow may happen.
    if !(BufferRegion { offset: addr, size }).fits_in(SIZE_BOUND) {
        return SECTION_IS_MALFORMED;
    }
    // Examine offset range: If section takes up |image| data then be stricter.
    let offset_bound = if s.sh_type == SHT_NOBITS { SIZE_BOUND } else { image_size };
    if !(BufferRegion { offset, size }).fits_in(offset_bound) {
        return SECTION_IS_MALFORMED;
    }
    // Empty sections don't contribute to offset-RVA mapping.
    if s.sh_size == 0 {
        return SECTION_IS_USELESS;
    }
    // Sections with |sh_addr == 0| are ignored.
    if s.sh_addr == 0 {
        return SECTION_IS_USELESS;
    }
    if s.sh_type == SHT_NOBITS {
        // Special case for .bss sections with |sh_offset == 0|.
        if s.sh_offset == 0 {
            return SECTION_IS_USELESS;
        }
        // .tbss sections are ignored.
        if s.sh_flags & SHF_TLS != 0 {
            return SECTION_IS_USELESS;
        }
        // Useful for offset-RVA translation, but does not affect |offset_bound|.
        return SECTION_BIT_SAFE | SECTION_BIT_USEFUL_FOR_ADDRESS_TRANSLATOR;
    }
    SECTION_BIT_SAFE
        | SECTION_BIT_USEFUL_FOR_ADDRESS_TRANSLATOR
        | SECTION_BIT_USEFUL_FOR_OFFSET_BOUND
        | SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS
}

fn is_reloc_section<T: ElfTraits>(s: &Shdr) -> bool {
    if s.sh_type == SHT_REL {
        // Also validate |sh_entsize|, which gets used later.
        return s.sh_entsize == T::REL_SIZE as u64;
    }
    if s.sh_type == SHT_RELA {
        return s.sh_entsize == T::RELA_SIZE as u64;
    }
    false
}

fn is_exec_section(s: &Shdr) -> bool {
    s.sh_type == SHT_PROGBITS && (s.sh_flags & SHF_EXECINSTR) != 0
}

/// Architecture hooks called while the base parses (`ParseExecSection`,
/// `PostProcessRel32`).
pub trait ElfArch<T: ElfTraits> {
    /// Extracts rel32 references from one executable section. Called in
    /// increasing `sh_offset` order, after abs32 locations are known.
    fn parse_exec_section(&mut self, base: &DisassemblerElf<T>, section: &Shdr);
    /// Called once after all executable sections were visited.
    fn post_process_rel32(&mut self);
}

/// `DisassemblerElf<TRAITS>` (the architecture independent state).
#[derive(Debug, Clone)]
pub struct DisassemblerElf<T: ElfTraits> {
    /// The image, shrunk to the extent claimed by the ELF structures.
    image: Vec<u8>,
    translator: AddressTranslator,
    /// Extracted relocation section dimensions, sorted by file offsets.
    reloc_section_dims: Vec<SectionDimensionsElf>,
    /// Executable section headers, sorted by `sh_offset`.
    exec_headers: Vec<Shdr>,
    /// Sorted file offsets of abs32 locations.
    abs32_locations: Vec<Offset>,
    _traits: core::marker::PhantomData<T>,
}

impl<T: ElfTraits> DisassemblerElf<T> {
    /// `QuickDetect`.
    pub fn quick_detect(image: &[u8]) -> bool {
        quick_detect_elf::<T>(image)
    }

    /// `Parse`: header validation, then section / abs32 / rel32 extraction
    /// (rel32 via `arch`). `None` if `image` is not a valid ELF of this kind.
    pub fn parse<A: ElfArch<T>>(image: &[u8], arch: &mut A) -> Option<Self> {
        let (sections, judgements, translator, offset_bound) = Self::parse_header(image)?;
        let mut d = DisassemblerElf {
            image: image[..offset_bound].to_vec(),
            translator,
            reloc_section_dims: Vec::new(),
            exec_headers: Vec::new(),
            abs32_locations: Vec::new(),
            _traits: core::marker::PhantomData,
        };
        // ParseSections().
        d.extract_interesting_section_headers(&sections, &judgements);
        d.get_abs32_from_reloc_sections()?;
        d.get_rel32_from_code_sections(arch);
        Some(d)
    }

    /// `ParseHeader`. Returns (section headers, judgements, translator,
    /// offset bound to shrink the image to).
    #[allow(clippy::type_complexity)]
    fn parse_header(image: &[u8]) -> Option<(Vec<Shdr>, Vec<i32>, AddressTranslator, usize)> {
        // Ensure any offsets will fit within the image's bounds.
        if Offset::try_from(image.len()).is_err() {
            return None;
        }
        // Ensures the header is valid later on.
        if !quick_detect_elf::<T>(image) {
            return None;
        }
        let header = T::read_ehdr(image, 0)?;
        let len = image.len();
        // `BufferSource(image, offset)` truncates the offset to the size.
        let skip = |off: u64| -> usize { usize::try_from(off).map(|o| o.min(len)).unwrap_or(len) };

        // Section header table.
        let shnum = header.e_shnum as usize;
        let sh_begin = skip(header.e_shoff);
        if (len - sh_begin) / T::SHDR_SIZE < shnum || shnum == 0 {
            return None;
        }
        let mut sections = Vec::with_capacity(shnum);
        let mut i = 0;
        while i < shnum {
            sections.push(T::read_shdr(image, sh_begin + i * T::SHDR_SIZE)?);
            i += 1;
        }
        let section_table_end = sh_begin + shnum * T::SHDR_SIZE;

        // Segment table.
        let phnum = header.e_phnum as usize;
        let ph_begin = skip(header.e_phoff);
        if (len - ph_begin) / T::PHDR_SIZE < phnum {
            return None;
        }
        let mut segments = Vec::with_capacity(phnum);
        let mut i = 0;
        while i < phnum {
            segments.push(T::read_phdr(image, ph_begin + i * T::PHDR_SIZE)?);
            i += 1;
        }
        let segment_table_end = ph_begin + phnum * T::PHDR_SIZE;

        // Check string section -- even though we've stopped using them.
        let string_section_id = header.e_shstrndx as usize;
        if string_section_id >= sections.len() {
            return None;
        }
        let names = &sections[string_section_id];
        let names_size = usize::try_from(names.sh_size).unwrap_or(usize::MAX);
        if names_size > 0 {
            // If nonempty, then last byte of string section must be null.
            let begin = skip(names.sh_offset);
            if len - begin < names_size || image[begin + names_size - 1] != 0 {
                return None;
            }
        }

        // Establish bound on encountered offsets.
        let mut offset_bound = section_table_end.max(segment_table_end) as u64;

        // Visits segments to get estimate on |offset_bound|.
        for segment in &segments {
            let end = segment.p_offset.checked_add(segment.p_filesz)?;
            let segment_end = Offset::try_from(end).ok()?;
            let (Ok(off), Ok(size)) = (usize::try_from(segment.p_offset), usize::try_from(segment.p_filesz))
            else {
                return None;
            };
            if !(BufferRegion { offset: off, size }).fits_in(len) {
                return None;
            }
            offset_bound = offset_bound.max(segment_end as u64);
        }

        // Visit and validate each section; add address translation data.
        let mut units: Vec<Unit> = Vec::with_capacity(sections.len());
        let mut judgements: Vec<i32> = Vec::with_capacity(sections.len());
        for section in &sections {
            let judgement = judge_section(len, section);
            judgements.push(judgement);
            if judgement & SECTION_BIT_SAFE == 0 {
                return None;
            }
            let sh_size = u32::try_from(section.sh_size).ok()?;
            let sh_offset = Offset::try_from(section.sh_offset).ok()?;
            let sh_addr = u32::try_from(section.sh_addr).ok()?;
            if judgement & SECTION_BIT_USEFUL_FOR_ADDRESS_TRANSLATOR != 0 {
                // Store mappings between RVA and offset.
                units.push(Unit {
                    offset_begin: sh_offset,
                    offset_size: sh_size,
                    rva_begin: sh_addr,
                    rva_size: sh_size,
                });
            }
            if judgement & SECTION_BIT_USEFUL_FOR_OFFSET_BOUND != 0 {
                let section_end = sh_offset.wrapping_add(sh_size);
                offset_bound = offset_bound.max(section_end as u64);
            }
        }

        // Any inconsistency (e.g., 2 offsets for the same RVA) invalidates the ELF.
        let mut translator = AddressTranslator::new();
        if translator.initialize(units) != TranslatorStatus::Success {
            return None;
        }
        if offset_bound > len as u64 {
            return None;
        }
        Some((sections, judgements, translator, offset_bound as usize))
    }

    /// `ExtractInterestingSectionHeaders`.
    fn extract_interesting_section_headers(&mut self, sections: &[Shdr], judgements: &[i32]) {
        let mut i = 0;
        while i < sections.len() {
            let section = &sections[i];
            if judgements[i] & SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS != 0 {
                if is_reloc_section::<T>(section) {
                    // Range of values was ensured by `judge_section`.
                    self.reloc_section_dims.push(SectionDimensionsElf::new(
                        section.sh_offset as usize,
                        section.sh_size as usize,
                        section.sh_entsize as Offset,
                    ));
                } else if is_exec_section(section) {
                    self.exec_headers.push(*section);
                }
            }
            i += 1;
        }
        self.reloc_section_dims.sort_by(SectionDimensionsElf::cmp_for_sort);
        SectionDimensionsElf::resolve_overlaps(&mut self.reloc_section_dims);
        self.exec_headers.sort_by_key(|h| h.sh_offset);
    }

    /// `GetAbs32FromRelocSections`.
    fn get_abs32_from_reloc_sections(&mut self) -> Option<()> {
        // Read reloc targets to get preliminary abs32 locations.
        let size = Offset::try_from(self.image.len()).ok()?;
        let relocs = self.read_relocs(0, size).ok()?;
        let mut locations: Vec<Offset> = relocs.iter().map(|r| r.target).collect();
        locations.sort_unstable();

        // Abs32 references must have targets translatable to offsets.
        let addr = AbsoluteAddress::new(T::BITNESS, ELF_IMAGE_BASE).ok()?;
        remove_untranslatable_abs32(&self.image, addr, &self.translator, &mut locations).ok()?;
        // Abs32 reference bodies must not overlap.
        remove_overlapping_abs32_locations(T::VA_WIDTH, &mut locations);
        self.abs32_locations = locations;
        Some(())
    }

    /// `GetRel32FromCodeSections`.
    fn get_rel32_from_code_sections<A: ElfArch<T>>(&self, arch: &mut A) {
        for section in &self.exec_headers {
            arch.parse_exec_section(self, section);
        }
        arch.post_process_rel32();
    }

    pub fn size(&self) -> usize {
        self.image.len()
    }

    pub fn exe_type(&self) -> ExecutableType {
        T::EXE_TYPE
    }

    /// `num_equivalence_iterations_ = 2` for reloc -> abs32.
    pub fn num_equivalence_iterations(&self) -> i32 {
        2
    }

    pub fn image(&self) -> &[u8] {
        &self.image
    }

    pub fn translator(&self) -> &AddressTranslator {
        &self.translator
    }

    pub fn abs32_locations(&self) -> &[Offset] {
        &self.abs32_locations
    }

    pub fn exec_headers(&self) -> &[Shdr] {
        &self.exec_headers
    }

    pub fn reloc_section_dims(&self) -> &[SectionDimensionsElf] {
        &self.reloc_section_dims
    }

    /// `MakeReadRelocs`, drained. `Err` where C++ would abort.
    pub fn read_relocs(&self, lo: Offset, hi: Offset) -> Result<Vec<Reference>, Error> {
        if lo > hi {
            return Err(fatal("reloc reader: lo > hi"));
        }
        if self.reloc_section_dims.is_empty() {
            return Ok(Vec::new());
        }
        RelocReaderElf::new(
            &self.image,
            T::BITNESS,
            &self.reloc_section_dims,
            T::REL_TYPE,
            lo,
            hi,
            &self.translator,
        )?
        .read_all()
    }

    /// `MakeWriteRelocs`.
    pub fn make_reloc_writer(&self) -> RelocWriterElf {
        RelocWriterElf::new(T::BITNESS, self.translator.clone())
    }

    /// Abs32 reader over `[lo, hi)` (the Intel `MakeReadAbs32`).
    pub fn read_abs32(&self, lo: Offset, hi: Offset) -> Result<Vec<Reference>, Error> {
        let addr = AbsoluteAddress::new(T::BITNESS, ELF_IMAGE_BASE)?;
        let extractor = Abs32RvaExtractorWin32::new(&self.image, addr, &self.abs32_locations, lo, hi)?;
        let mut reader = Abs32ReaderWin32::new(extractor, &self.translator);
        let mut v = Vec::new();
        while let Some(r) = reader.get_next() {
            v.push(r);
        }
        Ok(v)
    }

    /// Abs32 writer (the Intel `MakeWriteAbs32`).
    pub fn make_abs32_writer(&self) -> ReferenceWriter {
        match AbsoluteAddress::new(T::BITNESS, ELF_IMAGE_BASE) {
            Ok(addr) => ReferenceWriter::Abs32(Abs32WriterWin32::new(addr, self.translator.clone())),
            Err(_) => ReferenceWriter::Empty,
        }
    }
}

/// `DisassemblerElfIntel<TRAITS>`.
#[derive(Debug, Clone)]
pub struct DisassemblerElfIntel<T: ElfIntelTraits> {
    base: DisassemblerElf<T>,
    /// Sorted file offsets of rel32 locations.
    rel32_locations: Vec<Offset>,
}

/// Intel `ParseExecSection` / `PostProcessRel32`.
#[derive(Debug, Default)]
struct IntelArch {
    rel32_locations: Vec<Offset>,
}

impl<T: ElfIntelTraits> ElfArch<T> for IntelArch {
    fn parse_exec_section(&mut self, base: &DisassemblerElf<T>, section: &Shdr) {
        // Range of values was ensured in ParseHeader().
        let start_rva = section.sh_addr as u32;
        let end_rva = start_rva.wrapping_add(section.sh_size as u32);
        let begin = section.sh_offset as usize;
        let end = match begin.checked_add(section.sh_size as usize) {
            Some(e) if e <= base.image.len() => e,
            _ => return,
        };
        let translator = &base.translator;
        let mut gap_finder =
            Abs32GapFinder::new((begin, end), &base.abs32_locations, T::VA_WIDTH as usize);
        let mut rel_finder = if T::X64 {
            Rel32Finder::new_x64(&base.image, translator)
        } else {
            Rel32Finder::new_x86(&base.image, translator)
        };
        // Iterate over gaps between abs32 references, to avoid collision.
        while gap_finder.find_next() {
            rel_finder.set_region(gap_finder.gap());
            while rel_finder.find_next() {
                let rel32 = rel_finder.rel32();
                if translator.is_rva_valid(rel32.target_rva)
                    && (rel32.can_point_outside_section
                        || (start_rva <= rel32.target_rva && rel32.target_rva < end_rva))
                {
                    rel_finder.accept();
                    self.rel32_locations.push(rel32.location);
                }
            }
        }
    }

    fn post_process_rel32(&mut self) {
        self.rel32_locations.sort_unstable();
    }
}

impl<T: ElfIntelTraits> DisassemblerElfIntel<T> {
    /// `Disassembler::Make<DisassemblerElfIntel<T>>`.
    pub fn parse(image: &[u8]) -> Option<Self> {
        let mut arch = IntelArch::default();
        let base = DisassemblerElf::<T>::parse(image, &mut arch)?;
        Some(DisassemblerElfIntel { base, rel32_locations: arch.rel32_locations })
    }

    pub fn base(&self) -> &DisassemblerElf<T> {
        &self.base
    }

    pub fn rel32_locations(&self) -> &[Offset] {
        &self.rel32_locations
    }

    pub fn size(&self) -> usize {
        self.base.size()
    }

    pub fn exe_type(&self) -> ExecutableType {
        T::EXE_TYPE
    }

    pub fn num_equivalence_iterations(&self) -> i32 {
        self.base.num_equivalence_iterations()
    }

    /// `MakeReferenceGroups`: reloc, abs32, rel32 in this order.
    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        vec![
            ReferenceTypeTraits {
                width: T::R_OFFSET_SIZE,
                type_tag: TypeTag(TYPE_RELOC),
                pool_tag: PoolTag(TYPE_RELOC),
            },
            ReferenceTypeTraits {
                width: T::VA_WIDTH,
                type_tag: TypeTag(TYPE_ABS32),
                pool_tag: PoolTag(TYPE_ABS32),
            },
            // N.B.: Rel32 |width| is 4 bytes, even for x64.
            ReferenceTypeTraits { width: 4, type_tag: TypeTag(TYPE_REL32), pool_tag: PoolTag(TYPE_REL32) },
        ]
    }

    /// References of `type_tag` in `[lo, hi)`. `Err` where C++ would abort;
    /// unknown tags yield no references.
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
            TYPE_RELOC => self.base.read_relocs(lo, hi),
            TYPE_ABS32 => self.base.read_abs32(lo, hi),
            TYPE_REL32 => {
                let mut reader = Rel32ReaderX86::new(
                    &self.base.image,
                    lo,
                    hi,
                    &self.rel32_locations,
                    &self.base.translator,
                );
                let mut v = Vec::new();
                while let Some(r) = reader.get_next() {
                    v.push(r);
                }
                Ok(v)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// `MakeWrite*`.
    pub fn make_writer(&mut self, type_tag: TypeTag) -> ReferenceWriter {
        match type_tag.value() {
            TYPE_RELOC => ReferenceWriter::ElfReloc(self.base.make_reloc_writer()),
            TYPE_ABS32 => self.base.make_abs32_writer(),
            TYPE_REL32 => ReferenceWriter::Rel32(Rel32WriterX86::new(self.base.translator.clone())),
            _ => ReferenceWriter::Empty,
        }
    }
}

#[doc(hidden)]
pub type UnverifiedElfX86 = DisassemblerElfIntel<Elf32IntelTraits>;
#[doc(hidden)]
pub type UnverifiedElfX64 = DisassemblerElfIntel<Elf64IntelTraits>;

/// Entirely unverified ELF detection (differential reference; `elf_verified::detect_elf` is the
/// one in use). The ELF half of `MakeDisassemblerWithoutFallback` (x86, x64, AArch32,
/// AArch64, in this order): the type and `size()` of the first
/// disassembler that passes `QuickDetect`, parses and has size >=
/// `min_program_size`.
#[doc(hidden)]
pub fn detect_elf_unverified(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    if quick_detect_elf::<Elf32IntelTraits>(image)
        && let Some(d) = UnverifiedElfX86::parse(image)
        && d.size() >= min_program_size
    {
        return Some((ExecutableType::ElfX86, d.size()));
    }
    if quick_detect_elf::<Elf64IntelTraits>(image)
        && let Some(d) = UnverifiedElfX64::parse(image)
        && d.size() >= min_program_size
    {
        return Some((ExecutableType::ElfX64, d.size()));
    }
    detect_elf_arm_unverified(image, min_program_size)
}

/// The AArch32 / AArch64 part of `detect_elf` (unverified until stage 7c).
#[doc(hidden)]
pub fn detect_elf_arm_unverified(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    if quick_detect_elf::<super::elf_arm::ElfAArch32Traits>(image)
        && let Some(d) = super::elf_arm::UnverifiedElfAArch32::parse(image)
        && d.size() >= min_program_size
    {
        return Some((ExecutableType::ElfAArch32, d.size()));
    }
    if quick_detect_elf::<super::elf_arm::ElfAArch64Traits>(image)
        && let Some(d) = super::elf_arm::UnverifiedElfAArch64::parse(image)
        && d.size() >= min_program_size
    {
        return Some((ExecutableType::ElfAArch64, d.size()));
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::disasm::Disassembler;
    use super::*;

    struct Fake {
        sh_offset: u64,
        sh_size: u64,
    }
    impl SectionRange for Fake {
        fn sh_offset(&self) -> u64 {
            self.sh_offset
        }
        fn sh_size(&self) -> u64 {
            self.sh_size
        }
    }

    fn list(v: &[(u64, u64)]) -> Vec<Fake> {
        v.iter().map(|&(sh_offset, sh_size)| Fake { sh_offset, sh_size }).collect()
    }

    /// Renders `[lo, hi)` as '.' (not in list) / '*' (in list).
    fn render(sorted: &[(u64, u64)], lo: u32, hi: u32) -> String {
        for i in 1..sorted.len() {
            if sorted[i].0 < sorted[i - 1].0 + sorted[i - 1].1 {
                return "(Bad input)".into();
            }
        }
        let l = list(sorted);
        (lo..hi).map(|o| if is_target_offset_in_elf_section_list(&l, o) { '*' } else { '.' }).collect()
    }

    #[test]
    fn is_target_offset_in_section_list() {
        assert_eq!("..........", render(&[], 0, 10));
        assert_eq!("*.........", render(&[(0, 1)], 0, 10));
        assert_eq!("...*......", render(&[(3, 1)], 0, 10));
        assert_eq!("...****...", render(&[(3, 4)], 0, 10));
        assert_eq!("...****...", render(&[(10003, 4)], 10000, 10010));
        assert_eq!("...********...", render(&[(3, 4), (7, 4)], 0, 14));
        assert_eq!("...****.****...", render(&[(3, 4), (8, 4)], 0, 15));
        assert_eq!("...****..****...", render(&[(3, 4), (9, 4)], 0, 16));
        assert_eq!("..****...*****..", render(&[(2, 4), (9, 5)], 0, 16));
        assert_eq!("...***......***..", render(&[(3, 3), (12, 3)], 0, 17));
        assert_eq!(
            "..**.**.*.*...*.*.**...**.*.**.*..",
            render(
                &[(2, 2), (5, 2), (8, 1), (10, 1), (14, 1), (16, 1), (18, 2), (23, 2), (26, 1), (28, 2), (31, 1)],
                0,
                34
            )
        );
        assert_eq!(
            "..*****.****.***.**.*..",
            render(&[(137, 5), (143, 4), (148, 3), (152, 2), (155, 1)], 135, 158)
        );
        assert_eq!(
            "..***************..",
            render(&[(137, 5), (142, 4), (146, 3), (149, 2), (151, 1)], 135, 154)
        );
        assert_eq!("..*******************************..", render(&[(2002, 31)], 2000, 2035));
        assert_eq!("..********************************..", render(&[(5002, 32)], 5000, 5036));
        assert_eq!("..*********************************..", render(&[(8002, 33)], 8000, 8037));
        assert_eq!(
            "..*****************.***********..",
            render(&[(9876543, 8), (9876551, 9), (9876561, 11)], 9876541, 9876574)
        );
        assert_eq!(
            "**************************************************",
            render(&[(100, 1000000)], 5000, 5050)
        );
        assert_eq!(
            ".........................*************************",
            render(&[(100, 1000000)], 75, 125)
        );
        assert_eq!(
            "*************************.........................",
            render(&[(100, 1000000)], 1000075, 1000125)
        );
        assert_eq!(".....*.....", render(&[(1000000000, 1)], 999999995, 1000000006));
    }

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
    }

    #[test]
    fn quick_detect() {
        let both = |img: &[u8]| (quick_detect_elf::<Elf32IntelTraits>(img), quick_detect_elf::<Elf64IntelTraits>(img));
        assert_eq!(both(&[]), (false, false));
        assert_eq!(both(&hex("DE AD")), (false, false));
        assert_eq!(both(&hex("7F 45 4C 46")), (false, false));
        assert_eq!(both(&hex("7F 45 4C 46 01 01 01 00 00 00 00 00 00 00 00 00")), (false, false));
        assert_eq!(both(&[0u8; ELF32_EHDR_SIZE]), (false, false));
        // Pseudo-random bytes.
        let mut x = 0x1234_5678u32;
        let rnd: Vec<u8> = (0..ELF32_EHDR_SIZE)
            .map(|_| {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                (x >> 24) as u8
            })
            .collect();
        assert_eq!(both(&rnd), (false, false));

        let mut h32 = vec![0u8; ELF32_EHDR_SIZE];
        h32[..16].copy_from_slice(&hex("7F 45 4C 46 01 01 01 00 00 00 00 00 00 00 00 00"));
        h32[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        h32[18..20].copy_from_slice(&EM_386.to_le_bytes());
        h32[20..24].copy_from_slice(&1u32.to_le_bytes());
        h32[46..48].copy_from_slice(&(ELF32_SHDR_SIZE as u16).to_le_bytes());
        assert_eq!(both(&h32), (true, false));

        let mut h64 = vec![0u8; ELF64_EHDR_SIZE];
        h64[..16].copy_from_slice(&hex("7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00"));
        h64[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        h64[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        h64[20..24].copy_from_slice(&1u32.to_le_bytes());
        h64[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
        assert_eq!(both(&h64), (false, true));
    }

    /// Minimal x64 ELF: one exec section (with a `call rel32`), a reloc
    /// section holding one R_X86_64_RELATIVE entry pointing at an abs64 slot
    /// in a data section, and a string table.
    fn build_x64() -> Vec<u8> {
        let mut img = vec![0u8; 0x400];
        // Header.
        img[..16].copy_from_slice(&hex("7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00"));
        img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
        img[40..48].copy_from_slice(&0x100u64.to_le_bytes()); // e_shoff
        img[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
        img[56..58].copy_from_slice(&0u16.to_le_bytes());
        img[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
        img[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum
        img[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx
        let shdr = |img: &mut Vec<u8>, i: usize, ty: u32, flags: u64, addr: u64, off: u64, size: u64, ent: u64| {
            let b = 0x100 + i * ELF64_SHDR_SIZE;
            img[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
            img[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
            img[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
            img[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
            img[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
            img[b + 56..b + 64].copy_from_slice(&ent.to_le_bytes());
        };
        // 0: null. 1: strtab @0x240 (size 8, ends with NUL). 2: .text.
        // 3: .data. 4: .rela.dyn.
        shdr(&mut img, 1, 3, 0, 0, 0x240, 8, 0);
        shdr(&mut img, 2, SHT_PROGBITS, SHF_EXECINSTR, 0x1000, 0x280, 0x20, 0);
        shdr(&mut img, 3, SHT_PROGBITS, 0, 0x2000, 0x2C0, 0x10, 0);
        shdr(&mut img, 4, SHT_RELA, 0, 0x3000, 0x300, 24, 24);
        // .text: call +0x10 at rva 0x1004 -> target rva 0x1019.. keep inside.
        img[0x284] = 0xE8;
        img[0x285..0x289].copy_from_slice(&0x0Bu32.to_le_bytes());
        // .data: abs64 at 0x2C0 holding rva 0x1008.
        img[0x2C0..0x2C8].copy_from_slice(&0x1008u64.to_le_bytes());
        // .rela.dyn: r_offset = 0x2000, type RELATIVE.
        img[0x300..0x308].copy_from_slice(&0x2000u64.to_le_bytes());
        img[0x308..0x310].copy_from_slice(&8u64.to_le_bytes());
        img
    }

    #[test]
    fn parse_x64() {
        let img = build_x64();
        assert!(quick_detect_elf::<Elf64IntelTraits>(&img));
        let mut d = UnverifiedElfX64::parse(&img).unwrap();
        // 0x300 + 24 is the end of the last data-carrying section.
        assert_eq!(d.size(), 0x318);
        assert_eq!(d.exe_type(), ExecutableType::ElfX64);
        assert!(UnverifiedElfX86::parse(&img).is_none());
        assert_eq!(d.base().abs32_locations(), &[0x2C0]);
        assert_eq!(d.rel32_locations(), &[0x285]);
        let g = d.reference_groups();
        assert_eq!((g[0].width, g[1].width, g[2].width), (8, 8, 4));
        let n = d.size() as u32;
        let relocs = d.try_read_references(TypeTag(TYPE_RELOC), 0, n).unwrap();
        assert_eq!(relocs, vec![Reference { location: 0x300, target: 0x2C0 }]);
        let abs = d.try_read_references(TypeTag(TYPE_ABS32), 0, n).unwrap();
        assert_eq!(abs, vec![Reference { location: 0x2C0, target: 0x288 }]);
        let rel = d.try_read_references(TypeTag(TYPE_REL32), 0, n).unwrap();
        assert_eq!(rel, vec![Reference { location: 0x285, target: 0x294 }]);
        // Writers round-trip.
        let mut copy = img.clone();
        let mut w = d.make_writer(TypeTag(TYPE_ABS32));
        w.put_next(&mut copy, Reference { location: 0x2C0, target: 0x28A }).unwrap();
        assert_eq!(&copy[0x2C0..0x2C8], &0x100Au64.to_le_bytes());
        let mut w = d.make_writer(TypeTag(TYPE_REL32));
        w.put_next(&mut copy, Reference { location: 0x285, target: 0x28D }).unwrap();
        assert_eq!(&copy[0x285..0x289], &4u32.to_le_bytes());
        let mut w = d.make_writer(TypeTag(TYPE_RELOC));
        w.put_next(&mut copy, Reference { location: 0x300, target: 0x2C8 }).unwrap();
        assert_eq!(&copy[0x300..0x308], &0x2008u64.to_le_bytes());
        // Truncations, bit flips never panic.
        for n in 0..img.len() {
            let _ = UnverifiedElfX64::parse(&img[..n]);
        }
        let mut x = 7u32;
        for _ in 0..3000 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut m = img.clone();
            let pos = (x >> 8) as usize % m.len();
            m[pos] ^= (x >> 3) as u8 | 1;
            if let Some(mut d) = UnverifiedElfX64::parse(&m) {
                let n = d.size() as u32;
                for t in 0..3 {
                    let _ = d.try_read_references(TypeTag(t), 0, n);
                }
            }
        }
    }

    #[test]
    fn detect_and_make() {
        let img = build_x64();
        assert_eq!(detect_elf_unverified(&img, 16), Some((ExecutableType::ElfX64, 0x318)));
        assert_eq!(detect_elf_unverified(&img, 0x319), None);
        assert!(Disassembler::make(&img, ExecutableType::ElfX64).is_some());
        assert!(Disassembler::make(&img, ExecutableType::ElfX86).is_none());
    }
}
