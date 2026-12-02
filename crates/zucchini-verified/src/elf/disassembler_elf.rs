//! Verified port of the architecture independent part of
//! `disassembler_elf.{h,cc}`: `QuickDetect`, `Parse` (header validation,
//! section judging, translator, relocation dimensions, sorted executable
//! section headers, abs32 locations from relocs), `IsTargetOffsetInElfSectionList`
//! and the reloc / abs32 readers and writers. T1: total, no panic, no
//! overflow, terminating, in bounds. Behaviour is identical to the unverified
//! port (`crates/zucchini/src/disasm/elf.rs`).
//!
//! Preserved quirks: the image is shrunk to the largest offset used by
//! segments / section tables / data sections; the section name string table is
//! validated; sections with `sh_addr == 0`, empty sections and `.tbss` are
//! ignored; relocation dimensions and executable headers are sorted *stably*
//! (the port's choice where C++ `std::sort` is unspecified).

use vstd::prelude::*;
use vstd::slice::{slice_subrange, slice_to_vec};

use super::reloc_elf::{RelocReaderElf, RelocWriterElf, SectionDimensionsElf};
use super::type_elf::*;
use super::{stable_order, ElfKind};
use crate::disasm_model::Reference;
use crate::pe::abs32_utils::{
    remove_overlapping_abs32_locations, remove_untranslatable_abs32, Abs32ReaderWin32,
    Abs32RvaExtractorWin32, Abs32WriterWin32, AbsoluteAddress,
};
use crate::pe::address_translator::{AddressTranslator, TranslatorStatus, Unit};
use crate::pe::reloc_win32::Region;
use crate::pe::Fatal;
use crate::sort::sort_u32;

verus! {

/// `kElfImageBase`.
pub const ELF_IMAGE_BASE: u64 = 0;
/// `kSizeBound`.
pub const SIZE_BOUND: usize = 0x7FFF_0000;

// Bit fields of `JudgeSection()`.
pub const SECTION_BIT_SAFE: u8 = 1;
pub const SECTION_BIT_USEFUL_FOR_ADDRESS_TRANSLATOR: u8 = 2;
pub const SECTION_BIT_USEFUL_FOR_OFFSET_BOUND: u8 = 4;
pub const SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS: u8 = 8;
pub const SECTION_IS_MALFORMED: u8 = 0;
pub const SECTION_IS_USELESS: u8 = 1;

/// `DisassemblerElf::QuickDetect`.
pub fn quick_detect_elf(image: &[u8], kind: ElfKind) -> (r: bool) {
    if image.len() < 4 || image[0] != 0x7F || image[1] != b'E' || image[2] != b'L' || image[3]
        != b'F' {
        return false;
    }
    let header = match kind.read_ehdr(image, 0) {
        Some(h) => h,
        None => {
            return false;
        },
    };
    if header.ei_class != kind.identification_class() {
        return false;
    }
    if header.ei_data != 1 {
        // Only ELFDATA2LSB is supported.
        return false;
    }
    if header.e_type != ET_EXEC && header.e_type != ET_DYN {
        return false;
    }
    if header.e_version != 1 || header.ei_version != 1 {
        return false;
    }
    if header.e_machine != kind.machine() {
        return false;
    }
    if header.e_shentsize as usize != kind.shdr_size() {
        return false;
    }
    true
}

/// `JudgeSection`: decides how a section affects ELF parsing.
pub fn judge_section(image_size: usize, s: &Shdr) -> (r: u8) {
    let addr = s.sh_addr as usize;
    let offset = s.sh_offset as usize;
    let size = s.sh_size as usize;
    // Examine RVA range: Reject if numerical overflow may happen.
    if !(Region { offset: addr, size }).fits_in(SIZE_BOUND) {
        return SECTION_IS_MALFORMED;
    }
    // Examine offset range: If section takes up |image| data then be stricter.
    let offset_bound = if s.sh_type == SHT_NOBITS {
        SIZE_BOUND
    } else {
        image_size
    };
    if !(Region { offset, size }).fits_in(offset_bound) {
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
    SECTION_BIT_SAFE | SECTION_BIT_USEFUL_FOR_ADDRESS_TRANSLATOR
        | SECTION_BIT_USEFUL_FOR_OFFSET_BOUND | SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS
}

pub fn is_reloc_section(kind: ElfKind, s: &Shdr) -> (r: bool) {
    if s.sh_type == SHT_REL {
        // Also validate |sh_entsize|, which gets used later.
        return s.sh_entsize == kind.rel_size() as u64;
    }
    if s.sh_type == SHT_RELA {
        return s.sh_entsize == kind.rela_size() as u64;
    }
    false
}

pub fn is_exec_section(s: &Shdr) -> (r: bool) {
    s.sh_type == SHT_PROGBITS && (s.sh_flags & SHF_EXECINSTR) != 0
}

/// `IsTargetOffsetInElfSectionList`: whether target `offset` is covered by a
/// section in `sorted_headers` (sorted by `sh_offset`).
pub fn is_target_offset_in_elf_section_list(sorted_headers: &[Shdr], offset: u32) -> (r: bool) {
    let offset = offset as u64;
    // `partition_point(|h| h.sh_offset <= offset)`, libstdc++ loop.
    let mut first: usize = 0;
    let mut len: usize = sorted_headers.len();
    while len > 0
        invariant
            first + len <= sorted_headers.len(),
        decreases len,
    {
        let half = len / 2;
        let middle = first + half;
        if offset < sorted_headers[middle].sh_offset {
            len = half;
        } else {
            first = middle + 1;
            len = len - half - 1;
        }
    }
    if first == 0 {
        return false;
    }
    let h = sorted_headers[first - 1];
    // Just check offset without worrying about width, since this is a target.
    offset >= h.sh_offset && offset - h.sh_offset < h.sh_size
}

/// `skip` of `BufferSource(image, offset)`: the offset truncated to the size.
fn skip(off: u64, len: usize) -> (r: usize)
    ensures
        r <= len,
{
    if off > len as u64 {
        len
    } else {
        off as usize
    }
}

/// What `ParseHeader` extracts.
pub struct ParsedHeader {
    pub sections: Vec<Shdr>,
    pub judgements: Vec<u8>,
    pub translator: AddressTranslator,
    /// Offset to shrink the image to.
    pub offset_bound: usize,
}

/// `ParseHeader`.
pub fn parse_header(image: &[u8], kind: ElfKind) -> (r: Option<ParsedHeader>)
    ensures
        r matches Some(h) ==> h.offset_bound <= image.len() && image.len() <= 0xFFFF_FFFF
            && h.sections.len() == h.judgements.len(),
{
    let len = image.len();
    // Ensure any offsets will fit within the image's bounds.
    if len > 0xFFFF_FFFF {
        return None;
    }
    // Ensures the header is valid later on.
    if !quick_detect_elf(image, kind) {
        return None;
    }
    let header = match kind.read_ehdr(image, 0) {
        Some(h) => h,
        None => {
            return None;
        },
    };
    let is64 = kind.is64();
    let shdr_size = kind.shdr_size();
    let phdr_size = kind.phdr_size();

    // Section header table.
    let shnum = header.e_shnum as usize;
    let sh_begin = skip(header.e_shoff, len);
    if (len - sh_begin) / shdr_size < shnum || shnum == 0 {
        return None;
    }
    let mut sections: Vec<Shdr> = Vec::with_capacity(shnum);
    let mut i: usize = 0;
    while i < shnum
        invariant
            i <= shnum,
            shnum <= 0xFFFF,
            sh_begin <= len,
            len <= 0xFFFF_FFFF,
            sections.len() == i,
        decreases shnum - i,
    {
        let off = if is64 {
            sh_begin + i * 64
        } else {
            sh_begin + i * 40
        };
        match kind.read_shdr(image, off) {
            Some(s) => sections.push(s),
            None => {
                return None;
            },
        }
        i += 1;
    }
    let section_table_end = if is64 {
        sh_begin + shnum * 64
    } else {
        sh_begin + shnum * 40
    };

    // Segment table.
    let phnum = header.e_phnum as usize;
    let ph_begin = skip(header.e_phoff, len);
    if (len - ph_begin) / phdr_size < phnum {
        return None;
    }
    let mut segments: Vec<Phdr> = Vec::with_capacity(phnum);
    let mut i: usize = 0;
    while i < phnum
        invariant
            i <= phnum,
            phnum <= 0xFFFF,
            ph_begin <= len,
            len <= 0xFFFF_FFFF,
            segments.len() == i,
        decreases phnum - i,
    {
        let off = if is64 {
            ph_begin + i * 56
        } else {
            ph_begin + i * 32
        };
        match kind.read_phdr(image, off) {
            Some(s) => segments.push(s),
            None => {
                return None;
            },
        }
        i += 1;
    }
    let segment_table_end = if is64 {
        ph_begin + phnum * 56
    } else {
        ph_begin + phnum * 32
    };

    // Check string section -- even though we've stopped using them.
    let string_section_id = header.e_shstrndx as usize;
    if string_section_id >= sections.len() {
        return None;
    }
    let names = sections[string_section_id];
    if names.sh_size > 0 {
        // If nonempty, then last byte of string section must be null.
        let names_size = if names.sh_size > len as u64 {
            len + 1
        } else {
            names.sh_size as usize
        };
        let begin = skip(names.sh_offset, len);
        if len - begin < names_size || image[begin + names_size - 1] != 0 {
            return None;
        }
    }

    // Establish bound on encountered offsets.
    let mut offset_bound: u64 = if section_table_end > segment_table_end {
        section_table_end as u64
    } else {
        segment_table_end as u64
    };

    // Visits segments to get estimate on |offset_bound|.
    let mut i: usize = 0;
    while i < segments.len()
        invariant
            i <= segments.len(),
            len <= 0xFFFF_FFFF,
        decreases segments.len() - i,
    {
        let segment = segments[i];
        i += 1;
        if segment.p_filesz > 0xFFFF_FFFF_FFFF_FFFFu64 - segment.p_offset {
            return None;
        }
        let end = segment.p_offset + segment.p_filesz;
        if end > 0xFFFF_FFFFu64 {
            return None;
        }
        let off = segment.p_offset as usize;
        let size = segment.p_filesz as usize;
        if !(Region { offset: off, size }).fits_in(len) {
            return None;
        }
        if end > offset_bound {
            offset_bound = end;
        }
    }

    // Visit and validate each section; add address translation data.
    let mut units: Vec<Unit> = Vec::with_capacity(sections.len());
    let mut judgements: Vec<u8> = Vec::with_capacity(sections.len());
    let mut i: usize = 0;
    while i < sections.len()
        invariant
            i <= sections.len(),
            judgements.len() == i,
            len <= 0xFFFF_FFFF,
        decreases sections.len() - i,
    {
        let section = sections[i];
        i += 1;
        let judgement = judge_section(len, &section);
        judgements.push(judgement);
        if judgement & SECTION_BIT_SAFE == 0 {
            return None;
        }
        if section.sh_size > 0xFFFF_FFFFu64 || section.sh_offset > 0xFFFF_FFFFu64 || section.sh_addr
            > 0xFFFF_FFFFu64 {
            return None;
        }
        let sh_size = section.sh_size as u32;
        let sh_offset = section.sh_offset as u32;
        let sh_addr = section.sh_addr as u32;
        if judgement & SECTION_BIT_USEFUL_FOR_ADDRESS_TRANSLATOR != 0 {
            // Store mappings between RVA and offset.
            units.push(
                Unit {
                    offset_begin: sh_offset,
                    offset_size: sh_size,
                    rva_begin: sh_addr,
                    rva_size: sh_size,
                },
            );
        }
        if judgement & SECTION_BIT_USEFUL_FOR_OFFSET_BOUND != 0 {
            let section_end = sh_offset.wrapping_add(sh_size) as u64;
            if section_end > offset_bound {
                offset_bound = section_end;
            }
        }
    }

    // Any inconsistency (e.g., 2 offsets for the same RVA) invalidates the ELF.
    let mut translator = AddressTranslator::new();
    match translator.initialize(units) {
        TranslatorStatus::Success => {},
        _ => {
            return None;
        },
    }
    if offset_bound > len as u64 {
        return None;
    }
    Some(ParsedHeader { sections, judgements, translator, offset_bound: offset_bound as usize })
}

/// The architecture independent disassembler state (`DisassemblerElf<T>`).
pub struct DisassemblerElf {
    pub kind: ElfKind,
    /// The image, shrunk to the extent claimed by the ELF structures.
    pub image: Vec<u8>,
    pub translator: AddressTranslator,
    /// Extracted relocation section dimensions, sorted by file offsets.
    pub reloc_section_dims: Vec<SectionDimensionsElf>,
    /// Executable section headers, sorted (stably) by `sh_offset`.
    pub exec_headers: Vec<Shdr>,
    /// Sorted file offsets of abs32 locations.
    pub abs32_locations: Vec<u32>,
}

/// `ExtractInterestingSectionHeaders`: (sorted, overlap-resolved reloc dims,
/// sorted exec headers).
fn extract_interesting_section_headers(
    kind: ElfKind,
    sections: &Vec<Shdr>,
    judgements: &Vec<u8>,
) -> (r: (Vec<SectionDimensionsElf>, Vec<Shdr>))
    requires
        sections.len() == judgements.len(),
        sections.len() <= 0xFFFF,
{
    let n = sections.len();
    let mut dims: Vec<SectionDimensionsElf> = Vec::new();
    let mut exec: Vec<Shdr> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == sections.len(),
            n == judgements.len(),
            n <= 0xFFFF,
            dims.len() <= i,
            exec.len() <= i,
            forall|k: int|
                0 <= k < dims.len() ==> {
                    &&& (#[trigger] dims@[k]).region.offset <= 0xFFFF_FFFF
                    &&& dims@[k].region.size <= 0xFFFF_FFFF
                },
            forall|k: int| 0 <= k < exec.len() ==> (#[trigger] exec@[k]).sh_offset <= 0xFFFF_FFFF,
        decreases n - i,
    {
        let section = sections[i];
        let judgement = judgements[i];
        i += 1;
        if judgement & SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS != 0 {
            // Range of values was ensured by `judge_section` / `parse_header`.
            if section.sh_offset > 0xFFFF_FFFFu64 || section.sh_size > 0xFFFF_FFFFu64 {
                continue ;
            }
            if is_reloc_section(kind, &section) {
                let off32: u32 = section.sh_offset as u32;
                let size32: u32 = section.sh_size as u32;
                // `is_reloc_section` ensured `sh_entsize` is one of 8, 12, 16, 24.
                let entsize32: u32 = if section.sh_entsize > 0xFFFF_FFFFu64 {
                    0xFFFF_FFFFu32
                } else {
                    section.sh_entsize as u32
                };
                dims.push(SectionDimensionsElf::new(off32 as usize, size32 as usize, entsize32));
            } else if is_exec_section(&section) {
                exec.push(section);
            }
        }
    }
    // Reloc dims: by increasing offset, then decreasing size (stable sort,
    // done as two stable passes: size descending, then offset ascending).
    let m = dims.len();
    let mut size_keys: Vec<u32> = Vec::with_capacity(m);
    let mut j: usize = 0;
    while j < m
        invariant
            j <= m,
            m == dims.len(),
            size_keys.len() == j,
            forall|k: int| 0 <= k < dims.len() ==> (#[trigger] dims@[k]).region.size <= 0xFFFF_FFFF,
        decreases m - j,
    {
        size_keys.push(0xFFFF_FFFFu32 - (dims[j].region.size as u32));
        j += 1;
    }
    let order1 = stable_order(&size_keys);
    let mut pass1: Vec<SectionDimensionsElf> = Vec::with_capacity(m);
    let mut off_keys: Vec<u32> = Vec::with_capacity(m);
    let mut j: usize = 0;
    while j < m
        invariant
            j <= m,
            m == dims.len(),
            order1.len() == m,
            forall|q: int| 0 <= q < order1.len() ==> (#[trigger] order1@[q]) < m,
            pass1.len() == j,
            off_keys.len() == j,
            forall|k: int| 0 <= k < dims.len() ==> (#[trigger] dims@[k]).region.offset <= 0xFFFF_FFFF,
        decreases m - j,
    {
        let d = dims[order1[j]];
        off_keys.push(d.region.offset as u32);
        pass1.push(d);
        j += 1;
    }
    let order2 = stable_order(&off_keys);
    let mut sorted_dims: Vec<SectionDimensionsElf> = Vec::with_capacity(m);
    let mut j: usize = 0;
    while j < m
        invariant
            j <= m,
            pass1.len() == m,
            order2.len() == m,
            forall|q: int| 0 <= q < order2.len() ==> (#[trigger] order2@[q]) < m,
            sorted_dims.len() == j,
        decreases m - j,
    {
        sorted_dims.push(pass1[order2[j]]);
        j += 1;
    }
    let dims_out = SectionDimensionsElf::resolve_overlaps(&sorted_dims);

    // Exec headers: stable sort by `sh_offset`.
    let e = exec.len();
    let mut keys: Vec<u32> = Vec::with_capacity(e);
    let mut j: usize = 0;
    while j < e
        invariant
            j <= e,
            e == exec.len(),
            keys.len() == j,
            forall|k: int| 0 <= k < exec.len() ==> (#[trigger] exec@[k]).sh_offset <= 0xFFFF_FFFF,
        decreases e - j,
    {
        keys.push(exec[j].sh_offset as u32);
        j += 1;
    }
    let order = stable_order(&keys);
    let mut exec_out: Vec<Shdr> = Vec::with_capacity(e);
    let mut j: usize = 0;
    while j < e
        invariant
            j <= e,
            e == exec.len(),
            order.len() == e,
            forall|q: int| 0 <= q < order.len() ==> (#[trigger] order@[q]) < e,
            exec_out.len() == j,
        decreases e - j,
    {
        exec_out.push(exec[order[j]]);
        j += 1;
    }
    (dims_out, exec_out)
}

impl DisassemblerElf {
    /// `QuickDetect`.
    pub fn quick_detect(image: &[u8], kind: ElfKind) -> (r: bool) {
        quick_detect_elf(image, kind)
    }

    /// `Parse` up to and including the abs32 locations; an architecture then
    /// walks `exec_headers` (in order) for its rel32 references. `None` if
    /// `image` is not a valid ELF of this kind.
    pub fn parse(image: &[u8], kind: ElfKind) -> (r: Option<Self>)
        ensures
            r matches Some(d) ==> d.image.len() <= image.len() && d.kind == kind,
    {
        let h = match parse_header(image, kind) {
            Some(h) => h,
            None => {
                return None;
            },
        };
        if h.sections.len() > 0xFFFF {
            return None;
        }
        let kept = slice_to_vec(slice_subrange(image, 0, h.offset_bound));
        let (dims, exec) = extract_interesting_section_headers(kind, &h.sections, &h.judgements);
        let mut d = DisassemblerElf {
            kind,
            image: kept,
            translator: h.translator,
            reloc_section_dims: dims,
            exec_headers: exec,
            abs32_locations: Vec::new(),
        };
        if !d.get_abs32_from_reloc_sections() {
            return None;
        }
        Some(d)
    }

    /// `GetAbs32FromRelocSections`: false if the C++ would fail the parse.
    fn get_abs32_from_reloc_sections(&mut self) -> (r: bool)
        ensures
            final(self).image@ == old(self).image@,
            final(self).kind == old(self).kind,
    {
        // Read reloc targets to get preliminary abs32 locations.
        if self.image.len() > 0xFFFF_FFFF {
            return false;
        }
        let size = self.image.len() as u32;
        let relocs = match self.read_relocs(0, size) {
            Ok(v) => v,
            Err(_) => {
                return false;
            },
        };
        let mut locations: Vec<u32> = Vec::with_capacity(relocs.len());
        let mut i: usize = 0;
        while i < relocs.len()
            invariant
                i <= relocs.len(),
            decreases relocs.len() - i,
        {
            locations.push(relocs[i].target);
            i += 1;
        }
        sort_u32(&mut locations);
        // Abs32 references must have targets translatable to offsets.
        let addr = match AbsoluteAddress::new(self.kind.bitness(), ELF_IMAGE_BASE) {
            Ok(a) => a,
            Err(_) => {
                return false;
            },
        };
        match remove_untranslatable_abs32(self.image.as_slice(), addr, &self.translator, &mut locations)
        {
            Ok(_) => {},
            Err(_) => {
                return false;
            },
        }
        // Abs32 reference bodies must not overlap.
        let width = self.kind.va_width();
        let _ = remove_overlapping_abs32_locations(width, &mut locations);
        self.abs32_locations = locations;
        true
    }

    pub fn size(&self) -> (r: usize) {
        self.image.len()
    }

    /// `num_equivalence_iterations_ = 2` for reloc -> abs32.
    pub fn num_equivalence_iterations(&self) -> (r: i32) {
        2
    }

    /// `MakeReadRelocs`, drained. `Err` where C++ would abort.
    pub fn read_relocs(&self, lo: u32, hi: u32) -> (r: Result<Vec<Reference>, Fatal>) {
        if lo > hi {
            return Err(Fatal {});
        }
        if self.reloc_section_dims.len() == 0 {
            return Ok(Vec::new());
        }
        let mut reader = match RelocReaderElf::new(
            self.image.as_slice(),
            self.kind.bitness(),
            self.reloc_section_dims.as_slice(),
            self.kind.rel_type(),
            lo,
            hi,
            &self.translator,
        ) {
            Ok(r) => r,
            Err(e) => {
                return Err(e);
            },
        };
        let mut v: Vec<Reference> = Vec::new();
        loop
            invariant
                reader.wf(),
            decreases reader.measure(),
        {
            match reader.get_next() {
                Ok(Some(r)) => {
                    v.push(r);
                },
                Ok(None) => {
                    break ;
                },
                Err(e) => {
                    return Err(e);
                },
            }
        }
        Ok(v)
    }

    /// Abs32 reader over `[lo, hi)` (the Intel / ARM `MakeReadAbs32`), drained.
    pub fn read_abs32(&self, lo: u32, hi: u32) -> (r: Result<Vec<Reference>, Fatal>) {
        let addr = match AbsoluteAddress::new(self.kind.bitness(), ELF_IMAGE_BASE) {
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

    /// `MakeWriteRelocs`.
    pub fn make_reloc_writer(&self) -> (r: RelocWriterElf) {
        RelocWriterElf::new(self.kind.bitness(), self.translator.clone_translator())
    }

    /// Abs32 writer (the Intel / ARM `MakeWriteAbs32`).
    pub fn make_abs32_writer(&self) -> (r: ElfWriter) {
        match AbsoluteAddress::new(self.kind.bitness(), ELF_IMAGE_BASE) {
            Ok(addr) => ElfWriter::Abs32(Abs32WriterWin32::new(addr, self.translator.clone_translator())),
            Err(_) => ElfWriter::Empty,
        }
    }
}

/// A `ReferenceWriter` of an ELF disassembler (stateful like the C++ object).
/// `put_next` reports `Err` where C++ would abort. Stage 7c adds the ARM
/// writers as further variants.
pub enum ElfWriter {
    /// `EmptyReferenceWriter`.
    Empty,
    Reloc(RelocWriterElf),
    Abs32(Abs32WriterWin32),
    Rel32(crate::pe::rel32_utils::Rel32WriterX86),
    /// ARM rel32 writer (stage 7c).
    ArmRel32(crate::arm::rel32_utils::Rel32WriterArm),
}

impl ElfWriter {
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> (res: Result<(), Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
    {
        match self {
            ElfWriter::Empty => Ok(()),
            ElfWriter::Reloc(w) => w.put_next(image, r),
            ElfWriter::Abs32(w) => {
                w.put_next(image, r);
                Ok(())
            },
            ElfWriter::Rel32(w) => w.put_next(image, r),
            ElfWriter::ArmRel32(w) => w.put_next(image, r),
        }
    }
}

} // verus!
