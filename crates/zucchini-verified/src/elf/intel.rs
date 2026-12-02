//! Verified port of `DisassemblerElfIntel` (ElfX86 / ElfX64): the Intel
//! `ParseExecSection` / `PostProcessRel32` hook on top of
//! [`DisassemblerElf`], rel32 via the verified Intel finder of `pe/`.
//! T1: total. Identical to the unverified port.

use vstd::prelude::*;

use super::disassembler_elf::{DisassemblerElf, ElfWriter};
use super::type_elf::Shdr;
use super::ElfKind;
use crate::disasm_model::Reference;
use crate::pe::rel32_finder::{Abs32GapFinder, Rel32FinderIntel};
use crate::pe::rel32_utils::{Rel32ReaderX86, Rel32WriterX86};
use crate::pe::win32::RefGroup;
use crate::pe::Fatal;
use crate::sort::sort_u32;

verus! {

/// `DisassemblerElfIntel::ReferenceType`.
pub const TYPE_RELOC: u8 = 0;
pub const TYPE_ABS32: u8 = 1;
pub const TYPE_REL32: u8 = 2;

/// Intel `ParseExecSection`: appends the accepted rel32 locations of one
/// executable section to `out`.
pub fn parse_exec_section(base: &DisassemblerElf, section: &Shdr, out: &mut Vec<u32>) {
    let x64 = base.kind.is64();
    let width = base.kind.va_width() as usize;
    // Range of values was ensured in ParseHeader().
    let start_rva: u32 = section.sh_addr as u32;
    let end_rva: u32 = start_rva.wrapping_add(section.sh_size as u32);
    let len = base.image.len();
    let begin: usize = if section.sh_offset > len as u64 {
        return ;
    } else {
        section.sh_offset as usize
    };
    if section.sh_size > (len - begin) as u64 {
        return ;
    }
    let end: usize = begin + section.sh_size as usize;
    let image = base.image.as_slice();
    let mut gap_finder = Abs32GapFinder::new(begin, end, base.abs32_locations.as_slice(), width);
    let mut rel_finder = Rel32FinderIntel::new(x64);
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
        loop
            invariant
                rel_finder.wf(),
            decreases rel_finder.region_end - rel_finder.region_begin,
        {
            if !rel_finder.find_next(image, &base.translator) {
                break ;
            }
            let rel32 = rel_finder.rel32;
            if base.translator.is_rva_valid(rel32.target_rva) && (rel32.can_point_outside_section
                || (start_rva <= rel32.target_rva && rel32.target_rva < end_rva)) {
                rel_finder.accept();
                out.push(rel32.location);
            }
        }
    }
}

/// `DisassemblerElfIntel<Elf32IntelTraits>` (`x64 == false`) or
/// `<Elf64IntelTraits>` (`x64 == true`).
pub struct DisassemblerElfIntel {
    pub base: DisassemblerElf,
    /// Sorted file offsets of rel32 locations.
    pub rel32_locations: Vec<u32>,
}

impl DisassemblerElfIntel {
    /// `Disassembler::Make<DisassemblerElfIntel<T>>`.
    pub fn parse(image: &[u8], x64: bool) -> (r: Option<Self>)
        ensures
            r matches Some(d) ==> d.base.image.len() <= image.len(),
    {
        let kind = if x64 {
            ElfKind::X64
        } else {
            ElfKind::X86
        };
        let base = match DisassemblerElf::parse(image, kind) {
            Some(b) => b,
            None => {
                return None;
            },
        };
        // GetRel32FromCodeSections: executable sections in `sh_offset` order.
        let mut rel32: Vec<u32> = Vec::new();
        let n = base.exec_headers.len();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == base.exec_headers.len(),
            decreases n - i,
        {
            let section = base.exec_headers[i];
            i += 1;
            parse_exec_section(&base, &section, &mut rel32);
        }
        sort_u32(&mut rel32);
        Some(DisassemblerElfIntel { base, rel32_locations: rel32 })
    }

    pub fn size(&self) -> (r: usize) {
        self.base.size()
    }

    pub fn num_equivalence_iterations(&self) -> (r: i32) {
        self.base.num_equivalence_iterations()
    }

    pub fn is_x64(&self) -> (r: bool) {
        self.base.kind.is64()
    }

    /// `MakeReferenceGroups`: reloc, abs32, rel32 in this order.
    pub fn reference_groups(&self) -> (r: Vec<RefGroup>)
        ensures
            r.len() == 3,
    {
        let mut v: Vec<RefGroup> = Vec::with_capacity(3);
        v.push(RefGroup { width: self.base.kind.va_width(), type_tag: TYPE_RELOC, pool_tag: TYPE_RELOC });
        v.push(RefGroup { width: self.base.kind.va_width(), type_tag: TYPE_ABS32, pool_tag: TYPE_ABS32 });
        // N.B.: Rel32 |width| is 4 bytes, even for x64.
        v.push(RefGroup { width: 4, type_tag: TYPE_REL32, pool_tag: TYPE_REL32 });
        v
    }

    fn read_rel32(&self, lo: u32, hi: u32) -> (r: Vec<Reference>) {
        let mut reader = Rel32ReaderX86::new(
            self.base.image.as_slice(),
            lo,
            hi,
            self.rel32_locations.as_slice(),
            &self.base.translator,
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
        v
    }

    /// References of `type_tag` in `[lo, hi)`. `Err` where C++ would abort;
    /// unknown tags yield no references.
    pub fn try_read_references(&self, type_tag: u8, lo: u32, hi: u32) -> (r: Result<Vec<Reference>, Fatal>) {
        if lo > hi {
            return Err(Fatal {});
        }
        if type_tag == TYPE_RELOC {
            self.base.read_relocs(lo, hi)
        } else if type_tag == TYPE_ABS32 {
            self.base.read_abs32(lo, hi)
        } else if type_tag == TYPE_REL32 {
            Ok(self.read_rel32(lo, hi))
        } else {
            Ok(Vec::new())
        }
    }

    /// `MakeWrite*`.
    pub fn make_writer(&self, type_tag: u8) -> (r: ElfWriter) {
        if type_tag == TYPE_RELOC {
            ElfWriter::Reloc(self.base.make_reloc_writer())
        } else if type_tag == TYPE_ABS32 {
            self.base.make_abs32_writer()
        } else if type_tag == TYPE_REL32 {
            ElfWriter::Rel32(Rel32WriterX86::new(self.base.translator.clone_translator()))
        } else {
            ElfWriter::Empty
        }
    }
}

/// The Intel half of `MakeDisassemblerWithoutFallback` for ELF: tries x86 then
/// x64 (each guarded by `QuickDetect`) and returns `(x64, size())` of the
/// first disassembler that parses with `size() >= min_program_size`.
pub fn detect_elf_intel(image: &[u8], min_program_size: usize) -> (r: Option<(bool, usize)>) {
    if super::disassembler_elf::quick_detect_elf(image, ElfKind::X86) {
        if let Some(d) = DisassemblerElfIntel::parse(image, false) {
            if d.size() >= min_program_size {
                return Some((false, d.size()));
            }
        }
    }
    if super::disassembler_elf::quick_detect_elf(image, ElfKind::X64) {
        if let Some(d) = DisassemblerElfIntel::parse(image, true) {
            if d.size() >= min_program_size {
                return Some((true, d.size()));
            }
        }
    }
    None
}

} // verus!
