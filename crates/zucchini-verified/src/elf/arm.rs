//! Verified port of `DisassemblerElfArm<TRAITS>` (AArch32 incl. THUMB2
//! detection, AArch64): the ARM `ParseExecSection` / `PostProcessRel32` hook on
//! top of [`DisassemblerElf`] (7a), with the ARM finders / readers / writers /
//! mixer of `arm/` (7b). T1: total (no panic / overflow, terminating,
//! in-bounds). Identical to the unverified port (`disasm/elf_arm.rs`).

use vstd::prelude::*;

use super::disassembler_elf::{is_target_offset_in_elf_section_list, DisassemblerElf, ElfWriter};
use super::type_elf::Shdr;
use super::ElfKind;
use crate::arm::rel32_finder::{ArmFinderMode, Rel32FinderArm};
use crate::arm::rel32_utils::{Rel32MixerArm, Rel32ReaderArm, Rel32WriterArm};
use crate::arm::utils::ArmAddrType;
use crate::disasm_model::Reference;
use crate::pe::address_translator::INVALID_OFFSET;
use crate::pe::rel32_finder::Abs32GapFinder;
use crate::pe::win32::RefGroup;
use crate::pe::Fatal;
use crate::sort::sort_u32;

verus! {

/// `ArmReferencePool`.
pub const POOL_RELOC: u8 = 0;
pub const POOL_ABS32: u8 = 1;
pub const POOL_REL32: u8 = 2;

/// `AArch32ReferenceType` / `AArch64ReferenceType`: the first rel32 tag; the
/// rest follow in address type order.
pub const TYPE_RELOC: u8 = 0;
pub const TYPE_ABS32: u8 = 1;
pub const TYPE_REL32_FIRST: u8 = 2;

/// Number of entries of `rel32_locations_table_`.
pub const TABLE_SIZE: usize = 5;

/// `DisassemblerElfAArch32::IsExecSectionThumb2`: heuristic distinguishing ARM
/// from THUMB2 mode. `num < den * 0.4` of the port (`f64`, `0.4` inexact) is
/// exactly `5 * num < 2 * den` for all sizes that occur (`den < 2^61`; the
/// rounding error of `0.4` is `2^-54` relative, below half an ulp of the
/// product, so `num == 0.4 * den` is not `<` either way).
pub fn is_exec_section_thumb2(image: &[u8], section: &Shdr) -> (r: bool) {
    // ARM mode requires 4-byte alignment.
    if section.sh_addr % 4 != 0 || section.sh_size % 4 != 0 {
        return true;
    }
    let len = image.len();
    if section.sh_offset > len as u64 {
        return true;
    }
    let first = section.sh_offset as usize;
    if section.sh_size > (len - first) as u64 {
        return true;
    }
    let end = first + section.sh_size as usize;
    // Each ARM instruction (little-endian) looks like `?? ?? ?? X?`; X = 0xE
    // ("always execute") is frequent.
    let mut num: usize = 0;
    let mut den: usize = 0;
    let mut cur = first;
    while end - cur >= 4
        invariant
            first <= cur,
            cur <= end,
            end <= len,
            len == image.len(),
            num <= den,
            4 * den == cur - first,
        decreases end - cur,
    {
        if image[cur + 3] & 0xF0 == 0xE0 {
            num += 1;
        }
        den += 1;
        cur += 4;
    }
    (num as u128) * 5 < (den as u128) * 2
}

/// Index of `t` in `rel32_locations_table_` (`AddrType` numbering of the
/// respective architecture).
pub fn addr_index(t: ArmAddrType) -> (r: usize)
    ensures
        r < TABLE_SIZE,
{
    match t {
        ArmAddrType::A24 => 0,
        ArmAddrType::T8 => 1,
        ArmAddrType::T11 => 2,
        ArmAddrType::T20 => 3,
        ArmAddrType::T24 => 4,
        ArmAddrType::Immd14 => 0,
        ArmAddrType::Immd19 => 1,
        ArmAddrType::Immd26 => 2,
    }
}

/// Number of rel32 address types of `kind` (3 for AArch64, 5 for AArch32).
pub open spec fn num_rel32_spec(kind: ElfKind) -> usize {
    match kind {
        ElfKind::AArch64 => 3,
        _ => 5,
    }
}

pub fn num_rel32_types(kind: ElfKind) -> (r: usize)
    ensures
        r <= TABLE_SIZE,
        r == num_rel32_spec(kind),
{
    match kind {
        ElfKind::AArch64 => 3,
        _ => 5,
    }
}

/// The address type of rel32 index `i` (`i < num_rel32_spec(kind)`).
pub fn addr_type_of(kind: ElfKind, i: usize) -> (r: ArmAddrType)
    requires
        i < num_rel32_spec(kind),
{
    match kind {
        ElfKind::AArch64 => {
            if i == 0 {
                ArmAddrType::Immd14
            } else if i == 1 {
                ArmAddrType::Immd19
            } else {
                ArmAddrType::Immd26
            }
        },
        _ => {
            if i == 0 {
                ArmAddrType::A24
            } else if i == 1 {
                ArmAddrType::T8
            } else if i == 2 {
                ArmAddrType::T11
            } else if i == 3 {
                ArmAddrType::T20
            } else {
                ArmAddrType::T24
            }
        },
    }
}

/// Maps a rel32 type tag to its address type index.
pub fn rel32_index(kind: ElfKind, type_tag: u8) -> (r: Option<usize>)
    ensures
        r matches Some(i) ==> i < num_rel32_spec(kind),
{
    if type_tag >= TYPE_REL32_FIRST && ((type_tag - TYPE_REL32_FIRST) as usize) < num_rel32_types(kind) {
        Some((type_tag - TYPE_REL32_FIRST) as usize)
    } else {
        None
    }
}

/// ARM `ParseExecSection`: appends the accepted rel32 locations of one
/// executable section to `locs`, and their address type indices to `tys`.
pub fn parse_exec_section(base: &DisassemblerElf, section: &Shdr, locs: &mut Vec<u32>, tys: &mut Vec<u8>)
    requires
        old(locs).len() == old(tys).len(),
    ensures
        final(locs).len() == final(tys).len(),
{
    let kind = base.kind;
    let width = kind.va_width() as usize;
    let len = base.image.len();
    if section.sh_offset > len as u64 {
        return ;
    }
    let begin: usize = section.sh_offset as usize;
    if section.sh_size > (len - begin) as u64 {
        return ;
    }
    let end: usize = begin + section.sh_size as usize;
    let image = base.image.as_slice();
    let mode = match kind {
        ElfKind::AArch64 => ArmFinderMode::AArch64,
        _ => {
            if is_exec_section_thumb2(image, section) {
                ArmFinderMode::AArch32Thumb2
            } else {
                ArmFinderMode::AArch32Arm
            }
        },
    };
    let mut gap_finder = Abs32GapFinder::new(begin, end, base.abs32_locations.as_slice(), width);
    let mut finder = Rel32FinderArm::new(mode);
    // Iterate over gaps between abs32 references, to avoid collision.
    loop
        invariant
            gap_finder.wf(),
            finder.wf(),
            width == 4 || width == 8,
            locs.len() == tys.len(),
        decreases gap_finder.measure(),
    {
        if !gap_finder.find_next() {
            break ;
        }
        finder.set_region(gap_finder.gap_lo, gap_finder.gap_hi);
        loop
            invariant
                finder.wf(),
                locs.len() == tys.len(),
            decreases finder.region_end - finder.region_begin,
        {
            if !finder.find_next(image, &base.translator) {
                break ;
            }
            let rel32 = finder.rel32;
            let target_offset = base.translator.rva_to_offset(rel32.target_rva);
            if target_offset != INVALID_OFFSET {
                // For robustness, reject illegal offsets, which can arise from
                // misidentifying ARM vs. THUMB2 mode, or data as code.
                if is_target_offset_in_elf_section_list(base.exec_headers.as_slice(), target_offset) {
                    finder.accept();
                    if let Some(t) = rel32.addr_type {
                        locs.push(rel32.location);
                        tys.push(addr_index(t) as u8);
                    }
                }
            }
        }
    }
}

/// `DisassemblerElfAArch32` (`kind == AArch32`) or `DisassemblerElfAArch64`.
pub struct DisassemblerElfArm {
    pub base: DisassemblerElf,
    /// `rel32_locations_table_`: `TABLE_SIZE` vectors of sorted file offsets,
    /// one per rel32 address type.
    pub rel32_table: Vec<Vec<u32>>,
}

/// The locations of `locs` whose type index is `ty`.
fn select_type(locs: &Vec<u32>, tys: &Vec<u8>, ty: u8) -> (r: Vec<u32>)
    requires
        locs.len() == tys.len(),
{
    let mut out: Vec<u32> = Vec::new();
    let n = locs.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == locs.len(),
            n == tys.len(),
        decreases n - i,
    {
        if tys[i] == ty {
            out.push(locs[i]);
        }
        i += 1;
    }
    out
}

impl DisassemblerElfArm {
    /// `Disassembler::Make<DisassemblerElfArm<T>>` (`aarch64 == false`:
    /// AArch32).
    pub fn parse(image: &[u8], aarch64: bool) -> (r: Option<Self>)
        ensures
            r matches Some(d) ==> d.base.image.len() <= image.len() && d.rel32_table.len() == TABLE_SIZE,
    {
        let kind = if aarch64 {
            ElfKind::AArch64
        } else {
            ElfKind::AArch32
        };
        let base = match DisassemblerElf::parse(image, kind) {
            Some(b) => b,
            None => {
                return None;
            },
        };
        // GetRel32FromCodeSections: executable sections in `sh_offset` order.
        let mut locs: Vec<u32> = Vec::new();
        let mut tys: Vec<u8> = Vec::new();
        let n = base.exec_headers.len();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == base.exec_headers.len(),
                locs.len() == tys.len(),
            decreases n - i,
        {
            let section = base.exec_headers[i];
            i += 1;
            parse_exec_section(&base, &section, &mut locs, &mut tys);
        }
        // PostProcessRel32: sort every table.
        let mut table: Vec<Vec<u32>> = Vec::new();
        let mut ty: u8 = 0;
        while (ty as usize) < TABLE_SIZE
            invariant
                ty as usize <= TABLE_SIZE,
                table.len() == ty as usize,
                locs.len() == tys.len(),
            decreases TABLE_SIZE - ty as usize,
        {
            let mut v = select_type(&locs, &tys, ty);
            sort_u32(&mut v);
            table.push(v);
            ty += 1;
        }
        Some(DisassemblerElfArm { base, rel32_table: table })
    }

    pub open spec fn wf(&self) -> bool {
        self.rel32_table.len() == TABLE_SIZE
    }

    pub fn size(&self) -> (r: usize) {
        self.base.size()
    }

    pub fn num_equivalence_iterations(&self) -> (r: i32) {
        self.base.num_equivalence_iterations()
    }

    pub fn is_aarch64(&self) -> (r: bool) {
        match self.base.kind {
            ElfKind::AArch64 => true,
            _ => false,
        }
    }

    /// `IsTargetOffsetInExecSection`.
    pub fn is_target_offset_in_exec_section(&self, offset: u32) -> (r: bool) {
        is_target_offset_in_elf_section_list(self.base.exec_headers.as_slice(), offset)
    }

    /// `MakeReferenceGroups`: reloc, abs32, then the rel32 types.
    pub fn reference_groups(&self) -> (r: Vec<RefGroup>) {
        let va = self.base.kind.va_width();
        let mut v: Vec<RefGroup> = Vec::new();
        v.push(RefGroup { width: va, type_tag: TYPE_RELOC, pool_tag: POOL_RELOC });
        v.push(RefGroup { width: va, type_tag: TYPE_ABS32, pool_tag: POOL_ABS32 });
        match self.base.kind {
            ElfKind::AArch64 => {
                v.push(RefGroup { width: 4, type_tag: 2, pool_tag: POOL_REL32 });
                v.push(RefGroup { width: 4, type_tag: 3, pool_tag: POOL_REL32 });
                v.push(RefGroup { width: 4, type_tag: 4, pool_tag: POOL_REL32 });
            },
            _ => {
                v.push(RefGroup { width: 4, type_tag: 2, pool_tag: POOL_REL32 });
                v.push(RefGroup { width: 2, type_tag: 3, pool_tag: POOL_REL32 });
                v.push(RefGroup { width: 2, type_tag: 4, pool_tag: POOL_REL32 });
                v.push(RefGroup { width: 4, type_tag: 5, pool_tag: POOL_REL32 });
                v.push(RefGroup { width: 4, type_tag: 6, pool_tag: POOL_REL32 });
            },
        }
        v
    }

    fn read_rel32(&self, i: usize, lo: u32, hi: u32) -> (r: Vec<Reference>)
        requires
            i < num_rel32_spec(self.base.kind),
    {
        let t = addr_type_of(self.base.kind, i);
        let idx = addr_index(t);
        let mut v: Vec<Reference> = Vec::new();
        if idx >= self.rel32_table.len() {
            return v;
        }
        let mut reader = Rel32ReaderArm::new(
            t,
            self.base.image.as_slice(),
            lo,
            hi,
            self.rel32_table[idx].as_slice(),
            &self.base.translator,
        );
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
    pub fn try_read_references(&self, type_tag: u8, lo: u32, hi: u32) -> (r: Result<Vec<Reference>, Fatal>)
    {
        if lo > hi {
            return Err(Fatal {});
        }
        if type_tag == TYPE_RELOC {
            return self.base.read_relocs(lo, hi);
        }
        if type_tag == TYPE_ABS32 {
            return self.base.read_abs32(lo, hi);
        }
        match rel32_index(self.base.kind, type_tag) {
            Some(i) => Ok(self.read_rel32(i, lo, hi)),
            None => Ok(Vec::new()),
        }
    }

    /// `MakeWrite*`.
    pub fn make_writer(&self, type_tag: u8) -> (r: ElfWriter) {
        if type_tag == TYPE_RELOC {
            return ElfWriter::Reloc(self.base.make_reloc_writer());
        }
        if type_tag == TYPE_ABS32 {
            return self.base.make_abs32_writer();
        }
        match rel32_index(self.base.kind, type_tag) {
            Some(i) => ElfWriter::ArmRel32(
                Rel32WriterArm::new(addr_type_of(self.base.kind, i), self.base.translator.clone_translator()),
            ),
            None => ElfWriter::Empty,
        }
    }

    /// `ReferenceGroup::GetMixer` (`MakeMixRel32`): a mixer for rel32 types,
    /// `None` for reloc and abs32. `src` is the old image, `dst` the new one.
    pub fn make_mixer<'a>(&self, type_tag: u8, src: &'a [u8], dst: &'a [u8]) -> (r: Option<Rel32MixerArm<'a>>) {
        match rel32_index(self.base.kind, type_tag) {
            Some(i) => Some(Rel32MixerArm::new(addr_type_of(self.base.kind, i), src, dst)),
            None => None,
        }
    }
}

/// The ARM half of `MakeDisassemblerWithoutFallback` for ELF: tries AArch32 then
/// AArch64 (each guarded by `QuickDetect`) and returns `(aarch64, size())` of
/// the first disassembler that parses with `size() >= min_program_size`.
pub fn detect_elf_arm(image: &[u8], min_program_size: usize) -> (r: Option<(bool, usize)>) {
    if super::disassembler_elf::quick_detect_elf(image, ElfKind::AArch32) {
        if let Some(d) = DisassemblerElfArm::parse(image, false) {
            if d.size() >= min_program_size {
                return Some((false, d.size()));
            }
        }
    }
    if super::disassembler_elf::quick_detect_elf(image, ElfKind::AArch64) {
        if let Some(d) = DisassemblerElfArm::parse(image, true) {
            if d.size() >= min_program_size {
                return Some((true, d.size()));
            }
        }
    }
    None
}

} // verus!
