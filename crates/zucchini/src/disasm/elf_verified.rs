//! `DisassemblerElfX86` / `DisassemblerElfX64` backed by the Verus-verified
//! implementation `zucchini_verified::elf` (Phase 7a, `docs/PHASE7.md`). A thin
//! adapter: types are mapped (`ExecutableType`, `TypeTag`, `Error`) and nothing
//! else. The unverified port in `elf.rs` (`UnverifiedElfX86/X64`) is only a
//! differential reference. ARM (`ElfAArch32/64`, stage 7c) is verified too (see the end of this file).

use zucchini_verified::elf::disassembler_elf as vb;
use zucchini_verified::elf::intel as v;

use crate::status::{Error, Status};
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag};

use super::{ReferenceTypeTraits, ReferenceWriter};

fn fatal() -> Error {
    Error::new(Status::Fatal, "verified elf disassembler: fatal")
}

pub use v::{TYPE_ABS32, TYPE_REL32, TYPE_RELOC};

/// `DisassemblerElf<TRAITS>::QuickDetect` for the Intel kinds.
pub fn quick_detect_elf_intel(image: &[u8], x64: bool) -> bool {
    let kind = if x64 { zucchini_verified::elf::ElfKind::X64 } else { zucchini_verified::elf::ElfKind::X86 };
    vb::quick_detect_elf(image, kind)
}

/// The writer of a verified ELF disassembler.
pub struct VerifiedElfWriter(pub vb::ElfWriter);

impl core::fmt::Debug for VerifiedElfWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifiedElfWriter")
    }
}

/// The verified `DisassemblerElfIntel`: `X64 == false` is ElfX86, `true` ElfX64.
pub struct DisassemblerElfIntel<const X64: bool> {
    inner: v::DisassemblerElfIntel,
}

pub type DisassemblerElfX86 = DisassemblerElfIntel<false>;
pub type DisassemblerElfX64 = DisassemblerElfIntel<true>;

impl<const X64: bool> DisassemblerElfIntel<X64> {
    /// `None` if `image` is not a well-formed ELF of this kind.
    pub fn parse(image: &[u8]) -> Option<Self> {
        v::DisassemblerElfIntel::parse(image, X64).map(|inner| DisassemblerElfIntel { inner })
    }

    pub fn exe_type(&self) -> ExecutableType {
        if X64 { ExecutableType::ElfX64 } else { ExecutableType::ElfX86 }
    }

    pub fn size(&self) -> usize {
        self.inner.size()
    }

    pub fn num_equivalence_iterations(&self) -> i32 {
        self.inner.num_equivalence_iterations()
    }

    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        self.inner
            .reference_groups()
            .iter()
            .map(|g| ReferenceTypeTraits {
                width: g.width,
                type_tag: TypeTag(g.type_tag),
                pool_tag: PoolTag(g.pool_tag),
            })
            .collect()
    }

    /// `Err` where C++ would abort on a `CHECK`.
    pub fn try_read_references(
        &mut self,
        type_tag: TypeTag,
        lo: Offset,
        hi: Offset,
    ) -> Result<Vec<Reference>, Error> {
        self.inner
            .try_read_references(type_tag.0, lo, hi)
            .map(|v| v.into_iter().map(|r| Reference { location: r.location, target: r.target }).collect())
            .map_err(|_| fatal())
    }

    pub fn make_writer(&mut self, type_tag: TypeTag) -> ReferenceWriter {
        ReferenceWriter::ElfVerified(VerifiedElfWriter(self.inner.make_writer(type_tag.0)))
    }

    /// The architecture independent verified state (inspection helper).
    pub fn base(&self) -> &vb::DisassemblerElf {
        &self.inner.base
    }

    pub fn rel32_locations(&self) -> &[Offset] {
        &self.inner.rel32_locations
    }
}

impl<const X64: bool> core::fmt::Debug for DisassemblerElfIntel<X64> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DisassemblerElfIntel").field("exe_type", &self.exe_type()).field("size", &self.size()).finish()
    }
}

/// The ELF half of `MakeDisassemblerWithoutFallback` (x86, x64, AArch32,
/// AArch64, in this order): the type and `size()` of the first disassembler
/// that passes `QuickDetect`, parses and has size >= `min_program_size`, all
/// verified (Phase 7).
pub fn detect_elf(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    if let Some((x64, size)) = v::detect_elf_intel(image, min_program_size) {
        return Some((if x64 { ExecutableType::ElfX64 } else { ExecutableType::ElfX86 }, size));
    }
    let (a64, size) = va::detect_elf_arm(image, min_program_size)?;
    Some((if a64 { ExecutableType::ElfAArch64 } else { ExecutableType::ElfAArch32 }, size))
}

// ---------------------------------------------------------------------------
// ARM (Phase 7c)

use zucchini_verified::elf::arm as va;

use super::rel32_utils_arm::{MixedReference, ReferenceMixer};

/// The verified `DisassemblerElfArm`: `A64 == false` is ElfAArch32, `true`
/// ElfAArch64.
pub struct DisassemblerElfArm<const A64: bool> {
    inner: va::DisassemblerElfArm,
}

pub type DisassemblerElfAArch32 = DisassemblerElfArm<false>;
pub type DisassemblerElfAArch64 = DisassemblerElfArm<true>;

/// `Rel32MixerArm` backed by the verified mixer.
struct VerifiedMixer<'a>(zucchini_verified::arm::rel32_utils::Rel32MixerArm<'a>);

impl ReferenceMixer for VerifiedMixer<'_> {
    fn mix(&self, src_offset: Offset, dst_offset: Offset) -> Result<MixedReference, Error> {
        match self.0.mix(src_offset, dst_offset) {
            Ok(m) => Ok(MixedReference::new(m.bytes, m.len)),
            Err(_) => Err(fatal()),
        }
    }
}

impl<const A64: bool> DisassemblerElfArm<A64> {
    /// `None` if `image` is not a well-formed ELF of this kind.
    pub fn parse(image: &[u8]) -> Option<Self> {
        va::DisassemblerElfArm::parse(image, A64).map(|inner| DisassemblerElfArm { inner })
    }

    pub fn exe_type(&self) -> ExecutableType {
        if A64 { ExecutableType::ElfAArch64 } else { ExecutableType::ElfAArch32 }
    }

    pub fn size(&self) -> usize {
        self.inner.size()
    }

    pub fn num_equivalence_iterations(&self) -> i32 {
        self.inner.num_equivalence_iterations()
    }

    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        self.inner
            .reference_groups()
            .iter()
            .map(|g| ReferenceTypeTraits {
                width: g.width,
                type_tag: TypeTag(g.type_tag),
                pool_tag: PoolTag(g.pool_tag),
            })
            .collect()
    }

    /// `Err` where C++ would abort on a `CHECK`.
    pub fn try_read_references(
        &mut self,
        type_tag: TypeTag,
        lo: Offset,
        hi: Offset,
    ) -> Result<Vec<Reference>, Error> {
        self.inner
            .try_read_references(type_tag.0, lo, hi)
            .map(|v| v.into_iter().map(|r| Reference { location: r.location, target: r.target }).collect())
            .map_err(|_| fatal())
    }

    pub fn make_writer(&mut self, type_tag: TypeTag) -> ReferenceWriter {
        ReferenceWriter::ElfVerified(VerifiedElfWriter(self.inner.make_writer(type_tag.0)))
    }

    /// `ReferenceGroup::GetMixer` (`MakeMixRel32`): a mixer for rel32 types,
    /// `None` for reloc and abs32. `src_image` is the old image, `dst_image`
    /// the new one.
    pub fn make_mixer<'a>(
        &self,
        type_tag: TypeTag,
        src_image: &'a [u8],
        dst_image: &'a [u8],
    ) -> Option<Box<dyn ReferenceMixer + 'a>> {
        self.inner
            .make_mixer(type_tag.0, src_image, dst_image)
            .map(|m| Box::new(VerifiedMixer(m)) as Box<dyn ReferenceMixer + 'a>)
    }

    /// `IsTargetOffsetInExecSection`.
    pub fn is_target_offset_in_exec_section(&self, offset: Offset) -> bool {
        self.inner.is_target_offset_in_exec_section(offset)
    }

    /// The architecture independent verified state (inspection helper).
    pub fn base(&self) -> &vb::DisassemblerElf {
        &self.inner.base
    }

    /// Sorted rel32 locations of address type index `addr_type` (empty if out of range).
    pub fn rel32_locations(&self, addr_type: usize) -> &[Offset] {
        self.inner.rel32_table.get(addr_type).map(|v| v.as_slice()).unwrap_or(&[])
    }
}

impl<const A64: bool> core::fmt::Debug for DisassemblerElfArm<A64> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DisassemblerElfArm").field("exe_type", &self.exe_type()).field("size", &self.size()).finish()
    }
}

/// `DisassemblerElfAArch32::IsExecSectionThumb2` (verified).
pub fn is_exec_section_thumb2(image: &[u8], section: &zucchini_verified::elf::type_elf::Shdr) -> bool {
    va::is_exec_section_thumb2(image, section)
}
