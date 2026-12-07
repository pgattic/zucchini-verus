//! Port of `disassembler.h`, without trait objects: an enum over the
//! supported disassemblers. Every disassembler is a thin adapter over its
//! Verus-verified implementation in `zucchini-verified`.

pub mod dex_verified;
pub mod elf_verified;
pub mod noop;
pub mod win32_verified;
pub mod ztf_verified;

use crate::status::{Error, Status};
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag};

pub use elf_verified::{detect_elf, DisassemblerElfAArch32, DisassemblerElfAArch64, DisassemblerElfX64, DisassemblerElfX86};
pub use noop::NoOpDisassembler;
pub use win32_verified::{detect_win32, quick_detect_win32, DisassemblerWin32};

/// The bytes returned by a [`ReferenceMixer`]: `width` bytes (at most 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixedReference {
    bytes: [u8; 4],
    len: usize,
}

impl MixedReference {
    /// A mixed reference of `len` (at most 4) bytes.
    pub fn new(bytes: [u8; 4], len: usize) -> Self {
        MixedReference { bytes, len: len.min(4) }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// `ReferenceMixer`: produces the reference bytes that would result from
/// combining the old reference's payload with the new reference's operation
/// bits.
pub trait ReferenceMixer {
    /// `Mix`. `Err` where C++ would read out of bounds.
    fn mix(&self, src_offset: Offset, dst_offset: Offset) -> Result<MixedReference, Error>;
}

/// A `ReferenceWriter` (stateful, like the C++ object). `put_next` reports
/// `Err` where C++ would abort (out-of-bounds writes).
#[derive(Debug)]
pub enum ReferenceWriter {
    /// `EmptyReferenceWriter`.
    Empty,
    /// Writer of the verified Win32 disassembler.
    Win32(win32_verified::VerifiedWin32Writer),
    /// Writer of the verified ELF disassemblers.
    ElfVerified(elf_verified::VerifiedElfWriter),
    /// Writer of the verified DEX disassembler.
    DexVerified(dex_verified::VerifiedDexWriter),
    /// Writer of the verified ZTF disassembler.
    ZtfVerified(ztf_verified::VerifiedZtfWriter),
}

impl ReferenceWriter {
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        match self {
            ReferenceWriter::Empty => Ok(()),
            ReferenceWriter::Win32(w) => w.0.put_next(image, r).map_err(|_| fatal("verified win32 writer: fatal")),
            ReferenceWriter::ElfVerified(w) => w.0.put_next(image, r).map_err(|_| fatal("verified elf writer: fatal")),
            ReferenceWriter::DexVerified(w) => w.put_next(image, r),
            ReferenceWriter::ZtfVerified(w) => w.put_next(image, r),
        }
    }
}

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// Traits of a reference type (`ReferenceTypeTraits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceTypeTraits {
    pub width: Offset,
    pub type_tag: TypeTag,
    pub pool_tag: PoolTag,
}

/// An architecture-specific disassembler.
#[derive(Debug)]
pub enum Disassembler {
    NoOp(NoOpDisassembler),
    Win32X86(DisassemblerWin32),
    Win32X64(DisassemblerWin32),
    ElfX86(DisassemblerElfX86),
    ElfX64(DisassemblerElfX64),
    ElfAArch32(DisassemblerElfAArch32),
    ElfAArch64(DisassemblerElfAArch64),
    Dex(dex_verified::DisassemblerDex),
    Ztf(ztf_verified::DisassemblerZtf),
}

impl Disassembler {
    /// Parses `image` as `exe_type` (`MakeDisassemblerOfType`). Returns `None`
    /// on failure or if the type's disassembler is not ported yet.
    pub fn make(image: &[u8], exe_type: ExecutableType) -> Option<Disassembler> {
        match exe_type {
            ExecutableType::NoOp => NoOpDisassembler::parse(image).map(Disassembler::NoOp),
            ExecutableType::Win32X86 => {
                DisassemblerWin32::parse(image, exe_type).map(Disassembler::Win32X86)
            }
            ExecutableType::Win32X64 => {
                DisassemblerWin32::parse(image, exe_type).map(Disassembler::Win32X64)
            }
            ExecutableType::ElfX86 => DisassemblerElfX86::parse(image).map(Disassembler::ElfX86),
            ExecutableType::ElfX64 => DisassemblerElfX64::parse(image).map(Disassembler::ElfX64),
            ExecutableType::ElfAArch32 => DisassemblerElfAArch32::parse(image).map(Disassembler::ElfAArch32),
            ExecutableType::ElfAArch64 => DisassemblerElfAArch64::parse(image).map(Disassembler::ElfAArch64),
            ExecutableType::Dex => dex_verified::DisassemblerDex::parse(image).map(Disassembler::Dex),
            ExecutableType::Ztf => ztf_verified::DisassemblerZtf::parse(image).map(Disassembler::Ztf),
            // (also add the enum variants and the `size`/`exe_type`/`reference_groups`/... arms)
            _ => None,
        }
    }

    pub fn size(&self) -> usize {
        match self {
            Disassembler::NoOp(d) => d.size(),
            Disassembler::Win32X86(d) | Disassembler::Win32X64(d) => d.size(),
            Disassembler::ElfX86(d) => d.size(),
            Disassembler::ElfX64(d) => d.size(),
            Disassembler::ElfAArch32(d) => d.size(),
            Disassembler::ElfAArch64(d) => d.size(),
            Disassembler::Dex(d) => d.size(),
            Disassembler::Ztf(d) => d.size(),
        }
    }

    pub fn exe_type(&self) -> ExecutableType {
        match self {
            Disassembler::NoOp(d) => d.exe_type(),
            Disassembler::Win32X86(d) | Disassembler::Win32X64(d) => d.exe_type(),
            Disassembler::ElfX86(d) => d.exe_type(),
            Disassembler::ElfX64(d) => d.exe_type(),
            Disassembler::ElfAArch32(d) => d.exe_type(),
            Disassembler::ElfAArch64(d) => d.exe_type(),
            Disassembler::Dex(d) => d.exe_type(),
            Disassembler::Ztf(d) => d.exe_type(),
        }
    }

    pub fn num_equivalence_iterations(&self) -> i32 {
        match self {
            Disassembler::NoOp(d) => d.num_equivalence_iterations(),
            Disassembler::Win32X86(d) | Disassembler::Win32X64(d) => d.num_equivalence_iterations(),
            Disassembler::ElfX86(d) => d.num_equivalence_iterations(),
            Disassembler::ElfX64(d) => d.num_equivalence_iterations(),
            Disassembler::ElfAArch32(d) => d.num_equivalence_iterations(),
            Disassembler::ElfAArch64(d) => d.num_equivalence_iterations(),
            Disassembler::Dex(d) => d.num_equivalence_iterations(),
            Disassembler::Ztf(d) => d.num_equivalence_iterations(),
        }
    }

    /// All reference groups, aggregated by pool. Element `i` has
    /// `type_tag == i`.
    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        match self {
            Disassembler::NoOp(d) => d.reference_groups(),
            Disassembler::Win32X86(d) | Disassembler::Win32X64(d) => d.reference_groups(),
            Disassembler::ElfX86(d) => d.reference_groups(),
            Disassembler::ElfX64(d) => d.reference_groups(),
            Disassembler::ElfAArch32(d) => d.reference_groups(),
            Disassembler::ElfAArch64(d) => d.reference_groups(),
            Disassembler::Dex(d) => d.reference_groups(),
            Disassembler::Ztf(d) => d.reference_groups(),
        }
    }

    /// References of `type_tag` in `[lo, hi)` exactly as the C++ reader yields
    /// them. `Err` where C++ would abort on a `CHECK` (e.g. `lo`/`hi` straddling
    /// an abs32 reference body).
    pub fn try_read_references(
        &mut self,
        type_tag: TypeTag,
        lo: Offset,
        hi: Offset,
    ) -> Result<Vec<Reference>, Error> {
        match self {
            Disassembler::NoOp(d) => Ok(d.read_references(type_tag, lo, hi)),
            Disassembler::ElfX86(d) => d.try_read_references(type_tag, lo, hi),
            Disassembler::ElfX64(d) => d.try_read_references(type_tag, lo, hi),
            Disassembler::ElfAArch32(d) => d.try_read_references(type_tag, lo, hi),
            Disassembler::ElfAArch64(d) => d.try_read_references(type_tag, lo, hi),
            Disassembler::Dex(d) => d.try_read_references(type_tag, lo, hi),
            Disassembler::Ztf(d) => d.try_read_references(type_tag, lo, hi),
            Disassembler::Win32X86(d) | Disassembler::Win32X64(d) => {
                d.try_read_references(type_tag, lo, hi)
            }
        }
    }

    /// Like [`try_read_references`](Self::try_read_references), yielding no
    /// references where C++ would abort.
    pub fn read_references(&mut self, type_tag: TypeTag, lo: Offset, hi: Offset) -> Vec<Reference> {
        self.try_read_references(type_tag, lo, hi).unwrap_or_default()
    }

    /// A writer for `type_tag` references (`ReferenceGroup::GetWriter`). Writers
    /// are stateful, so apply creates one per group like C++ does. The
    /// disassembler must have been parsed from the image the writer is applied
    /// to (reloc blocks are parsed lazily from the parse-time image).
    pub fn make_writer(&mut self, type_tag: TypeTag) -> ReferenceWriter {
        match self {
            Disassembler::NoOp(_) => ReferenceWriter::Empty,
            Disassembler::Win32X86(d) | Disassembler::Win32X64(d) => d.make_writer(type_tag),
            Disassembler::ElfX86(d) => d.make_writer(type_tag),
            Disassembler::ElfX64(d) => d.make_writer(type_tag),
            Disassembler::ElfAArch32(d) => d.make_writer(type_tag),
            Disassembler::ElfAArch64(d) => d.make_writer(type_tag),
            Disassembler::Dex(d) => ReferenceWriter::DexVerified(d.make_writer(type_tag)),
            Disassembler::Ztf(d) => ReferenceWriter::ZtfVerified(d.make_writer(type_tag)),
        }
    }

    /// `ReferenceGroup::GetMixer`: a mixer for `type_tag` (ARM rel32 types),
    /// or `None` for groups without one. `old_image` / `new_image` are the
    /// images passed to `GenerateExecutableElement`.
    pub fn make_mixer<'a>(
        &self,
        type_tag: TypeTag,
        old_image: &'a [u8],
        new_image: &'a [u8],
    ) -> Option<Box<dyn ReferenceMixer + 'a>> {
        match self {
            Disassembler::ElfAArch32(d) => d.make_mixer(type_tag, old_image, new_image),
            Disassembler::ElfAArch64(d) => d.make_mixer(type_tag, old_image, new_image),
            _ => None,
        }
    }

    /// Writes `r` into `image` using a fresh writer (no state shared between
    /// calls) and ignoring out-of-bounds writes.
    pub fn write_reference(&mut self, type_tag: TypeTag, image: &mut [u8], r: Reference) {
        let mut w = self.make_writer(type_tag);
        let _ = w.put_next(image, r);
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make() {
        assert!(Disassembler::make(&[0; 4], ExecutableType::NoOp).is_some());
        assert!(Disassembler::make(&[0; 4], ExecutableType::Win32X86).is_none());
        assert!(Disassembler::make(&[0; 4], ExecutableType::Win32X64).is_none());
        assert!(Disassembler::make(&[0; 4], ExecutableType::Unknown).is_none());
        assert!(Disassembler::make(&[0; 4], ExecutableType::ElfX86).is_none());
        assert!(Disassembler::make(&[0; 4], ExecutableType::ElfX64).is_none());
        let d = Disassembler::make(&[0; 4], ExecutableType::NoOp).unwrap();
        assert_eq!(d.size(), 4);
    }
}

