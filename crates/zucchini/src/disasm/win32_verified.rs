//! `DisassemblerWin32` (x86 and x64) backed by the Verus-verified
//! implementation `zucchini_verified::pe::win32` (Phase 6, `docs/PHASE6.md`).
//! This is a thin adapter: types are mapped (`ExecutableType`, `TypeTag`,
//! `Error`) and nothing else.

use zucchini_verified::pe::win32 as v;

use crate::status::{Error, Status};
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag};

use super::{ReferenceTypeTraits, ReferenceWriter};

fn fatal() -> Error {
    Error::new(Status::Fatal, "verified win32 disassembler: fatal")
}

pub use v::{TYPE_ABS32, TYPE_REL32, TYPE_RELOC};

/// `DisassemblerWin32<...>::QuickDetect`.
pub fn quick_detect_win32(image: &[u8]) -> bool {
    v::quick_detect_win32(image)
}

/// Tries x86 then x64 (each guarded by `QuickDetect`) and returns the type
/// and `size()` of the first disassembler that parses and whose size is at
/// least `min_program_size` (`kMinProgramSize`).
pub fn detect_win32(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    let (x64, size) = v::detect_win32(image, min_program_size)?;
    Some((if x64 { ExecutableType::Win32X64 } else { ExecutableType::Win32X86 }, size))
}

/// The verified Win32 disassembler (`Win32X86` or `Win32X64`).
pub struct DisassemblerWin32 {
    exe_type: ExecutableType,
    inner: v::DisassemblerWin32,
}

impl DisassemblerWin32 {
    /// `None` if `image` is not a well-formed PE of `exe_type`.
    pub fn parse(image: &[u8], exe_type: ExecutableType) -> Option<Self> {
        let x64 = match exe_type {
            ExecutableType::Win32X86 => false,
            ExecutableType::Win32X64 => true,
            _ => return None,
        };
        let inner = v::DisassemblerWin32::parse(image, x64)?;
        Some(DisassemblerWin32 { exe_type, inner })
    }

    pub fn exe_type(&self) -> ExecutableType {
        self.exe_type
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
        self.inner.try_read_references(type_tag.0, lo, hi).map_err(|_| fatal())
    }

    pub fn make_writer(&mut self, type_tag: TypeTag) -> ReferenceWriter {
        ReferenceWriter::Win32(VerifiedWin32Writer(self.inner.make_writer(type_tag.0)))
    }

    /// Inspection helpers.
    pub fn translator(&self) -> &zucchini_verified::pe::address_translator::AddressTranslator {
        &self.inner.translator
    }

    pub fn abs32_locations(&mut self) -> &[Offset] {
        self.inner.abs32_locations()
    }

    pub fn rel32_locations(&mut self) -> &[Offset] {
        self.inner.rel32_locations()
    }
}


impl core::fmt::Debug for DisassemblerWin32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DisassemblerWin32").field("exe_type", &self.exe_type).field("size", &self.size()).finish()
    }
}

/// The verified Win32 writer (`zucchini_verified::pe::win32::ReferenceWriter`).
pub struct VerifiedWin32Writer(pub v::ReferenceWriter);

impl core::fmt::Debug for VerifiedWin32Writer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifiedWin32Writer")
    }
}
