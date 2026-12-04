//! `DisassemblerDex` backed by the Verus-verified implementation
//! `zucchini_verified::dex` (Phase 10d, `docs/PHASE10.md`). A thin adapter:
//! types are mapped (`ExecutableType`, `TypeTag`, `Error`) and nothing else.
//! The unverified port in `dex.rs` is only a differential reference.

use zucchini_verified::dex::disassembler as v;

use crate::status::{Error, Status};
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag};

use super::ReferenceTypeTraits;

fn fatal() -> Error {
    Error::new(Status::Fatal, "verified dex disassembler: fatal")
}

pub use v::NUM_TYPES;

/// `DisassemblerDex::QuickDetect`.
pub fn quick_detect_dex(image: &[u8]) -> bool {
    v::quick_detect_dex(image)
}

/// `QuickDetect` + `Parse` + `size() >= min_program_size`; the type and `size()`.
pub fn detect_dex(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    let size = v::detect_dex(image, min_program_size)?;
    Some((ExecutableType::Dex, size))
}

/// The verified writer (`zucchini_verified::dex::writer::DexWriter`).
pub struct VerifiedDexWriter(pub zucchini_verified::dex::writer::DexWriter);

impl core::fmt::Debug for VerifiedDexWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifiedDexWriter")
    }
}

impl VerifiedDexWriter {
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        self.0
            .put_next(image, zucchini_verified::disasm_model::Reference { location: r.location, target: r.target })
            .map_err(|_| fatal())
    }
}

/// The verified DEX disassembler.
pub struct DisassemblerDex {
    inner: v::DisassemblerDex,
}

impl DisassemblerDex {
    pub const VERSION: u16 = 1;

    /// `QuickDetect`.
    pub fn quick_detect(image: &[u8]) -> bool {
        v::quick_detect_dex(image)
    }

    /// `Parse`: `None` if `image` is not a well-formed DEX file.
    pub fn parse(image: &[u8]) -> Option<Self> {
        Some(DisassemblerDex { inner: v::DisassemblerDex::parse(image)? })
    }

    /// `size()` (the header's `file_size`).
    pub fn size(&self) -> usize {
        self.inner.size()
    }

    pub fn exe_type(&self) -> ExecutableType {
        ExecutableType::Dex
    }

    /// `GetExeTypeString`.
    pub fn exe_type_string(&self) -> String {
        format!("DEX (version {})", self.inner.dex_version)
    }

    pub fn num_equivalence_iterations(&self) -> i32 {
        self.inner.num_equivalence_iterations() as i32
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

    /// `Err` for an unknown reference type tag.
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

    pub fn read_references(&mut self, type_tag: TypeTag, lo: Offset, hi: Offset) -> Vec<Reference> {
        self.try_read_references(type_tag, lo, hi).unwrap_or_default()
    }

    pub fn make_writer(&mut self, type_tag: TypeTag) -> VerifiedDexWriter {
        VerifiedDexWriter(self.inner.make_writer(type_tag.0))
    }

    /// The (shrunk) image the disassembler was parsed from.
    pub fn image(&self) -> &[u8] {
        &self.inner.image
    }

    /// Offsets of the parsed code items (test / debugging helper).
    pub fn code_item_offsets(&self) -> &[Offset] {
        &self.inner.code_item_offsets
    }

    /// The verified state (differential tests).
    pub fn inner(&self) -> &v::DisassemblerDex {
        &self.inner
    }
}

impl core::fmt::Debug for DisassemblerDex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DisassemblerDex").field("size", &self.size()).finish()
    }
}
