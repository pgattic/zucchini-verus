//! `DisassemblerZtf` backed by the Verus-verified implementation
//! `zucchini_verified::ztf` (Phase 10d, `docs/PHASE10.md`). A thin adapter:
//! types are mapped (`ExecutableType`, `TypeTag`, `Error`) and nothing else.
//! The unverified port in `ztf.rs` (`UnverifiedZtf`) is only a differential
//! reference.

use zucchini_verified::ztf::disassembler_ztf as v;

use crate::status::{Error, Status};
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag};

use super::ReferenceTypeTraits;

fn fatal() -> Error {
    Error::new(Status::Fatal, "verified ztf disassembler: fatal")
}

pub use v::NUM_TYPES;

/// `DisassemblerZtf::QuickDetect`.
pub fn quick_detect_ztf(image: &[u8]) -> bool {
    v::quick_detect_ztf(image)
}

/// `QuickDetect` + `Parse` + `size() >= min_program_size`; the type and `size()`.
pub fn detect_ztf(image: &[u8], min_program_size: usize) -> Option<(ExecutableType, usize)> {
    let size = v::detect_ztf(image, min_program_size)?;
    Some((ExecutableType::Ztf, size))
}

/// The verified writer (`zucchini_verified::ztf::disassembler_ztf::ZtfWriter`).
pub struct VerifiedZtfWriter(pub v::ZtfWriter);

impl core::fmt::Debug for VerifiedZtfWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifiedZtfWriter")
    }
}

/// The verified ZTF disassembler.
pub struct DisassemblerZtf {
    inner: v::DisassemblerZtf,
}

impl DisassemblerZtf {
    pub const VERSION: u16 = 1;

    /// `QuickDetect`.
    pub fn quick_detect(image: &[u8]) -> bool {
        v::quick_detect_ztf(image)
    }

    /// `Parse`: `None` if `image` is not a well-formed ZTF document.
    pub fn parse(image: &[u8]) -> Option<Self> {
        Some(DisassemblerZtf { inner: v::DisassemblerZtf::parse(image)? })
    }

    pub fn size(&self) -> usize {
        self.inner.size()
    }

    pub fn exe_type(&self) -> ExecutableType {
        ExecutableType::Ztf
    }

    pub fn exe_type_string(&self) -> String {
        "Zucchini Text Format".to_string()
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

    /// `Err` where C++ would abort / read out of bounds.
    pub fn try_read_references(
        &mut self,
        type_tag: TypeTag,
        lo: Offset,
        hi: Offset,
    ) -> Result<Vec<Reference>, Error> {
        self.inner.try_read_references(type_tag.0, lo, hi).map_err(|_| fatal())
    }

    pub fn read_references(&mut self, type_tag: TypeTag, lo: Offset, hi: Offset) -> Vec<Reference> {
        self.try_read_references(type_tag, lo, hi).unwrap_or_default()
    }

    pub fn make_writer(&mut self, type_tag: TypeTag) -> VerifiedZtfWriter {
        VerifiedZtfWriter(self.inner.make_writer(type_tag.0))
    }
}

impl core::fmt::Debug for DisassemblerZtf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DisassemblerZtf").field("size", &self.size()).finish()
    }
}

impl VerifiedZtfWriter {
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        self.0.put_next(image, r).map_err(|_| fatal())
    }
}
