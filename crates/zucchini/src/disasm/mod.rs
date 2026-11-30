//! Port of `disassembler.h`, without trait objects: an enum over the
//! supported disassemblers.

pub mod noop;

use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag};

pub use noop::NoOpDisassembler;

/// Traits of a reference type (`ReferenceTypeTraits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceTypeTraits {
    pub width: Offset,
    pub type_tag: TypeTag,
    pub pool_tag: PoolTag,
}

/// An architecture-specific disassembler.
#[derive(Debug, Clone)]
pub enum Disassembler {
    NoOp(NoOpDisassembler),
}

impl Disassembler {
    /// Parses `image` as `exe_type`. Returns `None` on failure or if the
    /// type's disassembler is not ported yet.
    pub fn make(image: &[u8], exe_type: ExecutableType) -> Option<Disassembler> {
        match exe_type {
            ExecutableType::NoOp => NoOpDisassembler::parse(image).map(Disassembler::NoOp),
            _ => None,
        }
    }

    pub fn size(&self) -> usize {
        match self {
            Disassembler::NoOp(d) => d.size(),
        }
    }

    pub fn exe_type(&self) -> ExecutableType {
        match self {
            Disassembler::NoOp(d) => d.exe_type(),
        }
    }

    pub fn num_equivalence_iterations(&self) -> i32 {
        match self {
            Disassembler::NoOp(d) => d.num_equivalence_iterations(),
        }
    }

    /// All reference groups, aggregated by pool. Element `i` has
    /// `type_tag == i`.
    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        match self {
            Disassembler::NoOp(d) => d.reference_groups(),
        }
    }

    /// References of `type_tag` whose bytes lie entirely in `[lo, hi)`.
    pub fn read_references(&mut self, type_tag: TypeTag, lo: Offset, hi: Offset) -> Vec<Reference> {
        match self {
            Disassembler::NoOp(d) => d.read_references(type_tag, lo, hi),
        }
    }

    /// Writes `r` into `image` (the image this disassembler was parsed from).
    /// Implementations must tolerate out-of-range locations without panicking.
    pub fn write_reference(&mut self, type_tag: TypeTag, image: &mut [u8], r: Reference) {
        match self {
            Disassembler::NoOp(d) => d.write_reference(type_tag, image, r),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make() {
        assert!(Disassembler::make(&[0; 4], ExecutableType::NoOp).is_some());
        assert!(Disassembler::make(&[0; 4], ExecutableType::Win32X86).is_none());
        assert!(Disassembler::make(&[0; 4], ExecutableType::Unknown).is_none());
        let d = Disassembler::make(&[0; 4], ExecutableType::NoOp).unwrap();
        assert_eq!(d.size(), 4);
    }
}
