//! Port of `disassembler_no_op.{h,cc}`: treats the image as raw data.

use crate::types::{ExecutableType, Offset, Reference, TypeTag};

use super::ReferenceTypeTraits;

/// Disassembler for raw data: it has no reference groups.
#[derive(Debug, Clone)]
pub struct NoOpDisassembler {
    size: usize,
}

impl NoOpDisassembler {
    /// `Parse` always succeeds.
    pub fn parse(image: &[u8]) -> Option<Self> {
        Some(NoOpDisassembler { size: image.len() })
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn exe_type(&self) -> ExecutableType {
        ExecutableType::NoOp
    }

    /// `num_equivalence_iterations_ = 1` since no pointers are present.
    pub fn num_equivalence_iterations(&self) -> i32 {
        1
    }

    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        Vec::new()
    }

    pub fn read_references(&mut self, _type_tag: TypeTag, _lo: Offset, _hi: Offset) -> Vec<Reference> {
        Vec::new()
    }

    pub fn write_reference(&mut self, _type_tag: TypeTag, _image: &mut [u8], _r: Reference) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_basics() {
        let mut d = NoOpDisassembler::parse(&[1, 2, 3]).unwrap();
        assert_eq!(d.size(), 3);
        assert_eq!(d.exe_type(), ExecutableType::NoOp);
        assert_eq!(d.num_equivalence_iterations(), 1);
        assert!(d.reference_groups().is_empty());
        assert!(d.read_references(TypeTag(0), 0, 3).is_empty());
    }
}
