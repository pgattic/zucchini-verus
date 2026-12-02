//! Port of `disassembler.h`, without trait objects: an enum over the
//! supported disassemblers.

pub mod abs32_utils;
pub mod arm_utils;
pub mod address_translator;
pub mod elf;
pub mod elf_arm;
pub mod elf_verified;
pub mod noop;
pub mod rel32_finder;
pub mod rel32_finder_arm;
pub mod rel32_utils;
pub mod rel32_utils_arm;
pub mod reloc_elf;
pub mod reloc_win32;
pub mod type_elf;
pub mod type_win_pe;
pub mod win32;
pub mod win32_verified;

use crate::status::Error;
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag};

pub use elf_verified::{detect_elf, DisassemblerElfAArch32, DisassemblerElfAArch64, DisassemblerElfX64, DisassemblerElfX86};

pub use rel32_utils_arm::ReferenceMixer;
pub use noop::NoOpDisassembler;
pub use win32::ReferenceWriter;
pub use win32_verified::{detect_win32, quick_detect_win32, DisassemblerWin32};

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


/// The trusted disassembler boundary of the verified applier
/// (`zucchini_verified::disasm_model`, see `docs/PHASE5.md`). Every method is a
/// deterministic function of its arguments and of the `(exe type, image)` the
/// disassembler was parsed from; none panics.
impl zucchini_verified::disasm_model::Disasm for Disassembler {
    fn make(exe: u32, img: &[u8]) -> Option<(Self, usize)> {
        let d = Disassembler::make(img, ExecutableType::from_u32(exe))?;
        let size = d.size();
        Some((d, size))
    }

    fn groups(&self) -> Vec<zucchini_verified::disasm_model::RefTraits> {
        self.reference_groups()
            .iter()
            .map(|g| zucchini_verified::disasm_model::RefTraits {
                type_tag: g.type_tag.value(),
                pool_tag: g.pool_tag.value(),
            })
            .collect()
    }

    fn read(&mut self, tag: u8, lo: u32, hi: u32) -> Option<Vec<Reference>> {
        self.try_read_references(TypeTag(tag), lo, hi).ok()
    }

    fn write(&mut self, tag: u8, cur: &mut [u8], refs: &[Reference]) -> bool {
        let mut w = self.make_writer(TypeTag(tag));
        let mut i = 0;
        while i < refs.len() {
            if w.put_next(cur, refs[i]).is_err() {
                return false;
            }
            i += 1;
        }
        true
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

/// libstdc++'s `std::lower_bound` / `std::upper_bound` loop (the `len`/`half`
/// iteration of `bits/stl_algobase.h` / `bits/stl_algo.h`). `advance(e)` is
/// `e < x` for `lower_bound` and `!(x < e)` (i.e. `e <= x`) for `upper_bound`.
/// Unlike `slice::partition_point` this is exactly the C++ algorithm, so the
/// result is identical to C++ even when `v` is not partitioned (unsorted data
/// from a malformed file).
#[inline]
pub(crate) fn std_partition_point<T>(v: &[T], advance: impl Fn(&T) -> bool) -> usize {
    let mut first = 0usize;
    let mut len = v.len();
    while len > 0 {
        let half = len / 2;
        let middle = first + half;
        if advance(&v[middle]) {
            first = middle + 1;
            len = len - half - 1;
        } else {
            len = half;
        }
    }
    first
}

#[cfg(test)]
mod std_search_tests {
    use super::std_partition_point;

    /// Same trials and expected hash as `zucchini-verified/tests/pe_search.rs`
    /// (produced with g++/libstdc++ `std::lower_bound` / `std::upper_bound`).
    #[test]
    fn matches_libstdcxx_on_unsorted_input() {
        let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for _ in 0..50000 {
            let n = (next() % 40) as usize;
            let v: Vec<u32> = (0..n).map(|_| (next() % 12) as u32).collect();
            let x = (next() % 13) as u32;
            for r in [
                std_partition_point(&v, |&e| e < x),
                std_partition_point(&v, |&e| e <= x),
            ] {
                h ^= r as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        assert_eq!(format!("{h:016x}"), "697ab1c1d03cdacf");
    }
}
