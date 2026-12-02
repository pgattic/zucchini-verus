//! Verus-verified ELF disassemblers (Phase 7, see `docs/PHASE7.md`): ELF
//! header parsing, relocation sections, the `DisassemblerElf` base and
//! `DisassemblerElfIntel` (x86, x64). Proven: total (no panic, no overflow,
//! in-bounds, terminating). Which references are found is not specified;
//! fidelity to C++ is established by differential tests.
//!
//! Stage 7c adds ARM on top of [`disassembler_elf::DisassemblerElf`]: the base
//! is parameterised by [`ElfKind`] (already covering AArch32 / AArch64 for the
//! header / section / reloc / abs32 logic) and exposes the sorted executable
//! section headers, so an architecture finishes `parse` by walking
//! `exec_headers` itself (see `intel.rs`).

#![allow(
    clippy::ptr_arg,
    clippy::new_without_default,
    clippy::manual_map,
    clippy::len_zero,
    clippy::manual_is_multiple_of,
    clippy::needless_return,
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::vec_init_then_push,
    clippy::single_match,
    clippy::question_mark,
    clippy::manual_range_contains,
    clippy::match_like_matches_macro,
    unused_braces
)]

use vstd::prelude::*;

pub mod arm;
pub mod disassembler_elf;
pub mod intel;
pub mod reloc_elf;
pub mod type_elf;

use crate::pe::abs32_utils::Bitness;
use crate::sort::sort;
#[cfg(verus_keep_ghost)]
use crate::sort::{lemma_sorted_spec, sorted_spec};

verus! {

use type_elf::*;

/// The architecture + ELF class (`Elf32IntelTraits`, `Elf64IntelTraits`,
/// `ElfAArch32Traits`, `ElfAArch64Traits`) as a plain enum.
#[derive(Clone, Copy, PartialEq, Eq)]
#[derive(Debug)]
pub enum ElfKind {
    X86,
    X64,
    AArch32,
    AArch64,
}

impl ElfKind {
    pub fn is64(self) -> (r: bool) {
        match self {
            ElfKind::X86 | ElfKind::AArch32 => false,
            ElfKind::X64 | ElfKind::AArch64 => true,
        }
    }

    pub fn bitness(self) -> (r: Bitness) {
        if self.is64() {
            Bitness::Bit64
        } else {
            Bitness::Bit32
        }
    }

    pub fn identification_class(self) -> (r: u8) {
        if self.is64() {
            ELFCLASS64
        } else {
            ELFCLASS32
        }
    }

    pub fn machine(self) -> (r: u16) {
        match self {
            ElfKind::X86 => EM_386,
            ElfKind::X64 => EM_X86_64,
            ElfKind::AArch32 => EM_ARM,
            ElfKind::AArch64 => EM_AARCH64,
        }
    }

    pub fn rel_type(self) -> (r: u32) {
        match self {
            ElfKind::X86 => R_386_RELATIVE,
            ElfKind::X64 => R_X86_64_RELATIVE,
            ElfKind::AArch32 => R_ARM_RELATIVE,
            ElfKind::AArch64 => R_AARCH64_RELATIVE,
        }
    }

    /// `kVAWidth` (also `sizeof(Elf_Rel::r_offset)`).
    pub fn va_width(self) -> (r: u32)
        ensures
            r == 4 || r == 8,
    {
        if self.is64() {
            8
        } else {
            4
        }
    }

    pub fn shdr_size(self) -> (r: usize)
        ensures
            r == 40 || r == 64,
    {
        if self.is64() {
            ELF64_SHDR_SIZE
        } else {
            ELF32_SHDR_SIZE
        }
    }

    pub fn phdr_size(self) -> (r: usize)
        ensures
            r == 32 || r == 56,
    {
        if self.is64() {
            ELF64_PHDR_SIZE
        } else {
            ELF32_PHDR_SIZE
        }
    }

    pub fn rel_size(self) -> (r: usize) {
        if self.is64() {
            ELF64_REL_SIZE
        } else {
            ELF32_REL_SIZE
        }
    }

    pub fn rela_size(self) -> (r: usize) {
        if self.is64() {
            ELF64_RELA_SIZE
        } else {
            ELF32_RELA_SIZE
        }
    }

    pub fn read_ehdr(self, image: &[u8], off: usize) -> (r: Option<Ehdr>) {
        if self.is64() {
            read_ehdr64(image, off)
        } else {
            read_ehdr32(image, off)
        }
    }

    pub fn read_shdr(self, image: &[u8], off: usize) -> (r: Option<Shdr>) {
        if self.is64() {
            read_shdr64(image, off)
        } else {
            read_shdr32(image, off)
        }
    }

    pub fn read_phdr(self, image: &[u8], off: usize) -> (r: Option<Phdr>) {
        if self.is64() {
            read_phdr64(image, off)
        } else {
            read_phdr32(image, off)
        }
    }
}

/// The permutation that stably sorts `keys` ascending: `r[j]` is the input
/// index of the `j`-th smallest key, ties by input index. Same trick as
/// `pe::address_translator::stable_sort_by` (pack `(key << 32) | index` into
/// `u64`, run the verified merge sort, read the index back).
pub fn stable_order(keys: &Vec<u32>) -> (r: Vec<usize>)
    requires
        keys.len() <= 0x7FFF_FFFF,
    ensures
        r.len() == keys.len(),
        forall|j: int| 0 <= j < r.len() ==> (#[trigger] r@[j]) < keys.len(),
{
    let n = keys.len();
    let mut packed: Vec<u64> = Vec::with_capacity(n);
    let mut i = 0;
    while i < n
        invariant
            i <= n,
            n == keys.len(),
            n <= 0x7FFF_FFFF,
            packed.len() == i,
            forall|j: int| 0 <= j < i ==> (#[trigger] packed@[j] & 0xFFFF_FFFF) < n,
        decreases n - i,
    {
        let k = keys[i];
        let key: u64 = ((k as u64) << 32u64) | (i as u64);
        proof {
            let kk = k as u64;
            let ii = i as u64;
            assert(((kk << 32u64) | ii) & 0xFFFF_FFFFu64 == ii) by (bit_vector)
                requires
                    kk <= 0xFFFF_FFFFu64,
                    ii <= 0xFFFF_FFFFu64,
            ;
        }
        packed.push(key);
        i += 1;
    }
    let ghost orig = packed@;
    sort::<u64>(&mut packed);
    proof {
        lemma_sorted_spec::<u64>(orig);
        broadcast use vstd::seq_lib::group_to_multiset_ensures;
        sorted_spec::<u64>(orig).to_multiset_ensures();
        orig.to_multiset_ensures();
        assert(sorted_spec::<u64>(orig).len() == orig.len());
    }
    let mut out: Vec<usize> = Vec::with_capacity(n);
    let mut j = 0;
    while j < n
        invariant
            j <= n,
            n == keys.len(),
            packed@ == sorted_spec::<u64>(orig),
            packed.len() == n,
            orig.len() == n,
            forall|a: int| 0 <= a < n ==> (#[trigger] orig[a] & 0xFFFF_FFFF) < n,
            out.len() == j,
            forall|q: int| 0 <= q < j ==> (#[trigger] out@[q]) < n,
            sorted_spec::<u64>(orig).to_multiset() == orig.to_multiset(),
        decreases n - j,
    {
        let key = packed[j];
        proof {
            broadcast use vstd::seq_lib::group_to_multiset_ensures;
            let s = sorted_spec::<u64>(orig);
            s.to_multiset_ensures();
            orig.to_multiset_ensures();
            assert(s.contains(s[j as int]));
            assert(orig.to_multiset().count(s[j as int]) > 0);
            assert(orig.contains(s[j as int]));
            let ix = choose|ix: int| 0 <= ix < orig.len() && orig[ix] == s[j as int];
            assert((orig[ix] & 0xFFFF_FFFF) < n);
        }
        let idx = (key & 0xFFFF_FFFF) as usize;
        out.push(idx);
        j += 1;
    }
    out
}

} // verus!
