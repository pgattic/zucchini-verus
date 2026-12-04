//! The verified apply-side routing layer (Phase 8, `docs/PHASE8.md`): exe type
//! code -> parser/bitness, aggregated reference groups, reader and writer
//! dispatch over the verified `pe::win32`, `elf::intel` and `elf::arm`
//! disassemblers. Everything here is plain verified Rust (T1: total, no panics,
//! no overflow). The link between this exec code and the uninterpreted model
//! `dm_*` is *not* proven; it is the single assumption in `disasm_link.rs`.

#![allow(clippy::manual_ok_err)]

use vstd::prelude::*;

use crate::disasm_model::{Reference, RefTraits};
use crate::dex::disassembler::DisassemblerDex;
use crate::dex::writer::DexWriter;
use crate::elf::arm::DisassemblerElfArm;
use crate::elf::disassembler_elf::ElfWriter;
use crate::elf::intel::DisassemblerElfIntel;
use crate::pe::win32::{DisassemblerWin32, ReferenceWriter};
use crate::ztf::disassembler_ztf::{DisassemblerZtf, ZtfWriter};

verus! {

/// `ExecutableType` codes (`exe_type_to_u32`, little-endian ASCII tags).
pub const EXE_NOOP: u32 = 0x704F_6F4E;
pub const EXE_WIN32_X86: u32 = 0x3638_7850;
pub const EXE_WIN32_X64: u32 = 0x3436_7850;
pub const EXE_ELF_X86: u32 = 0x3638_7845;
pub const EXE_ELF_X64: u32 = 0x3436_7845;
pub const EXE_ELF_AARCH32: u32 = 0x3233_4145;
pub const EXE_ELF_AARCH64: u32 = 0x3436_4145;
pub const EXE_DEX: u32 = 0x2058_4544;
pub const EXE_ZTF: u32 = 0x2046_545A;

/// The parsed disassembler of one kind. `NoOp` carries only the image size
/// (`DisassemblerNoOp`: no groups, no references, writes are no-ops).
pub enum Inner {
    NoOp(usize),
    Win32(DisassemblerWin32),
    ElfIntel(DisassemblerElfIntel),
    ElfArm(DisassemblerElfArm),
    Dex(DisassemblerDex),
    Ztf(DisassemblerZtf),
}

/// A disassembler of any supported type, with the ghost identity
/// `(exe, parsed image)` that the `Disasm` contract talks about.
pub struct VerifiedDisassembler {
    pub exe: u32,
    pub img: Ghost<Seq<u8>>,
    pub inner: Inner,
}

impl VerifiedDisassembler {
    /// `MakeDisassemblerOfType` plus `size()`: `None` for unknown/unsupported
    /// codes (Dex, Unknown, garbage) and for images that do not parse.
    /// `NoOp` always parses with `size() == image.len()`.
    pub fn make(exe: u32, image: &[u8]) -> (r: Option<(Self, usize)>)
        ensures
            r matches Some((d, _)) ==> d.exe == exe && d.img@ == image@,
    {
        if exe == EXE_NOOP {
            let n = image.len();
            return Some((VerifiedDisassembler { exe, img: Ghost(image@), inner: Inner::NoOp(n) }, n));
        }
        if exe == EXE_WIN32_X86 || exe == EXE_WIN32_X64 {
            return match DisassemblerWin32::parse(image, exe == EXE_WIN32_X64) {
                Some(d) => {
                    let n = d.size();
                    Some((VerifiedDisassembler { exe, img: Ghost(image@), inner: Inner::Win32(d) }, n))
                },
                None => None,
            };
        }
        if exe == EXE_ELF_X86 || exe == EXE_ELF_X64 {
            return match DisassemblerElfIntel::parse(image, exe == EXE_ELF_X64) {
                Some(d) => {
                    let n = d.size();
                    Some((VerifiedDisassembler { exe, img: Ghost(image@), inner: Inner::ElfIntel(d) }, n))
                },
                None => None,
            };
        }
        if exe == EXE_DEX {
            return match DisassemblerDex::parse(image) {
                Some(d) => {
                    let n = d.size();
                    Some((VerifiedDisassembler { exe, img: Ghost(image@), inner: Inner::Dex(d) }, n))
                },
                None => None,
            };
        }
        if exe == EXE_ELF_AARCH32 || exe == EXE_ELF_AARCH64 {
            return match DisassemblerElfArm::parse(image, exe == EXE_ELF_AARCH64) {
                Some(d) => {
                    let n = d.size();
                    Some((VerifiedDisassembler { exe, img: Ghost(image@), inner: Inner::ElfArm(d) }, n))
                },
                None => None,
            };
        }
        if exe == EXE_ZTF {
            return match DisassemblerZtf::parse(image) {
                Some(d) => {
                    let n = d.size();
                    Some((VerifiedDisassembler { exe, img: Ghost(image@), inner: Inner::Ztf(d) }, n))
                },
                None => None,
            };
        }
        None
    }

    /// `MakeReferenceGroups()` (tags only; `width` is not used by apply).
    pub fn groups(&self) -> (r: Vec<RefTraits>) {
        let mut out: Vec<RefTraits> = Vec::new();
        match &self.inner {
            Inner::NoOp(_) => {},
            Inner::Win32(d) => {
                let g = d.reference_groups();
                let mut i: usize = 0;
                while i < g.len()
                    invariant
                        i <= g.len(),
                    decreases g.len() - i,
                {
                    out.push(RefTraits { type_tag: g[i].type_tag, pool_tag: g[i].pool_tag });
                    i += 1;
                }
            },
            Inner::ElfIntel(d) => {
                let g = d.reference_groups();
                let mut i: usize = 0;
                while i < g.len()
                    invariant
                        i <= g.len(),
                    decreases g.len() - i,
                {
                    out.push(RefTraits { type_tag: g[i].type_tag, pool_tag: g[i].pool_tag });
                    i += 1;
                }
            },
            Inner::Dex(d) => {
                let g = d.reference_groups();
                let mut i: usize = 0;
                while i < g.len()
                    invariant
                        i <= g.len(),
                    decreases g.len() - i,
                {
                    out.push(RefTraits { type_tag: g[i].type_tag, pool_tag: g[i].pool_tag });
                    i += 1;
                }
            },
            Inner::ElfArm(d) => {
                let g = d.reference_groups();
                let mut i: usize = 0;
                while i < g.len()
                    invariant
                        i <= g.len(),
                    decreases g.len() - i,
                {
                    out.push(RefTraits { type_tag: g[i].type_tag, pool_tag: g[i].pool_tag });
                    i += 1;
                }
            },
            Inner::Ztf(d) => {
                let g = d.reference_groups();
                let mut i: usize = 0;
                while i < g.len()
                    invariant
                        i <= g.len(),
                    decreases g.len() - i,
                {
                    out.push(RefTraits { type_tag: g[i].type_tag, pool_tag: g[i].pool_tag });
                    i += 1;
                }
            },
        }
        out
    }

    /// Drained reader over `[lo, hi)`; `None` where C++ would abort.
    pub fn read(&mut self, tag: u8, lo: u32, hi: u32) -> (r: Option<Vec<Reference>>)
        ensures
            final(self).exe == old(self).exe,
            final(self).img@ == old(self).img@,
    {
        let res = match &mut self.inner {
            Inner::NoOp(_) => Ok(Vec::new()),
            Inner::Win32(d) => d.try_read_references(tag, lo, hi),
            Inner::ElfIntel(d) => d.try_read_references(tag, lo, hi),
            Inner::ElfArm(d) => d.try_read_references(tag, lo, hi),
            Inner::Dex(d) => d.try_read_references(tag, lo, hi),
            Inner::Ztf(d) => d.try_read_references(tag, lo, hi),
        };
        match res {
            Ok(v) => Some(v),
            Err(_) => None,
        }
    }

    /// A fresh writer for `tag` on `cur`, `put_next` for each reference in
    /// order; `false` on the first failure.
    pub fn write(&mut self, tag: u8, cur: &mut [u8], refs: &[Reference]) -> (ok: bool)
        ensures
            final(self).exe == old(self).exe,
            final(self).img@ == old(self).img@,
    {
        match &mut self.inner {
            Inner::NoOp(_) => true,
            Inner::Win32(d) => {
                let mut w: ReferenceWriter = d.make_writer(tag);
                let mut i: usize = 0;
                while i < refs.len()
                    invariant
                        i <= refs.len(),
                    decreases refs.len() - i,
                {
                    if w.put_next(cur, refs[i]).is_err() {
                        return false;
                    }
                    i += 1;
                }
                true
            },
            Inner::ElfIntel(d) => {
                let mut w: ElfWriter = d.make_writer(tag);
                let mut i: usize = 0;
                while i < refs.len()
                    invariant
                        i <= refs.len(),
                    decreases refs.len() - i,
                {
                    if w.put_next(cur, refs[i]).is_err() {
                        return false;
                    }
                    i += 1;
                }
                true
            },
            Inner::Dex(d) => {
                let mut w: DexWriter = d.make_writer(tag);
                let mut i: usize = 0;
                while i < refs.len()
                    invariant
                        i <= refs.len(),
                    decreases refs.len() - i,
                {
                    if w.put_next(cur, refs[i]).is_err() {
                        return false;
                    }
                    i += 1;
                }
                true
            },
            Inner::ElfArm(d) => {
                let mut w: ElfWriter = d.make_writer(tag);
                let mut i: usize = 0;
                while i < refs.len()
                    invariant
                        i <= refs.len(),
                    decreases refs.len() - i,
                {
                    if w.put_next(cur, refs[i]).is_err() {
                        return false;
                    }
                    i += 1;
                }
                true
            },
            Inner::Ztf(d) => {
                let mut w: ZtfWriter = d.make_writer(tag);
                let mut i: usize = 0;
                while i < refs.len()
                    invariant
                        i <= refs.len(),
                    decreases refs.len() - i,
                {
                    if w.put_next(cur, refs[i]).is_err() {
                        return false;
                    }
                    i += 1;
                }
                true
            },
        }
    }
}

} // verus!
