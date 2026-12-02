//! Verified port of `type_elf.h`: ELF constants and little-endian header
//! readers. Like the unverified port, the packed C++ structs are read field by
//! field into normalized structs whose integers are widened to `u64`.
//! T1: every read is bounds-checked, nothing panics.

use vstd::prelude::*;

use crate::pe::type_win_pe::{read_u16, read_u32, read_u64};

verus! {

pub const EI_CLASS: usize = 4;
pub const EI_DATA: usize = 5;
pub const EI_VERSION: usize = 6;
pub const ELFCLASS32: u8 = 1;
pub const ELFCLASS64: u8 = 2;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const EM_386: u16 = 3;
pub const EM_ARM: u16 = 40;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

pub const SHT_PROGBITS: u32 = 1;
pub const SHT_RELA: u32 = 4;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_REL: u32 = 9;

pub const SHF_EXECINSTR: u64 = 4;
pub const SHF_TLS: u64 = 0x400;

pub const R_386_RELATIVE: u32 = 8;
pub const R_X86_64_RELATIVE: u32 = 8;
pub const R_ARM_RELATIVE: u32 = 23;
pub const R_AARCH64_RELATIVE: u32 = 0x403;

pub const ELF32_EHDR_SIZE: usize = 52;
pub const ELF64_EHDR_SIZE: usize = 64;
pub const ELF32_SHDR_SIZE: usize = 40;
pub const ELF64_SHDR_SIZE: usize = 64;
pub const ELF32_PHDR_SIZE: usize = 32;
pub const ELF64_PHDR_SIZE: usize = 56;
pub const ELF32_REL_SIZE: usize = 8;
pub const ELF64_REL_SIZE: usize = 16;
pub const ELF32_RELA_SIZE: usize = 12;
pub const ELF64_RELA_SIZE: usize = 24;

/// `Elf32_Ehdr` / `Elf64_Ehdr` (the fields Zucchini uses; `e_ident` is reduced
/// to the three bytes that are inspected).
#[derive(Clone, Copy)]
pub struct Ehdr {
    pub ei_class: u8,
    pub ei_data: u8,
    pub ei_version: u8,
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

/// `Elf32_Shdr` / `Elf64_Shdr` (the fields Zucchini uses).
#[derive(Clone, Copy)]
pub struct Shdr {
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_entsize: u64,
}

/// `Elf32_Phdr` / `Elf64_Phdr` (the fields Zucchini uses).
#[derive(Clone, Copy)]
pub struct Phdr {
    pub p_offset: u64,
    pub p_filesz: u64,
}

/// `Elf32_Ehdr` at `b[off..]`; `None` if it does not fit.
pub fn read_ehdr32(b: &[u8], off: usize) -> (r: Option<Ehdr>) {
    if off > b.len() || b.len() - off < ELF32_EHDR_SIZE {
        return None;
    }
    let ei_class = b[off + 4];
    let ei_data = b[off + 5];
    let ei_version = b[off + 6];
    let e_type = read_u16(b, off + 16)?;
    let e_machine = read_u16(b, off + 18)?;
    let e_version = read_u32(b, off + 20)?;
    let e_phoff = read_u32(b, off + 28)?;
    let e_shoff = read_u32(b, off + 32)?;
    let e_phentsize = read_u16(b, off + 42)?;
    let e_phnum = read_u16(b, off + 44)?;
    let e_shentsize = read_u16(b, off + 46)?;
    let e_shnum = read_u16(b, off + 48)?;
    let e_shstrndx = read_u16(b, off + 50)?;
    Some(
        Ehdr {
            ei_class,
            ei_data,
            ei_version,
            e_type,
            e_machine,
            e_version,
            e_phoff: e_phoff as u64,
            e_shoff: e_shoff as u64,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        },
    )
}

/// `Elf64_Ehdr` at `b[off..]`; `None` if it does not fit.
pub fn read_ehdr64(b: &[u8], off: usize) -> (r: Option<Ehdr>) {
    if off > b.len() || b.len() - off < ELF64_EHDR_SIZE {
        return None;
    }
    let ei_class = b[off + 4];
    let ei_data = b[off + 5];
    let ei_version = b[off + 6];
    let e_type = read_u16(b, off + 16)?;
    let e_machine = read_u16(b, off + 18)?;
    let e_version = read_u32(b, off + 20)?;
    let e_phoff = read_u64(b, off + 32)?;
    let e_shoff = read_u64(b, off + 40)?;
    let e_phentsize = read_u16(b, off + 54)?;
    let e_phnum = read_u16(b, off + 56)?;
    let e_shentsize = read_u16(b, off + 58)?;
    let e_shnum = read_u16(b, off + 60)?;
    let e_shstrndx = read_u16(b, off + 62)?;
    Some(
        Ehdr {
            ei_class,
            ei_data,
            ei_version,
            e_type,
            e_machine,
            e_version,
            e_phoff,
            e_shoff,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        },
    )
}

/// `Elf32_Shdr` at `b[off..]` (the whole 40-byte entry must fit).
pub fn read_shdr32(b: &[u8], off: usize) -> (r: Option<Shdr>) {
    if off > b.len() || b.len() - off < ELF32_SHDR_SIZE {
        return None;
    }
    let sh_type = read_u32(b, off + 4)?;
    let sh_flags = read_u32(b, off + 8)?;
    let sh_addr = read_u32(b, off + 12)?;
    let sh_offset = read_u32(b, off + 16)?;
    let sh_size = read_u32(b, off + 20)?;
    let sh_entsize = read_u32(b, off + 36)?;
    Some(
        Shdr {
            sh_type,
            sh_flags: sh_flags as u64,
            sh_addr: sh_addr as u64,
            sh_offset: sh_offset as u64,
            sh_size: sh_size as u64,
            sh_entsize: sh_entsize as u64,
        },
    )
}

/// `Elf64_Shdr` at `b[off..]` (the whole 64-byte entry must fit).
pub fn read_shdr64(b: &[u8], off: usize) -> (r: Option<Shdr>) {
    if off > b.len() || b.len() - off < ELF64_SHDR_SIZE {
        return None;
    }
    let sh_type = read_u32(b, off + 4)?;
    let sh_flags = read_u64(b, off + 8)?;
    let sh_addr = read_u64(b, off + 16)?;
    let sh_offset = read_u64(b, off + 24)?;
    let sh_size = read_u64(b, off + 32)?;
    let sh_entsize = read_u64(b, off + 56)?;
    Some(Shdr { sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_entsize })
}

/// `Elf32_Phdr` at `b[off..]` (the whole 32-byte entry must fit).
pub fn read_phdr32(b: &[u8], off: usize) -> (r: Option<Phdr>) {
    if off > b.len() || b.len() - off < ELF32_PHDR_SIZE {
        return None;
    }
    let p_offset = read_u32(b, off + 4)?;
    let p_filesz = read_u32(b, off + 16)?;
    Some(Phdr { p_offset: p_offset as u64, p_filesz: p_filesz as u64 })
}

/// `Elf64_Phdr` at `b[off..]` (the whole 56-byte entry must fit).
pub fn read_phdr64(b: &[u8], off: usize) -> (r: Option<Phdr>) {
    if off > b.len() || b.len() - off < ELF64_PHDR_SIZE {
        return None;
    }
    let p_offset = read_u64(b, off + 8)?;
    let p_filesz = read_u64(b, off + 32)?;
    Some(Phdr { p_offset, p_filesz })
}

} // verus!
