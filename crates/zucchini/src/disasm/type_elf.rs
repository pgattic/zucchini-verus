//! Port of `type_elf.h`: ELF constants and (little-endian) header layouts.
//!
//! The C++ code reinterprets packed structs in place. Here the layouts are
//! read field by field into normalized structs ([`Ehdr`], [`Shdr`], [`Phdr`])
//! whose integer fields are widened to `u64`, so one code path serves both
//! `Elf32` and `Elf64`.

use super::type_win_pe::{read_u16, read_u32, read_u64};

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

pub const SHF_EXECINSTR: u64 = 1 << 2;
pub const SHF_TLS: u64 = 1 << 10;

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

/// `Elf32_Ehdr` / `Elf64_Ehdr` (the fields Zucchini uses).
#[derive(Debug, Clone, Copy)]
pub struct Ehdr {
    pub e_ident: [u8; 16],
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shdr {
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_entsize: u64,
}

/// `Elf32_Phdr` / `Elf64_Phdr` (the fields Zucchini uses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Phdr {
    pub p_offset: u64,
    pub p_filesz: u64,
}

pub fn read_ehdr32(b: &[u8], off: usize) -> Option<Ehdr> {
    let end = off.checked_add(ELF32_EHDR_SIZE)?;
    if end > b.len() {
        return None;
    }
    let mut e_ident = [0u8; 16];
    e_ident.copy_from_slice(&b[off..off + 16]);
    Some(Ehdr {
        e_ident,
        e_type: read_u16(b, off + 16)?,
        e_machine: read_u16(b, off + 18)?,
        e_version: read_u32(b, off + 20)?,
        e_phoff: read_u32(b, off + 28)? as u64,
        e_shoff: read_u32(b, off + 32)? as u64,
        e_phentsize: read_u16(b, off + 42)?,
        e_phnum: read_u16(b, off + 44)?,
        e_shentsize: read_u16(b, off + 46)?,
        e_shnum: read_u16(b, off + 48)?,
        e_shstrndx: read_u16(b, off + 50)?,
    })
}

pub fn read_ehdr64(b: &[u8], off: usize) -> Option<Ehdr> {
    let end = off.checked_add(ELF64_EHDR_SIZE)?;
    if end > b.len() {
        return None;
    }
    let mut e_ident = [0u8; 16];
    e_ident.copy_from_slice(&b[off..off + 16]);
    Some(Ehdr {
        e_ident,
        e_type: read_u16(b, off + 16)?,
        e_machine: read_u16(b, off + 18)?,
        e_version: read_u32(b, off + 20)?,
        e_phoff: read_u64(b, off + 32)?,
        e_shoff: read_u64(b, off + 40)?,
        e_phentsize: read_u16(b, off + 54)?,
        e_phnum: read_u16(b, off + 56)?,
        e_shentsize: read_u16(b, off + 58)?,
        e_shnum: read_u16(b, off + 60)?,
        e_shstrndx: read_u16(b, off + 62)?,
    })
}

pub fn read_shdr32(b: &[u8], off: usize) -> Option<Shdr> {
    Some(Shdr {
        sh_type: read_u32(b, off + 4)?,
        sh_flags: read_u32(b, off + 8)? as u64,
        sh_addr: read_u32(b, off + 12)? as u64,
        sh_offset: read_u32(b, off + 16)? as u64,
        sh_size: read_u32(b, off + 20)? as u64,
        sh_entsize: read_u32(b, off + 36)? as u64,
    })
}

pub fn read_shdr64(b: &[u8], off: usize) -> Option<Shdr> {
    Some(Shdr {
        sh_type: read_u32(b, off + 4)?,
        sh_flags: read_u64(b, off + 8)?,
        sh_addr: read_u64(b, off + 16)?,
        sh_offset: read_u64(b, off + 24)?,
        sh_size: read_u64(b, off + 32)?,
        sh_entsize: read_u64(b, off + 56)?,
    })
}

pub fn read_phdr32(b: &[u8], off: usize) -> Option<Phdr> {
    Some(Phdr { p_offset: read_u32(b, off + 4)? as u64, p_filesz: read_u32(b, off + 16)? as u64 })
}

pub fn read_phdr64(b: &[u8], off: usize) -> Option<Phdr> {
    Some(Phdr { p_offset: read_u64(b, off + 8)?, p_filesz: read_u64(b, off + 32)? })
}
