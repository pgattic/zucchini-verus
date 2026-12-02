//! Port of `DisassemblerElfArm<TRAITS>`, `UnverifiedElfAArch32` and
//! `UnverifiedElfAArch64` from `disassembler_elf.{h,cc}`, on top of the
//! [`DisassemblerElf`] base and the ARM utilities.
//!
//! Reference groups (type tag == pool-ordered index):
//!
//! * AArch32: reloc(0, width 4, pool 0), abs32(1, width 4, pool 1), then rel32
//!   pool 2: A24(2, w4), T8(3, w2), T11(4, w2), T20(5, w4), T24(6, w4).
//! * AArch64: reloc(0, width 8), abs32(1, width 8), rel32 pool 2:
//!   Immd14(2), Immd19(3), Immd26(4), all width 4.
//!
//! The rel32 groups have a mixer (`MakeMixRel32`), see
//! [`DisassemblerElfArm::make_mixer`].

use crate::status::{Error, Status};
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag, INVALID_OFFSET};

use super::abs32_utils::Bitness;
use super::address_translator::Rva;
use super::arm_utils::*;
use super::elf::{is_target_offset_in_elf_section_list, DisassemblerElf, ElfArch, ElfTraits};
use super::rel32_finder::{Abs32GapFinder, Rel32Finder, Rel32Scanner};
use super::rel32_utils_arm::{Rel32MixerArm, Rel32ReaderArm, Rel32WriterArm, ReferenceMixer};
use super::type_elf::*;
use super::win32::ReferenceWriter;
use super::ReferenceTypeTraits;

/// `ArmReferencePool`.
pub const POOL_RELOC: u8 = 0;
pub const POOL_ABS32: u8 = 1;
pub const POOL_REL32: u8 = 2;

/// `AArch32ReferenceType` / `AArch64ReferenceType` (the first rel32 tag is
/// `TYPE_REL32_FIRST`; the rest follow in address type order).
pub const TYPE_RELOC: u8 = 0;
pub const TYPE_ABS32: u8 = 1;
pub const TYPE_REL32_FIRST: u8 = 2;

/// `kAArch32BitCondAlwaysDensityThreshold`.
const AARCH32_BIT_COND_ALWAYS_DENSITY_THRESHOLD: f64 = 0.4;

/// Number of entries of `rel32_locations_table_` (`kTypeCount`).
const TABLE_SIZE: usize = 5;

/// `ElfAArch32Traits`.
#[derive(Debug, Clone, Copy)]
pub struct ElfAArch32Traits;
/// `ElfAArch64Traits`.
#[derive(Debug, Clone, Copy)]
pub struct ElfAArch64Traits;

impl ElfTraits for ElfAArch32Traits {
    const BITNESS: Bitness = Bitness::Bit32;
    const IDENTIFICATION_CLASS: u8 = ELFCLASS32;
    const EXE_TYPE: ExecutableType = ExecutableType::ElfAArch32;
    const MACHINE_VALUE: u16 = EM_ARM;
    const REL_TYPE: u32 = R_ARM_RELATIVE;
    const VA_WIDTH: u32 = 4;
    const SHDR_SIZE: usize = ELF32_SHDR_SIZE;
    const PHDR_SIZE: usize = ELF32_PHDR_SIZE;
    const REL_SIZE: usize = ELF32_REL_SIZE;
    const RELA_SIZE: usize = ELF32_RELA_SIZE;
    const R_OFFSET_SIZE: u32 = 4;
    fn read_ehdr(image: &[u8], off: usize) -> Option<Ehdr> {
        read_ehdr32(image, off)
    }
    fn read_shdr(image: &[u8], off: usize) -> Option<Shdr> {
        read_shdr32(image, off)
    }
    fn read_phdr(image: &[u8], off: usize) -> Option<Phdr> {
        read_phdr32(image, off)
    }
}

impl ElfTraits for ElfAArch64Traits {
    const BITNESS: Bitness = Bitness::Bit64;
    const IDENTIFICATION_CLASS: u8 = ELFCLASS64;
    const EXE_TYPE: ExecutableType = ExecutableType::ElfAArch64;
    const MACHINE_VALUE: u16 = EM_AARCH64;
    const REL_TYPE: u32 = R_AARCH64_RELATIVE;
    const VA_WIDTH: u32 = 8;
    const SHDR_SIZE: usize = ELF64_SHDR_SIZE;
    const PHDR_SIZE: usize = ELF64_PHDR_SIZE;
    const REL_SIZE: usize = ELF64_REL_SIZE;
    const RELA_SIZE: usize = ELF64_RELA_SIZE;
    const R_OFFSET_SIZE: u32 = 8;
    fn read_ehdr(image: &[u8], off: usize) -> Option<Ehdr> {
        read_ehdr64(image, off)
    }
    fn read_shdr(image: &[u8], off: usize) -> Option<Shdr> {
        read_shdr64(image, off)
    }
    fn read_phdr(image: &[u8], off: usize) -> Option<Phdr> {
        read_phdr64(image, off)
    }
}

/// Marker for ARM traits: selects AArch32 vs AArch64.
pub trait ElfArmTraits: ElfTraits {
    const AARCH32: bool;
}
impl ElfArmTraits for ElfAArch32Traits {
    const AARCH32: bool = true;
}
impl ElfArmTraits for ElfAArch64Traits {
    const AARCH32: bool = false;
}

/// `UnverifiedElfAArch32::IsExecSectionThumb2`: heuristic distinguishing ARM
/// from THUMB2 mode for an executable section.
pub fn is_exec_section_thumb2(image: &[u8], section: &Shdr) -> bool {
    // ARM mode requires 4-byte alignment.
    if !section.sh_addr.is_multiple_of(4) || !section.sh_size.is_multiple_of(4) {
        return true;
    }
    let (Ok(first), Ok(size)) = (usize::try_from(section.sh_offset), usize::try_from(section.sh_size)) else {
        return true;
    };
    let Some(end) = first.checked_add(size).filter(|&e| e <= image.len()) else {
        return true;
    };
    // Each ARM instruction (little-endian) looks like `?? ?? ?? X?`; X = 0xE
    // ("always execute") is frequent.
    let mut num: usize = 0;
    let mut den: usize = 0;
    let mut cur = first;
    while cur < end {
        // `end - cur` is a multiple of 4, so `cur + 3` is in bounds.
        if image[cur + 3] & 0xF0 == 0xE0 {
            num += 1;
        }
        den += 1;
        cur += 4;
    }
    (num as f64) < (den as f64) * AARCH32_BIT_COND_ALWAYS_DENSITY_THRESHOLD
}

/// ARM `ParseExecSection` / `PostProcessRel32` state.
#[derive(Debug, Default)]
struct ArmArch {
    /// Sorted file offsets of rel32 locations for each rel32 address type.
    table: [Vec<Offset>; TABLE_SIZE],
}

/// Shared scan loop of `ParseExecSection` for one finder.
fn scan_section<S: Rel32Scanner>(
    base_exec: &[Shdr],
    translator: &super::address_translator::AddressTranslator,
    gaps: &mut Abs32GapFinder<'_>,
    finder: &mut Rel32Finder<'_, S>,
    get: impl Fn(&Rel32Finder<'_, S>) -> (Offset, Rva, u8),
    table: &mut [Vec<Offset>; TABLE_SIZE],
) {
    while gaps.find_next() {
        finder.set_region(gaps.gap());
        while finder.find_next() {
            let (location, target_rva, ty) = get(finder);
            let target_offset = translator.rva_to_offset(target_rva);
            if target_offset != INVALID_OFFSET {
                // For robustness, reject illegal offsets, which can arise from
                // misidentifying ARM vs. THUMB2 mode, or data as code.
                if is_target_offset_in_elf_section_list(base_exec, target_offset) {
                    finder.accept();
                    // `ty` < TABLE_SIZE by construction of the address types.
                    if let Some(v) = table.get_mut(ty as usize) {
                        v.push(location);
                    }
                }
            }
        }
    }
}

impl<T: ElfArmTraits> ElfArch<T> for ArmArch {
    fn parse_exec_section(&mut self, base: &DisassemblerElf<T>, section: &Shdr) {
        let (Ok(begin), Ok(size)) = (usize::try_from(section.sh_offset), usize::try_from(section.sh_size)) else {
            return;
        };
        let end = match begin.checked_add(size) {
            Some(e) if e <= base.image().len() => e,
            _ => return,
        };
        let mut gaps = Abs32GapFinder::new((begin, end), base.abs32_locations(), T::VA_WIDTH as usize);
        let translator = base.translator();
        if T::AARCH32 {
            let thumb2 = is_exec_section_thumb2(base.image(), section);
            let mut finder = Rel32Finder::new_aarch32(base.image(), translator, thumb2);
            scan_section(
                base.exec_headers(),
                translator,
                &mut gaps,
                &mut finder,
                |f| {
                    let r = f.rel32();
                    (r.location, r.target_rva, r.addr_type.to_u8())
                },
                &mut self.table,
            );
        } else {
            let mut finder = Rel32Finder::new_aarch64(base.image(), translator);
            scan_section(
                base.exec_headers(),
                translator,
                &mut gaps,
                &mut finder,
                |f| {
                    let r = f.rel32();
                    (r.location, r.target_rva, r.addr_type.to_u8())
                },
                &mut self.table,
            );
        }
    }

    fn post_process_rel32(&mut self) {
        for v in self.table.iter_mut() {
            v.sort_unstable();
            v.shrink_to_fit();
        }
    }
}

/// `DisassemblerElfArm<TRAITS>` (AArch32 or AArch64 by `T`).
#[derive(Debug, Clone)]
pub struct DisassemblerElfArm<T: ElfArmTraits> {
    base: DisassemblerElf<T>,
    rel32_locations_table: [Vec<Offset>; TABLE_SIZE],
}

#[doc(hidden)]
pub type UnverifiedElfAArch32 = DisassemblerElfArm<ElfAArch32Traits>;
#[doc(hidden)]
pub type UnverifiedElfAArch64 = DisassemblerElfArm<ElfAArch64Traits>;

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// Number of rel32 address types.
fn num_rel32_types<T: ElfArmTraits>() -> u8 {
    if T::AARCH32 {
        5
    } else {
        3
    }
}

impl<T: ElfArmTraits> DisassemblerElfArm<T> {
    /// `Disassembler::Make<...>`: `None` if `image` is not a valid ELF of this kind.
    pub fn parse(image: &[u8]) -> Option<Self> {
        let mut arch = ArmArch::default();
        let base = DisassemblerElf::<T>::parse(image, &mut arch)?;
        Some(DisassemblerElfArm { base, rel32_locations_table: arch.table })
    }

    pub fn base(&self) -> &DisassemblerElf<T> {
        &self.base
    }

    pub fn rel32_locations(&self, addr_type: usize) -> &[Offset] {
        self.rel32_locations_table.get(addr_type).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// `IsTargetOffsetInExecSection`.
    pub fn is_target_offset_in_exec_section(&self, offset: Offset) -> bool {
        is_target_offset_in_elf_section_list(self.base.exec_headers(), offset)
    }

    pub fn size(&self) -> usize {
        self.base.size()
    }

    pub fn exe_type(&self) -> ExecutableType {
        T::EXE_TYPE
    }

    pub fn num_equivalence_iterations(&self) -> i32 {
        self.base.num_equivalence_iterations()
    }

    /// `MakeReferenceGroups`.
    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        let mut v = vec![
            ReferenceTypeTraits {
                width: T::R_OFFSET_SIZE,
                type_tag: TypeTag(TYPE_RELOC),
                pool_tag: PoolTag(POOL_RELOC),
            },
            ReferenceTypeTraits {
                width: T::VA_WIDTH,
                type_tag: TypeTag(TYPE_ABS32),
                pool_tag: PoolTag(POOL_ABS32),
            },
        ];
        let widths: &[u32] = if T::AARCH32 { &[4, 2, 2, 4, 4] } else { &[4, 4, 4] };
        for (i, &width) in widths.iter().enumerate() {
            v.push(ReferenceTypeTraits {
                width,
                type_tag: TypeTag(TYPE_REL32_FIRST + i as u8),
                pool_tag: PoolTag(POOL_REL32),
            });
        }
        v
    }

    /// Maps a rel32 type tag to its address type index.
    fn rel32_index(type_tag: TypeTag) -> Option<u8> {
        let t = type_tag.value();
        if t >= TYPE_REL32_FIRST && t - TYPE_REL32_FIRST < num_rel32_types::<T>() {
            Some(t - TYPE_REL32_FIRST)
        } else {
            None
        }
    }

    fn read_rel32<A: ArmAddrTraits>(&self, idx: usize, lo: Offset, hi: Offset) -> Vec<Reference> {
        let mut reader = Rel32ReaderArm::<A>::new(
            self.base.translator(),
            self.base.image(),
            &self.rel32_locations_table[idx],
            lo,
            hi,
        );
        let mut v = Vec::new();
        while let Some(r) = reader.get_next() {
            v.push(r);
        }
        v
    }

    /// References of `type_tag` in `[lo, hi)`. `Err` where C++ would abort;
    /// unknown tags yield no references.
    pub fn try_read_references(
        &mut self,
        type_tag: TypeTag,
        lo: Offset,
        hi: Offset,
    ) -> Result<Vec<Reference>, Error> {
        if lo > hi {
            return Err(fatal("reader: lo > hi"));
        }
        match type_tag.value() {
            TYPE_RELOC => return self.base.read_relocs(lo, hi),
            TYPE_ABS32 => return self.base.read_abs32(lo, hi),
            _ => {}
        }
        let Some(i) = Self::rel32_index(type_tag) else {
            return Ok(Vec::new());
        };
        let idx = i as usize;
        Ok(if T::AARCH32 {
            match i {
                0 => self.read_rel32::<AddrTraitsA24>(idx, lo, hi),
                1 => self.read_rel32::<AddrTraitsT8>(idx, lo, hi),
                2 => self.read_rel32::<AddrTraitsT11>(idx, lo, hi),
                3 => self.read_rel32::<AddrTraitsT20>(idx, lo, hi),
                _ => self.read_rel32::<AddrTraitsT24>(idx, lo, hi),
            }
        } else {
            match i {
                0 => self.read_rel32::<AddrTraitsImmd14>(idx, lo, hi),
                1 => self.read_rel32::<AddrTraitsImmd19>(idx, lo, hi),
                _ => self.read_rel32::<AddrTraitsImmd26>(idx, lo, hi),
            }
        })
    }

    /// `MakeWrite*`.
    pub fn make_writer(&mut self, type_tag: TypeTag) -> ReferenceWriter {
        match type_tag.value() {
            TYPE_RELOC => return ReferenceWriter::ElfReloc(self.base.make_reloc_writer()),
            TYPE_ABS32 => return self.base.make_abs32_writer(),
            _ => {}
        }
        let Some(i) = Self::rel32_index(type_tag) else {
            return ReferenceWriter::Empty;
        };
        let t = self.base.translator().clone();
        if T::AARCH32 {
            match i {
                0 => ReferenceWriter::ArmA24(Rel32WriterArm::new(t)),
                1 => ReferenceWriter::ArmT8(Rel32WriterArm::new(t)),
                2 => ReferenceWriter::ArmT11(Rel32WriterArm::new(t)),
                3 => ReferenceWriter::ArmT20(Rel32WriterArm::new(t)),
                _ => ReferenceWriter::ArmT24(Rel32WriterArm::new(t)),
            }
        } else {
            match i {
                0 => ReferenceWriter::ArmImmd14(Rel32WriterArm::new(t)),
                1 => ReferenceWriter::ArmImmd19(Rel32WriterArm::new(t)),
                _ => ReferenceWriter::ArmImmd26(Rel32WriterArm::new(t)),
            }
        }
    }

    /// `ReferenceGroup::GetMixer` (`MakeMixRel32`): a mixer for rel32 types,
    /// `None` for reloc and abs32. `src_image` is the old image, `dst_image`
    /// the new one.
    pub fn make_mixer<'a>(
        &self,
        type_tag: TypeTag,
        src_image: &'a [u8],
        dst_image: &'a [u8],
    ) -> Option<Box<dyn ReferenceMixer + 'a>> {
        let i = Self::rel32_index(type_tag)?;
        Some(if T::AARCH32 {
            match i {
                0 => Box::new(Rel32MixerArm::<AddrTraitsA24>::new(src_image, dst_image)),
                1 => Box::new(Rel32MixerArm::<AddrTraitsT8>::new(src_image, dst_image)),
                2 => Box::new(Rel32MixerArm::<AddrTraitsT11>::new(src_image, dst_image)),
                3 => Box::new(Rel32MixerArm::<AddrTraitsT20>::new(src_image, dst_image)),
                _ => Box::new(Rel32MixerArm::<AddrTraitsT24>::new(src_image, dst_image)),
            }
        } else {
            match i {
                0 => Box::new(Rel32MixerArm::<AddrTraitsImmd14>::new(src_image, dst_image)),
                1 => Box::new(Rel32MixerArm::<AddrTraitsImmd19>::new(src_image, dst_image)),
                _ => Box::new(Rel32MixerArm::<AddrTraitsImmd26>::new(src_image, dst_image)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::elf::quick_detect_elf;
    use crate::disasm::Disassembler;

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
    }

    fn put(img: &mut [u8], at: usize, bytes: &[u8]) {
        img[at..at + bytes.len()].copy_from_slice(bytes);
    }

    #[test]
    fn quick_detect_arm() {
        let both = |img: &[u8]| {
            (quick_detect_elf::<ElfAArch32Traits>(img), quick_detect_elf::<ElfAArch64Traits>(img))
        };
        assert_eq!(both(&[]), (false, false));
        assert_eq!(both(&hex("7F 45 4C 46 01 01 01 00 00 00 00 00 00 00 00 00")), (false, false));
        let mut h32 = vec![0u8; ELF32_EHDR_SIZE];
        h32[..16].copy_from_slice(&hex("7F 45 4C 46 01 01 01 00 00 00 00 00 00 00 00 00"));
        put(&mut h32, 16, &ET_EXEC.to_le_bytes());
        put(&mut h32, 18, &EM_ARM.to_le_bytes());
        put(&mut h32, 20, &1u32.to_le_bytes());
        put(&mut h32, 46, &(ELF32_SHDR_SIZE as u16).to_le_bytes());
        assert_eq!(both(&h32), (true, false));
        assert!(!quick_detect_elf::<super::super::elf::Elf32IntelTraits>(&h32));
        let mut h64 = vec![0u8; ELF64_EHDR_SIZE];
        h64[..16].copy_from_slice(&hex("7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00"));
        put(&mut h64, 16, &ET_DYN.to_le_bytes());
        put(&mut h64, 18, &EM_AARCH64.to_le_bytes());
        put(&mut h64, 20, &1u32.to_le_bytes());
        put(&mut h64, 58, &(ELF64_SHDR_SIZE as u16).to_le_bytes());
        assert_eq!(both(&h64), (false, true));
    }

    /// Minimal ELF32 (little endian): .shstrtab, .text (exec, rva 0x1000, offset 0x280,
    /// 0x20 bytes filled with `fill`), .data with an abs32 slot holding rva 0x1008, and a
    /// `.rel.dyn` with one R_ARM_RELATIVE entry for it. Sections at 0x100.
    fn build_arm32(fill: &[u8; 4], code: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut img = vec![0u8; 0x400];
        img[..16].copy_from_slice(&hex("7F 45 4C 46 01 01 01 00 00 00 00 00 00 00 00 00"));
        put(&mut img, 16, &ET_DYN.to_le_bytes());
        put(&mut img, 18, &EM_ARM.to_le_bytes());
        put(&mut img, 20, &1u32.to_le_bytes());
        put(&mut img, 28, &0x34u32.to_le_bytes()); // e_phoff
        put(&mut img, 32, &0x100u32.to_le_bytes()); // e_shoff
        put(&mut img, 42, &(ELF32_PHDR_SIZE as u16).to_le_bytes());
        put(&mut img, 44, &0u16.to_le_bytes());
        put(&mut img, 46, &(ELF32_SHDR_SIZE as u16).to_le_bytes());
        put(&mut img, 48, &5u16.to_le_bytes()); // e_shnum
        put(&mut img, 50, &1u16.to_le_bytes()); // e_shstrndx
        let shdr = |img: &mut Vec<u8>, i: usize, ty: u32, flags: u32, addr: u32, off: u32, size: u32, ent: u32| {
            let b = 0x100 + i * ELF32_SHDR_SIZE;
            put(img, b + 4, &ty.to_le_bytes());
            put(img, b + 8, &flags.to_le_bytes());
            put(img, b + 12, &addr.to_le_bytes());
            put(img, b + 16, &off.to_le_bytes());
            put(img, b + 20, &size.to_le_bytes());
            put(img, b + 36, &ent.to_le_bytes());
        };
        shdr(&mut img, 1, 3, 0, 0, 0x240, 8, 0);
        shdr(&mut img, 2, SHT_PROGBITS, SHF_EXECINSTR as u32, 0x1000, 0x280, 0x20, 0);
        shdr(&mut img, 3, SHT_PROGBITS, 0, 0x2000, 0x2C0, 0x10, 0);
        shdr(&mut img, 4, SHT_REL, 0, 0x3000, 0x300, 8, 8);
        let mut at = 0x280;
        while at < 0x2A0 {
            put(&mut img, at, fill);
            at += 4;
        }
        for (off, bytes) in code {
            put(&mut img, *off, bytes);
        }
        put(&mut img, 0x2C0, &0x1008u32.to_le_bytes());
        put(&mut img, 0x300, &0x2000u32.to_le_bytes());
        put(&mut img, 0x304, &(R_ARM_RELATIVE).to_le_bytes());
        img
    }

    #[test]
    fn aarch32_arm_mode() {
        // BL at rva 0x1004: target = rva + 8 + 4 * 1 = 0x1010. Everything else is
        // `mov r0, r0` (cond AL), so the section is classified as ARM mode.
        let img = build_arm32(&[0x00, 0x00, 0xA0, 0xE1], &[(0x284, vec![0x01, 0x00, 0x00, 0xEB])]);
        let mut d = UnverifiedElfAArch32::parse(&img).unwrap();
        let hdr = d.base().exec_headers()[0];
        assert!(!is_exec_section_thumb2(d.base().image(), &hdr));
        assert_eq!(d.exe_type(), ExecutableType::ElfAArch32);
        assert!(UnverifiedElfAArch64::parse(&img).is_none());
        assert_eq!(d.rel32_locations(0), &[0x284]);
        for t in 1..5 {
            assert!(d.rel32_locations(t).is_empty());
        }
        let tags: Vec<_> = d.reference_groups().iter().map(|g| (g.width, g.type_tag.value(), g.pool_tag.value())).collect();
        assert_eq!(
            tags,
            vec![(4, 0, 0), (4, 1, 1), (4, 2, 2), (2, 3, 2), (2, 4, 2), (4, 5, 2), (4, 6, 2)]
        );
        let n = d.size() as u32;
        let rel = d.try_read_references(TypeTag(2), 0, n).unwrap();
        assert_eq!(rel, vec![Reference { location: 0x284, target: 0x290 }]);
        let abs = d.try_read_references(TypeTag(TYPE_ABS32), 0, n).unwrap();
        assert_eq!(abs, vec![Reference { location: 0x2C0, target: 0x288 }]);
        let relocs = d.try_read_references(TypeTag(TYPE_RELOC), 0, n).unwrap();
        assert_eq!(relocs, vec![Reference { location: 0x300, target: 0x2C0 }]);
        for t in 3..7 {
            assert!(d.try_read_references(TypeTag(t), 0, n).unwrap().is_empty());
        }
        assert!(d.try_read_references(TypeTag(7), 0, n).unwrap().is_empty());
        // Writer keeps the condition / opcode bits and rewrites the displacement.
        let mut copy = img.clone();
        let mut w = d.make_writer(TypeTag(2));
        w.put_next(&mut copy, Reference { location: 0x284, target: 0x28C }).unwrap();
        assert_eq!(&copy[0x284..0x288], &[0x00, 0x00, 0x00, 0xEB]);
        // Mixer: old displacement with the new instruction's other bits.
        let mut newi = img.clone();
        put(&mut newi, 0x284, &[0x07, 0x00, 0x00, 0xEA]); // B with a different disp
        let mixer = d.make_mixer(TypeTag(2), &img, &newi).unwrap();
        let mixed = mixer.mix(0x284, 0x284).unwrap();
        assert_eq!(mixed.as_slice(), &[0x01, 0x00, 0x00, 0xEA]);
        assert!(d.make_mixer(TypeTag(TYPE_ABS32), &img, &newi).is_none());
        assert!(d.make_mixer(TypeTag(TYPE_RELOC), &img, &newi).is_none());
        assert!(d.make_mixer(TypeTag(7), &img, &newi).is_none());
        // Via the enum.
        let mut e = Disassembler::make(&img, ExecutableType::ElfAArch32).unwrap();
        assert_eq!(e.reference_groups().len(), 7);
        assert!(e.make_mixer(TypeTag(2), &img, &newi).is_some());
        assert_eq!(e.read_references(TypeTag(2), 0, n).len(), 1);
    }

    #[test]
    fn aarch32_thumb2_mode() {
        // Zero fill: no AL-conditioned words, so THUMB2. T24 BL at 0x284 (rva 0x1004):
        // hw1 0xF000, hw2 0xF804 (S=0, J1=J2=1, imm11 = 4): disp = 8 -> target 0x1004 + 4 + 8.
        let img = build_arm32(&[0, 0, 0, 0], &[(0x284, vec![0x00, 0xF0, 0x04, 0xF8])]);
        let d = UnverifiedElfAArch32::parse(&img).unwrap();
        let hdr = d.base().exec_headers()[0];
        assert!(is_exec_section_thumb2(d.base().image(), &hdr));
        assert_eq!(d.rel32_locations(4), &[0x284]);
        let mut d = d;
        let n = d.size() as u32;
        let rel = d.try_read_references(TypeTag(6), 0, n).unwrap();
        assert_eq!(rel, vec![Reference { location: 0x284, target: 0x290 }]);
        assert!(d.try_read_references(TypeTag(5), 0, n).unwrap().is_empty());
    }

    #[test]
    fn thumb2_heuristic() {
        let hdr = |addr: u64, size: u64| Shdr { sh_type: SHT_PROGBITS, sh_flags: SHF_EXECINSTR, sh_addr: addr, sh_offset: 0, sh_size: size, sh_entsize: 0 };
        // Ten words with `num` AL-conditioned ones.
        let img = |num: usize| -> Vec<u8> {
            (0..10).flat_map(|i| [0, 0, 0, if i < num { 0xE0 } else { 0x10 }]).collect()
        };
        // Threshold: num < den * 0.4 means THUMB2.
        assert!(is_exec_section_thumb2(&img(3), &hdr(0, 40)));
        assert!(!is_exec_section_thumb2(&img(4), &hdr(0, 40)));
        assert!(!is_exec_section_thumb2(&img(10), &hdr(0, 40)));
        // Misaligned address or size: THUMB2.
        assert!(is_exec_section_thumb2(&img(10), &hdr(2, 40)));
        assert!(is_exec_section_thumb2(&img(10), &hdr(0, 38)));
        // Empty section: num == den == 0, so `0 < 0` is false: ARM.
        assert!(!is_exec_section_thumb2(&img(10), &hdr(0, 0)));
    }

    /// Minimal ELF64 AArch64 with a BL, a B.cond, and a CBZ in `.text`.
    fn build_aarch64() -> Vec<u8> {
        let mut img = vec![0u8; 0x400];
        img[..16].copy_from_slice(&hex("7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00"));
        put(&mut img, 16, &ET_DYN.to_le_bytes());
        put(&mut img, 18, &EM_AARCH64.to_le_bytes());
        put(&mut img, 20, &1u32.to_le_bytes());
        put(&mut img, 32, &0x40u64.to_le_bytes());
        put(&mut img, 40, &0x100u64.to_le_bytes());
        put(&mut img, 54, &(ELF64_PHDR_SIZE as u16).to_le_bytes());
        put(&mut img, 58, &(ELF64_SHDR_SIZE as u16).to_le_bytes());
        put(&mut img, 60, &5u16.to_le_bytes());
        put(&mut img, 62, &1u16.to_le_bytes());
        let shdr = |img: &mut Vec<u8>, i: usize, ty: u32, flags: u64, addr: u64, off: u64, size: u64, ent: u64| {
            let b = 0x100 + i * ELF64_SHDR_SIZE;
            put(img, b + 4, &ty.to_le_bytes());
            put(img, b + 8, &flags.to_le_bytes());
            put(img, b + 16, &addr.to_le_bytes());
            put(img, b + 24, &off.to_le_bytes());
            put(img, b + 32, &size.to_le_bytes());
            put(img, b + 56, &ent.to_le_bytes());
        };
        shdr(&mut img, 1, 3, 0, 0, 0x240, 8, 0);
        shdr(&mut img, 2, SHT_PROGBITS, SHF_EXECINSTR, 0x1000, 0x280, 0x20, 0);
        shdr(&mut img, 3, SHT_PROGBITS, 0, 0x2000, 0x2C0, 0x10, 0);
        shdr(&mut img, 4, SHT_RELA, 0, 0x3000, 0x300, 24, 24);
        put(&mut img, 0x284, &0x9400_0003u32.to_le_bytes()); // BL +12 -> rva 0x1010
        put(&mut img, 0x288, &0x5400_0040u32.to_le_bytes()); // B.EQ +8 -> rva 0x1010
        put(&mut img, 0x28C, &0xB400_0040u32.to_le_bytes()); // CBZ x0, +8 -> rva 0x1014
        put(&mut img, 0x2C0, &0x1008u64.to_le_bytes());
        put(&mut img, 0x300, &0x2000u64.to_le_bytes());
        put(&mut img, 0x308, &(R_AARCH64_RELATIVE as u64).to_le_bytes());
        img
    }

    #[test]
    fn aarch64_parse() {
        let img = build_aarch64();
        let mut d = UnverifiedElfAArch64::parse(&img).unwrap();
        assert_eq!(d.exe_type(), ExecutableType::ElfAArch64);
        assert!(UnverifiedElfAArch32::parse(&img).is_none());
        let tags: Vec<_> = d.reference_groups().iter().map(|g| (g.width, g.type_tag.value(), g.pool_tag.value())).collect();
        assert_eq!(tags, vec![(8, 0, 0), (8, 1, 1), (4, 2, 2), (4, 3, 2), (4, 4, 2)]);
        let n = d.size() as u32;
        assert_eq!(d.try_read_references(TypeTag(4), 0, n).unwrap(), vec![Reference { location: 0x284, target: 0x290 }]);
        assert_eq!(d.try_read_references(TypeTag(3), 0, n).unwrap(), vec![Reference { location: 0x288, target: 0x290 }, Reference { location: 0x28C, target: 0x294 }]);
        assert!(d.try_read_references(TypeTag(2), 0, n).unwrap().is_empty());
        let abs = d.try_read_references(TypeTag(TYPE_ABS32), 0, n).unwrap();
        assert_eq!(abs, vec![Reference { location: 0x2C0, target: 0x288 }]);
        let relocs = d.try_read_references(TypeTag(TYPE_RELOC), 0, n).unwrap();
        assert_eq!(relocs, vec![Reference { location: 0x300, target: 0x2C0 }]);
        // Mixer for Immd26: displacement from old into the new opcode (BL -> B).
        let mut newi = img.clone();
        put(&mut newi, 0x284, &0x1400_0001u32.to_le_bytes());
        let m = d.make_mixer(TypeTag(4), &img, &newi).unwrap().mix(0x284, 0x284).unwrap();
        assert_eq!(m.as_slice(), &0x1400_0003u32.to_le_bytes());
        let mut copy = img.clone();
        d.make_writer(TypeTag(4)).put_next(&mut copy, Reference { location: 0x284, target: 0x294 }).unwrap();
        assert_eq!(&copy[0x284..0x288], &0x9400_0004u32.to_le_bytes());
        // Detection order and sizes.
        assert_eq!(crate::disasm::detect_elf(&img, 16), Some((ExecutableType::ElfAArch64, 0x318)));
    }

    #[test]
    fn no_panic_on_damage() {
        for img in [build_aarch64(), build_arm32(&[0x00, 0x00, 0xA0, 0xE1], &[(0x284, vec![1, 0, 0, 0xEB])])] {
            for n in 0..img.len() {
                let _ = UnverifiedElfAArch32::parse(&img[..n]);
                let _ = UnverifiedElfAArch64::parse(&img[..n]);
            }
            let mut x = 11u32;
            for _ in 0..4000 {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                let mut m = img.clone();
                let pos = (x >> 8) as usize % m.len();
                m[pos] ^= (x >> 3) as u8 | 1;
                if let Some(mut d) = UnverifiedElfAArch64::parse(&m) {
                    let n = d.size() as u32;
                    for t in 0..6 {
                        let _ = d.try_read_references(TypeTag(t), 0, n);
                    }
                }
                if let Some(mut d) = UnverifiedElfAArch32::parse(&m) {
                    let n = d.size() as u32;
                    for t in 0..8 {
                        let _ = d.try_read_references(TypeTag(t), 0, n);
                    }
                }
            }
        }
    }
}
