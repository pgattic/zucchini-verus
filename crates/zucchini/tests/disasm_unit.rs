//! Ports of the in-file unit tests of the former unverified ELF / ELF ARM /
//! Win32 disassemblers, retargeted at the verified implementation through the
//! adapter API in `zucchini::disasm` (`win32_verified`, `elf_verified`,
//! `Disassembler`) and the verified crate's public items.

use zucchini::disasm::elf_verified::{
    is_exec_section_thumb2, DisassemblerElfAArch32, DisassemblerElfAArch64, DisassemblerElfX64, DisassemblerElfX86,
    TYPE_ABS32, TYPE_RELOC,
};
use zucchini::disasm::win32_verified::{detect_win32, quick_detect_win32, DisassemblerWin32};
use zucchini::disasm::{detect_elf, Disassembler};
use zucchini::types::{ExecutableType, Reference, TypeTag};
use zucchini_verified::elf::disassembler_elf::{is_target_offset_in_elf_section_list, quick_detect_elf as vquick};
use zucchini_verified::elf::type_elf::*;
use zucchini_verified::elf::ElfKind;
use zucchini_verified::pe::type_win_pe::*;

const TYPE_REL32: u8 = 2;

fn put(img: &mut [u8], at: usize, bytes: &[u8]) {
    img[at..at + bytes.len()].copy_from_slice(bytes);
}

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
}

// ---------------------------------------------------------------------------
// ELF (x86 / x64): `disassembler_elf_unittest.cc` ports
// ---------------------------------------------------------------------------

/// Renders `[lo, hi)` as '.' (not in list) / '*' (in list).
fn render(sorted: &[(u64, u64)], lo: u32, hi: u32) -> String {
    for i in 1..sorted.len() {
        if sorted[i].0 < sorted[i - 1].0 + sorted[i - 1].1 {
            return "(Bad input)".into();
        }
    }
    let l: Vec<Shdr> = sorted
        .iter()
        .map(|&(sh_offset, sh_size)| Shdr { sh_type: SHT_PROGBITS, sh_flags: SHF_EXECINSTR, sh_addr: 0, sh_offset, sh_size, sh_entsize: 0 })
        .collect();
    (lo..hi).map(|o| if is_target_offset_in_elf_section_list(&l, o) { '*' } else { '.' }).collect()
}

#[test]
fn is_target_offset_in_section_list() {
    assert_eq!("..........", render(&[], 0, 10));
    assert_eq!("*.........", render(&[(0, 1)], 0, 10));
    assert_eq!("...*......", render(&[(3, 1)], 0, 10));
    assert_eq!("...****...", render(&[(3, 4)], 0, 10));
    assert_eq!("...****...", render(&[(10003, 4)], 10000, 10010));
    assert_eq!("...********...", render(&[(3, 4), (7, 4)], 0, 14));
    assert_eq!("...****.****...", render(&[(3, 4), (8, 4)], 0, 15));
    assert_eq!("...****..****...", render(&[(3, 4), (9, 4)], 0, 16));
    assert_eq!("..****...*****..", render(&[(2, 4), (9, 5)], 0, 16));
    assert_eq!("...***......***..", render(&[(3, 3), (12, 3)], 0, 17));
    assert_eq!(
        "..**.**.*.*...*.*.**...**.*.**.*..",
        render(
            &[(2, 2), (5, 2), (8, 1), (10, 1), (14, 1), (16, 1), (18, 2), (23, 2), (26, 1), (28, 2), (31, 1)],
            0,
            34
        )
    );
    assert_eq!(
        "..*****.****.***.**.*..",
        render(&[(137, 5), (143, 4), (148, 3), (152, 2), (155, 1)], 135, 158)
    );
    assert_eq!(
        "..***************..",
        render(&[(137, 5), (142, 4), (146, 3), (149, 2), (151, 1)], 135, 154)
    );
    assert_eq!("..*******************************..", render(&[(2002, 31)], 2000, 2035));
    assert_eq!("..********************************..", render(&[(5002, 32)], 5000, 5036));
    assert_eq!("..*********************************..", render(&[(8002, 33)], 8000, 8037));
    assert_eq!(
        "..*****************.***********..",
        render(&[(9876543, 8), (9876551, 9), (9876561, 11)], 9876541, 9876574)
    );
    assert_eq!(
        "**************************************************",
        render(&[(100, 1000000)], 5000, 5050)
    );
    assert_eq!(
        ".........................*************************",
        render(&[(100, 1000000)], 75, 125)
    );
    assert_eq!(
        "*************************.........................",
        render(&[(100, 1000000)], 1000075, 1000125)
    );
    assert_eq!(".....*.....", render(&[(1000000000, 1)], 999999995, 1000000006));
}


#[test]
fn quick_detect() {
    let both = |img: &[u8]| (vquick(img, ElfKind::X86), vquick(img, ElfKind::X64));
    assert_eq!(both(&[]), (false, false));
    assert_eq!(both(&hex("DE AD")), (false, false));
    assert_eq!(both(&hex("7F 45 4C 46")), (false, false));
    assert_eq!(both(&hex("7F 45 4C 46 01 01 01 00 00 00 00 00 00 00 00 00")), (false, false));
    assert_eq!(both(&[0u8; ELF32_EHDR_SIZE]), (false, false));
    // Pseudo-random bytes.
    let mut x = 0x1234_5678u32;
    let rnd: Vec<u8> = (0..ELF32_EHDR_SIZE)
        .map(|_| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 24) as u8
        })
        .collect();
    assert_eq!(both(&rnd), (false, false));

    let mut h32 = vec![0u8; ELF32_EHDR_SIZE];
    h32[..16].copy_from_slice(&hex("7F 45 4C 46 01 01 01 00 00 00 00 00 00 00 00 00"));
    h32[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    h32[18..20].copy_from_slice(&EM_386.to_le_bytes());
    h32[20..24].copy_from_slice(&1u32.to_le_bytes());
    h32[46..48].copy_from_slice(&(ELF32_SHDR_SIZE as u16).to_le_bytes());
    assert_eq!(both(&h32), (true, false));

    let mut h64 = vec![0u8; ELF64_EHDR_SIZE];
    h64[..16].copy_from_slice(&hex("7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00"));
    h64[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    h64[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    h64[20..24].copy_from_slice(&1u32.to_le_bytes());
    h64[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
    assert_eq!(both(&h64), (false, true));
}

/// Minimal x64 ELF: one exec section (with a `call rel32`), a reloc
/// section holding one R_X86_64_RELATIVE entry pointing at an abs64 slot
/// in a data section, and a string table.
fn build_x64() -> Vec<u8> {
    let mut img = vec![0u8; 0x400];
    // Header.
    img[..16].copy_from_slice(&hex("7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00"));
    img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&0x100u64.to_le_bytes()); // e_shoff
    img[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    img[56..58].copy_from_slice(&0u16.to_le_bytes());
    img[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
    img[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum
    img[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx
    let shdr = |img: &mut Vec<u8>, i: usize, ty: u32, flags: u64, addr: u64, off: u64, size: u64, ent: u64| {
        let b = 0x100 + i * ELF64_SHDR_SIZE;
        img[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
        img[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
        img[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
        img[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
        img[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
        img[b + 56..b + 64].copy_from_slice(&ent.to_le_bytes());
    };
    // 0: null. 1: strtab @0x240 (size 8, ends with NUL). 2: .text.
    // 3: .data. 4: .rela.dyn.
    shdr(&mut img, 1, 3, 0, 0, 0x240, 8, 0);
    shdr(&mut img, 2, SHT_PROGBITS, SHF_EXECINSTR, 0x1000, 0x280, 0x20, 0);
    shdr(&mut img, 3, SHT_PROGBITS, 0, 0x2000, 0x2C0, 0x10, 0);
    shdr(&mut img, 4, SHT_RELA, 0, 0x3000, 0x300, 24, 24);
    // .text: call +0x10 at rva 0x1004 -> target rva 0x1019.. keep inside.
    img[0x284] = 0xE8;
    img[0x285..0x289].copy_from_slice(&0x0Bu32.to_le_bytes());
    // .data: abs64 at 0x2C0 holding rva 0x1008.
    img[0x2C0..0x2C8].copy_from_slice(&0x1008u64.to_le_bytes());
    // .rela.dyn: r_offset = 0x2000, type RELATIVE.
    img[0x300..0x308].copy_from_slice(&0x2000u64.to_le_bytes());
    img[0x308..0x310].copy_from_slice(&8u64.to_le_bytes());
    img
}

#[test]
fn parse_x64() {
    let img = build_x64();
    assert!(vquick(&img, ElfKind::X64));
    let mut d = DisassemblerElfX64::parse(&img).unwrap();
    // 0x300 + 24 is the end of the last data-carrying section.
    assert_eq!(d.size(), 0x318);
    assert_eq!(d.exe_type(), ExecutableType::ElfX64);
    assert!(DisassemblerElfX86::parse(&img).is_none());
    assert_eq!(d.base().abs32_locations.as_slice(), &[0x2C0]);
    assert_eq!(d.rel32_locations(), &[0x285]);
    let g = d.reference_groups();
    assert_eq!((g[0].width, g[1].width, g[2].width), (8, 8, 4));
    let n = d.size() as u32;
    let relocs = d.try_read_references(TypeTag(TYPE_RELOC), 0, n).unwrap();
    assert_eq!(relocs, vec![Reference { location: 0x300, target: 0x2C0 }]);
    let abs = d.try_read_references(TypeTag(TYPE_ABS32), 0, n).unwrap();
    assert_eq!(abs, vec![Reference { location: 0x2C0, target: 0x288 }]);
    let rel = d.try_read_references(TypeTag(TYPE_REL32), 0, n).unwrap();
    assert_eq!(rel, vec![Reference { location: 0x285, target: 0x294 }]);
    // Writers round-trip.
    let mut copy = img.clone();
    let mut w = d.make_writer(TypeTag(TYPE_ABS32));
    w.put_next(&mut copy, Reference { location: 0x2C0, target: 0x28A }).unwrap();
    assert_eq!(&copy[0x2C0..0x2C8], &0x100Au64.to_le_bytes());
    let mut w = d.make_writer(TypeTag(TYPE_REL32));
    w.put_next(&mut copy, Reference { location: 0x285, target: 0x28D }).unwrap();
    assert_eq!(&copy[0x285..0x289], &4u32.to_le_bytes());
    let mut w = d.make_writer(TypeTag(TYPE_RELOC));
    w.put_next(&mut copy, Reference { location: 0x300, target: 0x2C8 }).unwrap();
    assert_eq!(&copy[0x300..0x308], &0x2008u64.to_le_bytes());
    // Truncations, bit flips never panic.
    for n in 0..img.len() {
        let _ = DisassemblerElfX64::parse(&img[..n]);
    }
    let mut x = 7u32;
    for _ in 0..3000 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        let mut m = img.clone();
        let pos = (x >> 8) as usize % m.len();
        m[pos] ^= (x >> 3) as u8 | 1;
        if let Some(mut d) = DisassemblerElfX64::parse(&m) {
            let n = d.size() as u32;
            for t in 0..3 {
                let _ = d.try_read_references(TypeTag(t), 0, n);
            }
        }
    }
}

#[test]
fn detect_and_make() {
    let img = build_x64();
    assert_eq!(detect_elf(&img, 16), Some((ExecutableType::ElfX64, 0x318)));
    assert_eq!(detect_elf(&img, 0x319), None);
    assert!(Disassembler::make(&img, ExecutableType::ElfX64).is_some());
    assert!(Disassembler::make(&img, ExecutableType::ElfX86).is_none());
}

// ---------------------------------------------------------------------------
// ELF ARM (AArch32 / AArch64)
// ---------------------------------------------------------------------------




#[test]
fn quick_detect_arm() {
    let both = |img: &[u8]| {
        (vquick(img, ElfKind::AArch32), vquick(img, ElfKind::AArch64))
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
    assert!(!vquick(&h32, ElfKind::X86));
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
    let mut d = DisassemblerElfAArch32::parse(&img).unwrap();
    let hdr = d.base().exec_headers[0];
    assert!(!is_exec_section_thumb2(&d.base().image, &hdr));
    assert_eq!(d.exe_type(), ExecutableType::ElfAArch32);
    assert!(DisassemblerElfAArch64::parse(&img).is_none());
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
    let d = DisassemblerElfAArch32::parse(&img).unwrap();
    let hdr = d.base().exec_headers[0];
    assert!(is_exec_section_thumb2(&d.base().image, &hdr));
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
    let mut d = DisassemblerElfAArch64::parse(&img).unwrap();
    assert_eq!(d.exe_type(), ExecutableType::ElfAArch64);
    assert!(DisassemblerElfAArch32::parse(&img).is_none());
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
    assert_eq!(detect_elf(&img, 16), Some((ExecutableType::ElfAArch64, 0x318)));
}

#[test]
fn no_panic_on_damage() {
    for img in [build_aarch64(), build_arm32(&[0x00, 0x00, 0xA0, 0xE1], &[(0x284, vec![1, 0, 0, 0xEB])])] {
        for n in 0..img.len() {
            let _ = DisassemblerElfAArch32::parse(&img[..n]);
            let _ = DisassemblerElfAArch64::parse(&img[..n]);
        }
        let mut x = 11u32;
        for _ in 0..4000 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut m = img.clone();
            let pos = (x >> 8) as usize % m.len();
            m[pos] ^= (x >> 3) as u8 | 1;
            if let Some(mut d) = DisassemblerElfAArch64::parse(&m) {
                let n = d.size() as u32;
                for t in 0..6 {
                    let _ = d.try_read_references(TypeTag(t), 0, n);
                }
            }
            if let Some(mut d) = DisassemblerElfAArch32::parse(&m) {
                let n = d.size() as u32;
                for t in 0..8 {
                    let _ = d.try_read_references(TypeTag(t), 0, n);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Win32
// ---------------------------------------------------------------------------


/// Builds a tiny PE with one code section. `x64` selects the layout.
fn build_pe(x64: bool, code: &[u8], reloc: &[u8]) -> Vec<u8> {
    let opt_size = if x64 { OPTIONAL_HEADER_64_SIZE } else { OPTIONAL_HEADER_32_SIZE };
    let data_dir_base = if x64 { DATA_DIR_BASE_64 } else { DATA_DIR_BASE_32 };
    let mut img = vec![0u8; 0x40];
    img[0] = b'M';
    img[1] = b'Z';
    img[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    img.extend_from_slice(b"PE\0\0");
    // COFF header.
    let mut coff = vec![0u8; FILE_HEADER_SIZE];
    coff[2..4].copy_from_slice(&2u16.to_le_bytes()); // two sections
    coff[16..18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    img.extend_from_slice(&coff);
    let mut opt = vec![0u8; opt_size];
    opt[0..2].copy_from_slice(&(if x64 { 0x20Bu16 } else { 0x10B }).to_le_bytes());
    if x64 {
        opt[0x18..0x20].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    } else {
        opt[0x1C..0x20].copy_from_slice(&0x0040_0000u32.to_le_bytes());
    }
    opt[0x38..0x3C].copy_from_slice(&0x4000u32.to_le_bytes());
    let ndirs_off = if x64 { 0x6C } else { 0x5C };
    opt[ndirs_off..ndirs_off + 4].copy_from_slice(&16u32.to_le_bytes());
    let reloc_dir = data_dir_base + 5 * 8;
    opt[reloc_dir..reloc_dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    opt[reloc_dir + 4..reloc_dir + 8].copy_from_slice(&(reloc.len() as u32).to_le_bytes());
    img.extend_from_slice(&opt);
    let code_off = 0x200u32;
    let reloc_off = code_off + code.len() as u32;
    let section = |va: u32, vsize: u32, off: u32, size: u32, ch: u32| {
        let mut s = vec![0u8; SECTION_HEADER_SIZE];
        s[8..12].copy_from_slice(&vsize.to_le_bytes());
        s[12..16].copy_from_slice(&va.to_le_bytes());
        s[16..20].copy_from_slice(&size.to_le_bytes());
        s[20..24].copy_from_slice(&off.to_le_bytes());
        s[36..40].copy_from_slice(&ch.to_le_bytes());
        s
    };
    img.extend(section(0x1000, code.len() as u32, code_off, code.len() as u32, CODE_CHARACTERISTICS));
    img.extend(section(0x2000, reloc.len() as u32, reloc_off, reloc.len() as u32, IMAGE_SCN_MEM_READ));
    img.resize(code_off as usize, 0);
    img.extend_from_slice(code);
    img.extend_from_slice(reloc);
    img
}

#[test]
fn parse_and_rel32_x86() {
    // call +0 at rva 0x1000: target = 0x1005.
    let code = [0xE8, 0, 0, 0, 0, 0x90, 0x90, 0x90];
    let reloc = [0u8; 0];
    let img = build_pe(false, &code, &reloc);
    assert!(quick_detect_win32(&img));
    let mut d = DisassemblerWin32::parse(&img, ExecutableType::Win32X86).unwrap();
    assert_eq!(d.size(), img.len());
    assert!(DisassemblerWin32::parse(&img, ExecutableType::Win32X64).is_none());
    assert_eq!(d.rel32_locations(), &[0x201]);
    let refs = d.try_read_references(TypeTag(TYPE_REL32), 0, img.len() as u32).unwrap();
    assert_eq!(refs, vec![Reference { location: 0x201, target: 0x205 }]);
    // Writer round trip.
    let mut copy = img.clone();
    let mut w = d.make_writer(TypeTag(TYPE_REL32));
    w.put_next(&mut copy, Reference { location: 0x201, target: 0x207 }).unwrap();
    assert_eq!(&copy[0x201..0x205], &[2, 0, 0, 0]);
    assert_eq!(detect_win32(&img, 1), Some((ExecutableType::Win32X86, img.len())));
    assert_eq!(detect_win32(&img, img.len() + 1), None);
}

#[test]
fn parse_x64_and_reject_garbage() {
    let code = [0xFF, 0x15, 0, 0, 0, 0, 0x90, 0x90];
    let img = build_pe(true, &code, &[]);
    let mut d = DisassemblerWin32::parse(&img, ExecutableType::Win32X64).unwrap();
    assert_eq!(d.rel32_locations(), &[0x202]);
    assert!(DisassemblerWin32::parse(&img, ExecutableType::Win32X86).is_none());
    assert_eq!(d.num_equivalence_iterations(), 2);
    assert_eq!(d.reference_groups().len(), 3);
    assert_eq!(d.reference_groups()[1].width, 8);
    // Truncations never panic.
    for n in 0..img.len() {
        let _ = DisassemblerWin32::parse(&img[..n], ExecutableType::Win32X64);
        let _ = DisassemblerWin32::parse(&img[..n], ExecutableType::Win32X86);
    }
}

#[test]
fn reloc_abs32() {
    // abs32 at code offset 0x201 holds 0x00401005 (rva 0x1005); a reloc entry
    // (type 3) in the .reloc section points at rva 0x1001.
    let code = [0x90, 0x05, 0x10, 0x40, 0x00, 0x90, 0x90, 0x90];
    let reloc = [0x00, 0x10, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x30, 0x00, 0x00];
    let mut img = build_pe(false, &code, &reloc);
    // The abs32 location is at offset 0x201 (rva 0x1001).
    let mut d = DisassemblerWin32::parse(&img, ExecutableType::Win32X86).unwrap();
    let relocs = d.try_read_references(TypeTag(TYPE_RELOC), 0, img.len() as u32).unwrap();
    assert_eq!(relocs, vec![Reference { location: 0x208 + 8, target: 0x201 }]);
    assert_eq!(d.abs32_locations(), &[0x201]);
    let abs = d.try_read_references(TypeTag(TYPE_ABS32), 0, img.len() as u32).unwrap();
    assert_eq!(abs, vec![Reference { location: 0x201, target: 0x205 }]);
    let mut w = d.make_writer(TypeTag(TYPE_ABS32));
    w.put_next(&mut img, Reference { location: 0x201, target: 0x207 }).unwrap();
    assert_eq!(&img[0x201..0x205], &0x0040_1007u32.to_le_bytes());
    let mut wr = d.make_writer(TypeTag(TYPE_RELOC));
    wr.put_next(&mut img, Reference { location: 0x210, target: 0x203 }).unwrap();
    assert_eq!(&img[0x210..0x212], &[0x03, 0x30]);
}
