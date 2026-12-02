//! Shared helpers for the `arm_*` tests: PRNG, address-type dispatch into the
//! unverified port's generic `ArmAddrTraits`, translator construction, ELF
//! section walk.
#![allow(dead_code)]

use zucchini::disasm::address_translator as pt;
use zucchini::disasm::arm_utils as pa;
use zucchini::disasm::arm_utils::ArmAddrTraits;
use zucchini_verified::arm::utils::ArmAddrType;
use zucchini_verified::pe::address_translator as vt;

pub struct Rng(pub u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn u32(&mut self) -> u32 {
        (self.next() >> 32) as u32
    }
    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
    /// A u32 biased towards small / boundary values.
    pub fn val(&mut self) -> u32 {
        match self.below(10) {
            0 => u32::MAX - self.below(40) as u32,
            1 => self.below(40) as u32,
            2 => 0x8000_0000u32.wrapping_add(self.below(40) as u32).wrapping_sub(20),
            3 => (self.u32() & 0xFFFF) << self.below(16),
            _ => self.u32(),
        }
    }
}

pub const ALL: [ArmAddrType; 8] = [
    ArmAddrType::A24,
    ArmAddrType::T8,
    ArmAddrType::T11,
    ArmAddrType::T20,
    ArmAddrType::T24,
    ArmAddrType::Immd14,
    ArmAddrType::Immd19,
    ArmAddrType::Immd26,
];

pub fn width(t: ArmAddrType) -> usize {
    match t {
        ArmAddrType::T8 | ArmAddrType::T11 => 2,
        _ => 4,
    }
}

pub trait CodeConv: Copy {
    fn from32(v: u32) -> Self;
    fn to32(self) -> u32;
}
impl CodeConv for u16 {
    fn from32(v: u32) -> u16 {
        v as u16
    }
    fn to32(self) -> u32 {
        self as u32
    }
}
impl CodeConv for u32 {
    fn from32(v: u32) -> u32 {
        v
    }
    fn to32(self) -> u32 {
        self
    }
}

/// Binds the port's `ArmAddrTraits` type for `$t` as `$T` and evaluates `$body`.
#[macro_export]
macro_rules! with_port {
    ($t:expr, $T:ident => $body:expr) => {{
        use zucchini::disasm::arm_utils as __pa;
        use zucchini_verified::arm::utils::ArmAddrType as __V;
        match $t {
            __V::A24 => {
                type $T = __pa::AddrTraitsA24;
                $body
            }
            __V::T8 => {
                type $T = __pa::AddrTraitsT8;
                $body
            }
            __V::T11 => {
                type $T = __pa::AddrTraitsT11;
                $body
            }
            __V::T20 => {
                type $T = __pa::AddrTraitsT20;
                $body
            }
            __V::T24 => {
                type $T = __pa::AddrTraitsT24;
                $body
            }
            __V::Immd14 => {
                type $T = __pa::AddrTraitsImmd14;
                $body
            }
            __V::Immd19 => {
                type $T = __pa::AddrTraitsImmd19;
                $body
            }
            __V::Immd26 => {
                type $T = __pa::AddrTraitsImmd26;
                $body
            }
        }
    }};
}

pub fn align_u32(a: zucchini_verified::arm::utils::ArmAlign) -> u32 {
    zucchini_verified::arm::utils::align_val(a)
}

pub fn p_decode(t: ArmAddrType, code: u32) -> Option<(u32, i32)> {
    with_port!(t, T => {
        <T as ArmAddrTraits>::decode(CodeConv::from32(code)).map(|(a, d)| (a.value(), d))
    })
}
pub fn p_encode(t: ArmAddrType, disp: i32, code: u32) -> Option<u32> {
    with_port!(t, T => {
        <T as ArmAddrTraits>::encode(disp, CodeConv::from32(code)).map(CodeConv::to32)
    })
}
pub fn p_read(t: ArmAddrType, rva: u32, code: u32) -> Option<u32> {
    with_port!(t, T => <T as ArmAddrTraits>::read(rva, CodeConv::from32(code)))
}
pub fn p_write(t: ArmAddrType, rva: u32, target: u32, code: u32) -> Option<u32> {
    with_port!(t, T => {
        <T as ArmAddrTraits>::write(rva, target, CodeConv::from32(code)).map(CodeConv::to32)
    })
}
pub fn p_fetch(t: ArmAddrType, image: &[u8], idx: usize) -> Option<u32> {
    with_port!(t, T => <T as ArmAddrTraits>::fetch(image, idx).map(CodeConv::to32))
}
pub fn p_store(t: ArmAddrType, image: &mut [u8], idx: usize, code: u32) -> bool {
    with_port!(t, T => <T as ArmAddrTraits>::store(image, idx, CodeConv::from32(code)))
}

pub fn v_decode(t: ArmAddrType, code: u32) -> Option<(u32, i32)> {
    zucchini_verified::arm::utils::decode(t, code).map(|(a, d)| (align_u32(a), d))
}

// Keep the unused import warnings quiet.
pub fn _touch() {
    let _ = pa::get_thumb2_instruction_size(0);
}

pub fn to_port_unit(u: &vt::Unit) -> pt::Unit {
    pt::Unit {
        offset_begin: u.offset_begin,
        offset_size: u.offset_size,
        rva_begin: u.rva_begin,
        rva_size: u.rva_size,
    }
}

/// Builds the port and the verified translator from the same units.
pub fn translators(units: &[vt::Unit]) -> (pt::AddressTranslator, vt::AddressTranslator) {
    let mut p = pt::AddressTranslator::new();
    let mut v = vt::AddressTranslator::new();
    let ps = p.initialize(units.iter().map(to_port_unit).collect());
    let vs = v.initialize(units.to_vec());
    assert_eq!(ps == pt::TranslatorStatus::Success, vs == vt::TranslatorStatus::Success);
    (p, v)
}

/// A random single-unit translator over `[0, size)` with a random RVA base.
pub fn simple_translators(rng: &mut Rng, size: u32) -> (pt::AddressTranslator, vt::AddressTranslator) {
    let rva_begin = match rng.below(4) {
        0 => 0,
        1 => 0x1000 * rng.below(0x100) as u32,
        2 => (rng.u32() & 0x7FFF_FFFF).saturating_sub(size),
        _ => 0x7FFF_FFFFu32.saturating_sub(size) - (rng.u32() & 0x7F),
    };
    translators(&[vt::Unit { offset_begin: 0, offset_size: size, rva_begin, rva_size: size }])
}

// ---- minimal ELF section walk ----

pub struct ElfText {
    pub offset: usize,
    pub size: usize,
    pub addr: u32,
}

fn rd(b: &[u8], off: usize, n: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(n)?)?;
    let mut v = 0u64;
    for (i, x) in s.iter().enumerate() {
        v |= (*x as u64) << (8 * i);
    }
    Some(v)
}

/// Locates `.text` (ELF32 / ELF64, little endian).
pub fn elf_text(b: &[u8]) -> Option<ElfText> {
    if b.get(..4)? != b"\x7fELF" {
        return None;
    }
    let is64 = b[4] == 2;
    let (shoff, shentsize, shnum, shstrndx) = if is64 {
        (rd(b, 0x28, 8)?, rd(b, 0x3A, 2)?, rd(b, 0x3C, 2)?, rd(b, 0x3E, 2)?)
    } else {
        (rd(b, 0x20, 4)?, rd(b, 0x2E, 2)?, rd(b, 0x30, 2)?, rd(b, 0x32, 2)?)
    };
    let sh = |i: u64| shoff as usize + (i * shentsize) as usize;
    let (strtab_off, _) = {
        let o = sh(shstrndx);
        if is64 {
            (rd(b, o + 0x18, 8)? as usize, rd(b, o + 0x20, 8)? as usize)
        } else {
            (rd(b, o + 0x10, 4)? as usize, rd(b, o + 0x14, 4)? as usize)
        }
    };
    for i in 0..shnum {
        let o = sh(i);
        let name_idx = rd(b, o, 4)? as usize;
        let name_start = strtab_off + name_idx;
        let name = b.get(name_start..name_start + 6)?;
        if name == b".text\0" {
            return Some(if is64 {
                ElfText {
                    addr: rd(b, o + 0x10, 8)? as u32,
                    offset: rd(b, o + 0x18, 8)? as usize,
                    size: rd(b, o + 0x20, 8)? as usize,
                }
            } else {
                ElfText {
                    addr: rd(b, o + 0x0C, 4)? as u32,
                    offset: rd(b, o + 0x10, 4)? as usize,
                    size: rd(b, o + 0x14, 4)? as usize,
                }
            });
        }
    }
    None
}

pub fn elf_file(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var("ZUCCHINI_ELF_TESTDATA").ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

pub const ELF_FIXTURES: [&str; 5] = [
    "aarch64/coreutils/bin/coreutils",
    "aarch64/hello/bin/hello",
    "armv7l/coreutils/bin/coreutils",
    "armv7l/gnused/bin/sed",
    "armv7l/gnugrep/bin/grep",
];
