//! Port of `arm_utils.{h,cc}`: AArch32 (ARM / THUMB2) and AArch64 branch
//! displacement encoding, decoding and RVA translation.
//!
//! Terminology (as in C++): `instr_rva` is the RVA of an instruction, `code`
//! the instruction word as fetched from the image, `disp` the displacement
//! encoded in `code`, and `target_rva` the RVA targeted by the branch. In ARM
//! mode PC = `instr_rva + 8`, in THUMB2 mode PC = `instr_rva + 4`, and for
//! AArch64 PC = `instr_rva`.
//!
//! The C++ out-parameter functions become `Option`-returning functions:
//! `decode` returns `None` where C++ returns `kArmAlignFail`, `encode` and
//! `write` return the new code (the input is trivially "unmodified on
//! failure"), and `read` returns the target RVA. Image access is
//! bounds-checked (`fetch` returns `None`, `store` returns `false`) where C++
//! would `CHECK`.

use std::fmt::Debug;

use super::address_translator::Rva;

/// `arm_disp_t`.
pub type ArmDisp = i32;

/// `ArmAlign`. The discriminants are the C++ values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ArmAlign {
    Fail = 0,
    Align2 = 2,
    Align4 = 4,
}

impl ArmAlign {
    pub const fn value(self) -> u32 {
        self as u32
    }
}

/// `GetThumb2InstructionSize`: 4 for 32-bit THUMB2 instructions, else 2.
pub fn get_thumb2_instruction_size(code16: u16) -> usize {
    if (code16 & 0xF000) == 0xF000 || (code16 & 0xF800) == 0xE800 {
        4
    } else {
        2
    }
}

// ---- Bit helpers (`algorithm.h`), specialized to 32-bit values. ----

#[inline]
fn get_bit(v: u32, pos: u32) -> u32 {
    (v >> pos) & 1
}

/// `GetUnsignedBits<lo, hi>`.
#[inline]
fn get_unsigned_bits(v: u32, lo: u32, hi: u32) -> u32 {
    (v << (31 - hi)) >> (31 - hi + lo)
}

/// `GetSignedBits<lo, hi>`.
#[inline]
fn get_signed_bits(v: u32, lo: u32, hi: u32) -> i32 {
    ((v << (31 - hi)) as i32) >> (31 - hi + lo)
}

/// `SignExtend<pos>`: copies bit `pos` to all higher bits.
#[inline]
fn sign_extend(pos: u32, v: u32) -> i32 {
    let shift = 31 - pos;
    ((v << shift) as i32) >> shift
}

/// `SignedFit<digs>`.
#[inline]
fn signed_fit(digs: u32, v: i32) -> bool {
    v == sign_extend(digs - 1, v as u32)
}

#[inline]
fn is_misaligned(rva: Rva, align: ArmAlign) -> bool {
    // `align - 1` wraps for `Fail`, as in C++ (callers never pass `Fail`).
    (rva & align.value().wrapping_sub(1)) != 0
}

// ---- Fetch / Store ----

fn read_u16(image: &[u8], idx: usize) -> Option<u16> {
    let b = image.get(idx..idx.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(image: &[u8], idx: usize) -> Option<u32> {
    let b = image.get(idx..idx.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn write_u16(image: &mut [u8], idx: usize, v: u16) -> bool {
    match idx.checked_add(2).and_then(|e| image.get_mut(idx..e)) {
        Some(b) => {
            b.copy_from_slice(&v.to_le_bytes());
            true
        }
        None => false,
    }
}

fn write_u32(image: &mut [u8], idx: usize, v: u32) -> bool {
    match idx.checked_add(4).and_then(|e| image.get_mut(idx..e)) {
        Some(b) => {
            b.copy_from_slice(&v.to_le_bytes());
            true
        }
        None => false,
    }
}

/// `FetchArmCode32` / `FetchCode32`: little-endian 32-bit word.
pub fn fetch_arm_code32(image: &[u8], idx: usize) -> Option<u32> {
    read_u32(image, idx)
}

/// `FetchThumb2Code16`.
pub fn fetch_thumb2_code16(image: &[u8], idx: usize) -> Option<u16> {
    read_u16(image, idx)
}

/// `FetchThumb2Code32`: two little-endian halfwords, first halfword high.
pub fn fetch_thumb2_code32(image: &[u8], idx: usize) -> Option<u32> {
    let hi = read_u16(image, idx)? as u32;
    let lo = read_u16(image, idx.checked_add(2)?)? as u32;
    Some((hi << 16) | lo)
}

/// `StoreArmCode32` / `StoreCode32`. Returns `false` if out of bounds.
pub fn store_arm_code32(image: &mut [u8], idx: usize, code: u32) -> bool {
    write_u32(image, idx, code)
}

/// `StoreThumb2Code16`.
pub fn store_thumb2_code16(image: &mut [u8], idx: usize, code: u16) -> bool {
    write_u16(image, idx, code)
}

/// `StoreThumb2Code32`. Bounds are checked up front so a failure writes nothing.
pub fn store_thumb2_code32(image: &mut [u8], idx: usize, code: u32) -> bool {
    match idx.checked_add(4) {
        Some(e) if e <= image.len() => {
            write_u16(image, idx, (code >> 16) as u16) && write_u16(image, idx + 2, code as u16)
        }
        _ => false,
    }
}

// ---- RVA <-> displacement helpers ----

/// `GetArmTargetRvaFromDisp`.
pub fn get_arm_target_rva_from_disp(instr_rva: Rva, disp: ArmDisp, align: ArmAlign) -> Rva {
    let ret = instr_rva.wrapping_add(8).wrapping_add(disp as u32);
    debug_assert!(align != ArmAlign::Fail);
    ret.wrapping_sub(ret & align.value().wrapping_sub(1))
}

/// `GetThumb2TargetRvaFromDisp`.
pub fn get_thumb2_target_rva_from_disp(instr_rva: Rva, disp: ArmDisp, align: ArmAlign) -> Rva {
    let ret = instr_rva.wrapping_add(4).wrapping_add(disp as u32);
    debug_assert!(align != ArmAlign::Fail);
    ret.wrapping_sub(ret & align.value().wrapping_sub(1))
}

/// `GetArmDispFromTargetRva`: rounds the displacement up to `align`.
pub fn get_arm_disp_from_target_rva(instr_rva: Rva, target_rva: Rva, align: ArmAlign) -> ArmDisp {
    let ret = (target_rva as i32).wrapping_sub(instr_rva.wrapping_add(8) as i32);
    debug_assert!(align != ArmAlign::Fail);
    ret.wrapping_add(ret.wrapping_neg() & (align.value().wrapping_sub(1) as i32))
}

/// `GetThumb2DispFromTargetRva`.
pub fn get_thumb2_disp_from_target_rva(instr_rva: Rva, target_rva: Rva, align: ArmAlign) -> ArmDisp {
    let ret = (target_rva as i32).wrapping_sub(instr_rva.wrapping_add(4) as i32);
    debug_assert!(align != ArmAlign::Fail);
    ret.wrapping_add(ret.wrapping_neg() & (align.value().wrapping_sub(1) as i32))
}

/// `AArch64Rel32Translator::GetTargetRvaFromDisp`.
pub fn get_aarch64_target_rva_from_disp(instr_rva: Rva, disp: ArmDisp) -> Rva {
    instr_rva.wrapping_add(disp as u32)
}

/// `AArch64Rel32Translator::GetDispFromTargetRva`.
pub fn get_aarch64_disp_from_target_rva(instr_rva: Rva, target_rva: Rva) -> ArmDisp {
    target_rva.wrapping_sub(instr_rva) as i32
}

// ---- Address type enums ----

/// An address type enum with a `ADDR_NONE` sentinel.
pub trait ArmAddrType: Copy + PartialEq + Eq + Debug {
    const NONE: Self;
    fn to_u8(self) -> u8;
}

/// `AArch32Rel32Translator::AddrType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AArch32AddrType {
    None = 0xFF,
    A24 = 0,
    T8 = 1,
    T11 = 2,
    T20 = 3,
    T24 = 4,
}

impl ArmAddrType for AArch32AddrType {
    const NONE: Self = AArch32AddrType::None;
    fn to_u8(self) -> u8 {
        self as u8
    }
}

/// `AArch64Rel32Translator::AddrType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AArch64AddrType {
    None = 0xFF,
    Immd14 = 0,
    Immd19 = 1,
    Immd26 = 2,
}

impl ArmAddrType for AArch64AddrType {
    const NONE: Self = AArch64AddrType::None;
    fn to_u8(self) -> u8 {
        self as u8
    }
}

// ---- AArch32 ----

/// `DecodeA24`.
pub fn decode_a24(code32: u32) -> Option<(ArmAlign, ArmDisp)> {
    // B / BL (cond != 1111) and BLX encoding A2 (cond == 1111).
    let bits = get_unsigned_bits(code32, 24, 27);
    if bits == 0xA || bits == 0xB {
        let mut disp = get_signed_bits(code32, 0, 23) << 2;
        let cond = get_unsigned_bits(code32, 28, 31);
        if cond == 0xF {
            // BLX.
            let h = get_bit(code32, 24);
            disp |= (h << 1) as i32;
            return Some((ArmAlign::Align2, disp));
        }
        return Some((ArmAlign::Align4, disp));
    }
    None
}

/// `EncodeA24`: merges `disp` into `code32`.
pub fn encode_a24(disp: ArmDisp, code32: u32) -> Option<u32> {
    let mut t = code32;
    let bits = get_unsigned_bits(t, 24, 27);
    if bits == 0xA || bits == 0xB {
        if !signed_fit(26, disp) {
            return None;
        }
        let cond = get_unsigned_bits(t, 28, 31);
        if cond == 0xF {
            if disp % 2 != 0 {
                // BLX (encoding A2) requires 2-byte alignment.
                return None;
            }
            let h = get_bit(disp as u32, 1);
            t = (t & 0xFEFF_FFFF) | (h << 24);
        } else if disp % 4 != 0 {
            // B and BL require 4-byte alignment.
            return None;
        }
        t = (t & 0xFF00_0000) | (((disp >> 2) as u32) & 0x00FF_FFFF);
        return Some(t);
    }
    None
}

/// `ReadA24`.
pub fn read_a24(instr_rva: Rva, code32: u32) -> Option<Rva> {
    if is_misaligned(instr_rva, ArmAlign::Align4) {
        return None;
    }
    let (target_align, disp) = decode_a24(code32)?;
    Some(get_arm_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteA24`.
pub fn write_a24(instr_rva: Rva, target_rva: Rva, code32: u32) -> Option<u32> {
    if is_misaligned(instr_rva, ArmAlign::Align4) {
        return None;
    }
    // Dummy decode to get `target_align`.
    let (target_align, _) = decode_a24(code32)?;
    if is_misaligned(target_rva, target_align) {
        return None;
    }
    let disp = get_arm_disp_from_target_rva(instr_rva, target_rva, target_align);
    encode_a24(disp, code32)
}

/// `DecodeT8`.
pub fn decode_t8(code16: u16) -> Option<(ArmAlign, ArmDisp)> {
    if (code16 & 0xF000) == 0xD000 && (code16 & 0x0F00) != 0x0F00 {
        let disp = get_signed_bits(code16 as u32, 0, 7) << 1;
        return Some((ArmAlign::Align2, disp));
    }
    None
}

/// `EncodeT8`.
pub fn encode_t8(disp: ArmDisp, code16: u16) -> Option<u16> {
    let t = code16;
    if (t & 0xF000) == 0xD000 && (t & 0x0F00) != 0x0F00 {
        if disp % 2 != 0 {
            return None;
        }
        if !signed_fit(9, disp) {
            return None;
        }
        return Some((t & 0xFF00) | (((disp >> 1) as u32) & 0x00FF) as u16);
    }
    None
}

/// `ReadT8`.
pub fn read_t8(instr_rva: Rva, code16: u16) -> Option<Rva> {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    let (target_align, disp) = decode_t8(code16)?;
    Some(get_thumb2_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteT8`.
pub fn write_t8(instr_rva: Rva, target_rva: Rva, code16: u16) -> Option<u16> {
    if is_misaligned(instr_rva, ArmAlign::Align2) || is_misaligned(target_rva, ArmAlign::Align2) {
        return None;
    }
    let disp = get_thumb2_disp_from_target_rva(instr_rva, target_rva, ArmAlign::Align2);
    encode_t8(disp, code16)
}

/// `DecodeT11`.
pub fn decode_t11(code16: u16) -> Option<(ArmAlign, ArmDisp)> {
    if (code16 & 0xF800) == 0xE000 {
        let disp = get_signed_bits(code16 as u32, 0, 10) << 1;
        return Some((ArmAlign::Align2, disp));
    }
    None
}

/// `EncodeT11`.
pub fn encode_t11(disp: ArmDisp, code16: u16) -> Option<u16> {
    let t = code16;
    if (t & 0xF800) == 0xE000 {
        if disp % 2 != 0 {
            return None;
        }
        if !signed_fit(12, disp) {
            return None;
        }
        return Some((t & 0xF800) | (((disp >> 1) as u32) & 0x07FF) as u16);
    }
    None
}

/// `ReadT11`.
pub fn read_t11(instr_rva: Rva, code16: u16) -> Option<Rva> {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    let (target_align, disp) = decode_t11(code16)?;
    Some(get_thumb2_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteT11`.
pub fn write_t11(instr_rva: Rva, target_rva: Rva, code16: u16) -> Option<u16> {
    if is_misaligned(instr_rva, ArmAlign::Align2) || is_misaligned(target_rva, ArmAlign::Align2) {
        return None;
    }
    let disp = get_thumb2_disp_from_target_rva(instr_rva, target_rva, ArmAlign::Align2);
    encode_t11(disp, code16)
}

/// `DecodeT20`.
pub fn decode_t20(code32: u32) -> Option<(ArmAlign, ArmDisp)> {
    if (code32 & 0xF800_D000) == 0xF000_8000 && (code32 & 0x03C0_0000) != 0x03C0_0000 {
        // B encoding T3. Note the reversal of "(J1)" and "(J2)".
        let imm11 = get_unsigned_bits(code32, 0, 10);
        let j2 = get_bit(code32, 11);
        let j1 = get_bit(code32, 13);
        let imm6 = get_unsigned_bits(code32, 16, 21);
        let s = get_bit(code32, 26);
        let mut t = (imm6 << 12) | (imm11 << 1);
        t |= (s << 20) | (j2 << 19) | (j1 << 18);
        return Some((ArmAlign::Align2, sign_extend(20, t)));
    }
    None
}

/// `EncodeT20`.
pub fn encode_t20(disp: ArmDisp, code32: u32) -> Option<u32> {
    let mut t = code32;
    if (t & 0xF800_D000) == 0xF000_8000 && (t & 0x03C0_0000) != 0x03C0_0000 {
        if disp % 2 != 0 {
            return None;
        }
        if !signed_fit(21, disp) {
            return None;
        }
        let d = disp as u32;
        let s = get_bit(d, 20);
        let j2 = get_bit(d, 19);
        let j1 = get_bit(d, 18);
        let imm6 = get_unsigned_bits(d, 12, 17);
        let imm11 = get_unsigned_bits(d, 1, 11);
        t &= 0xFBC0_D000;
        t |= (s << 26) | (imm6 << 16) | (j1 << 13) | (j2 << 11) | imm11;
        return Some(t);
    }
    None
}

/// `ReadT20`.
pub fn read_t20(instr_rva: Rva, code32: u32) -> Option<Rva> {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    let (target_align, disp) = decode_t20(code32)?;
    Some(get_thumb2_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteT20`.
pub fn write_t20(instr_rva: Rva, target_rva: Rva, code32: u32) -> Option<u32> {
    if is_misaligned(instr_rva, ArmAlign::Align2) || is_misaligned(target_rva, ArmAlign::Align2) {
        return None;
    }
    let disp = get_thumb2_disp_from_target_rva(instr_rva, target_rva, ArmAlign::Align2);
    encode_t20(disp, code32)
}

/// `DecodeT24`: B (T4), BL (T1) and BLX (T2). BLX with H set is illegal.
pub fn decode_t24(code32: u32) -> Option<(ArmAlign, ArmDisp)> {
    let bits = code32 & 0xF800_D000;
    if bits == 0xF000_9000 || bits == 0xF000_D000 || bits == 0xF000_C000 {
        // Let I1 = J1 ^ S ^ 1, I2 = J2 ^ S ^ 1.
        let imm11 = get_unsigned_bits(code32, 0, 10);
        let j2 = get_bit(code32, 11);
        let j1 = get_bit(code32, 13);
        let imm10 = get_unsigned_bits(code32, 16, 25);
        let s = get_bit(code32, 26);
        let mut t = (imm10 << 12) | (imm11 << 1);
        t |= (s << 24) | ((j1 ^ s ^ 1) << 23) | ((j2 ^ s ^ 1) << 22);
        let t = sign_extend(24, t);
        // BLX encoding T2 requires the final target to be 4-byte aligned by
        // rounding downward. This is applied *after* clipping.
        let mut target_align = ArmAlign::Align2;
        if bits == 0xF000_C000 {
            let h = get_bit(code32, 0);
            if h != 0 {
                return None; // Illegal instruction: H must be 0.
            }
            target_align = ArmAlign::Align4;
        }
        return Some((target_align, t));
    }
    None
}

/// `EncodeT24`.
pub fn encode_t24(disp: ArmDisp, code32: u32) -> Option<u32> {
    let mut t = code32;
    let bits = t & 0xF800_D000;
    if bits == 0xF000_9000 || bits == 0xF000_D000 || bits == 0xF000_C000 {
        if disp % 2 != 0 {
            return None;
        }
        let d = disp as u32;
        // BLX encoding T2 requires H == 0 (`disp` a multiple of 4).
        if bits == 0xF000_C000 && get_bit(d, 1) != 0 {
            return None;
        }
        if !signed_fit(25, disp) {
            return None;
        }
        let imm11 = get_unsigned_bits(d, 1, 11);
        let imm10 = get_unsigned_bits(d, 12, 21);
        let i2 = get_bit(d, 22);
        let i1 = get_bit(d, 23);
        let s = get_bit(d, 24);
        t &= 0xF800_D000;
        t |= (s << 26) | (imm10 << 16) | ((i1 ^ s ^ 1) << 13) | ((i2 ^ s ^ 1) << 11) | imm11;
        return Some(t);
    }
    None
}

/// `ReadT24`.
pub fn read_t24(instr_rva: Rva, code32: u32) -> Option<Rva> {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    let (target_align, disp) = decode_t24(code32)?;
    Some(get_thumb2_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteT24`.
pub fn write_t24(instr_rva: Rva, target_rva: Rva, code32: u32) -> Option<u32> {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    // Dummy decode to get `target_align`.
    let (target_align, _) = decode_t24(code32)?;
    if is_misaligned(target_rva, target_align) {
        return None;
    }
    let disp = get_thumb2_disp_from_target_rva(instr_rva, target_rva, target_align);
    encode_t24(disp, code32)
}

// ---- AArch64 ----

/// `DecodeImmd14`: TBZ / TBNZ.
pub fn decode_immd14(code32: u32) -> Option<(ArmAlign, ArmDisp)> {
    let bits = code32 & 0x7F00_0000;
    if bits == 0x3600_0000 || bits == 0x3700_0000 {
        return Some((ArmAlign::Align4, get_signed_bits(code32, 5, 18) << 2));
    }
    None
}

/// `EncodeImmd14`.
pub fn encode_immd14(disp: ArmDisp, code32: u32) -> Option<u32> {
    let mut t = code32;
    let bits = t & 0x7F00_0000;
    if bits == 0x3600_0000 || bits == 0x3700_0000 {
        if disp % 4 != 0 {
            return None;
        }
        if !signed_fit(16, disp) {
            return None;
        }
        let imm14 = get_unsigned_bits(disp as u32, 2, 15);
        t &= 0xFFF8_001F;
        t |= imm14 << 5;
        return Some(t);
    }
    None
}

/// `DecodeImmd19`: B.cond, CBZ, CBNZ.
pub fn decode_immd19(code32: u32) -> Option<(ArmAlign, ArmDisp)> {
    let bits1 = code32 & 0xFF00_0010;
    let bits2 = code32 & 0x7F00_0000;
    if bits1 == 0x5400_0000 || bits2 == 0x3400_0000 || bits2 == 0x3500_0000 {
        return Some((ArmAlign::Align4, get_signed_bits(code32, 5, 23) << 2));
    }
    None
}

/// `EncodeImmd19`.
pub fn encode_immd19(disp: ArmDisp, code32: u32) -> Option<u32> {
    let mut t = code32;
    let bits1 = t & 0xFF00_0010;
    let bits2 = t & 0x7F00_0000;
    if bits1 == 0x5400_0000 || bits2 == 0x3400_0000 || bits2 == 0x3500_0000 {
        if disp % 4 != 0 {
            return None;
        }
        if !signed_fit(21, disp) {
            return None;
        }
        let imm19 = get_unsigned_bits(disp as u32, 2, 20);
        t &= 0xFF00_001F;
        t |= imm19 << 5;
        return Some(t);
    }
    None
}

/// `DecodeImmd26`: B, BL.
pub fn decode_immd26(code32: u32) -> Option<(ArmAlign, ArmDisp)> {
    let bits = code32 & 0xFC00_0000;
    if bits == 0x1400_0000 || bits == 0x9400_0000 {
        return Some((ArmAlign::Align4, get_signed_bits(code32, 0, 25) << 2));
    }
    None
}

/// `EncodeImmd26`.
pub fn encode_immd26(disp: ArmDisp, code32: u32) -> Option<u32> {
    let mut t = code32;
    let bits = t & 0xFC00_0000;
    if bits == 0x1400_0000 || bits == 0x9400_0000 {
        if disp % 4 != 0 {
            return None;
        }
        if !signed_fit(28, disp) {
            return None;
        }
        let imm26 = get_unsigned_bits(disp as u32, 2, 27);
        t &= 0xFC00_0000;
        t |= imm26;
        return Some(t);
    }
    None
}

fn read_aarch64(
    instr_rva: Rva,
    code32: u32,
    decode: fn(u32) -> Option<(ArmAlign, ArmDisp)>,
) -> Option<Rva> {
    if is_misaligned(instr_rva, ArmAlign::Align4) {
        return None;
    }
    let (_, disp) = decode(code32)?;
    Some(get_aarch64_target_rva_from_disp(instr_rva, disp))
}

fn write_aarch64(
    instr_rva: Rva,
    target_rva: Rva,
    code32: u32,
    encode: fn(ArmDisp, u32) -> Option<u32>,
) -> Option<u32> {
    if is_misaligned(instr_rva, ArmAlign::Align4) || is_misaligned(target_rva, ArmAlign::Align4) {
        return None;
    }
    let disp = get_aarch64_disp_from_target_rva(instr_rva, target_rva);
    encode(disp, code32)
}

/// `ReadImmd14`.
pub fn read_immd14(instr_rva: Rva, code32: u32) -> Option<Rva> {
    read_aarch64(instr_rva, code32, decode_immd14)
}
/// `WriteImmd14`.
pub fn write_immd14(instr_rva: Rva, target_rva: Rva, code32: u32) -> Option<u32> {
    write_aarch64(instr_rva, target_rva, code32, encode_immd14)
}
/// `ReadImmd19`.
pub fn read_immd19(instr_rva: Rva, code32: u32) -> Option<Rva> {
    read_aarch64(instr_rva, code32, decode_immd19)
}
/// `WriteImmd19`.
pub fn write_immd19(instr_rva: Rva, target_rva: Rva, code32: u32) -> Option<u32> {
    write_aarch64(instr_rva, target_rva, code32, encode_immd19)
}
/// `ReadImmd26`.
pub fn read_immd26(instr_rva: Rva, code32: u32) -> Option<Rva> {
    read_aarch64(instr_rva, code32, decode_immd26)
}
/// `WriteImmd26`.
pub fn write_immd26(instr_rva: Rva, target_rva: Rva, code32: u32) -> Option<u32> {
    write_aarch64(instr_rva, target_rva, code32, encode_immd26)
}

// ---- ArmAddrTraits ----

/// `ArmAddrTraits`: bundles the code type and the fetch / store / decode /
/// encode / read / write functions of one address type.
pub trait ArmAddrTraits {
    /// `code_t`: `u16` or `u32`.
    type Code: Copy + PartialEq + Eq + Debug;
    /// The numeric `addr_type` (for diagnostics and the mixer).
    const ADDR_TYPE: u8;
    /// `sizeof(code_t)` in the image.
    const CODE_WIDTH: usize;

    fn fetch(image: &[u8], idx: usize) -> Option<Self::Code>;
    /// Returns `false` if out of bounds.
    fn store(image: &mut [u8], idx: usize, code: Self::Code) -> bool;
    /// `None` is C++ `kArmAlignFail`; otherwise the alignment is never `Fail`.
    fn decode(code: Self::Code) -> Option<(ArmAlign, ArmDisp)>;
    fn encode(disp: ArmDisp, code: Self::Code) -> Option<Self::Code>;
    fn read(instr_rva: Rva, code: Self::Code) -> Option<Rva>;
    fn write(instr_rva: Rva, target_rva: Rva, code: Self::Code) -> Option<Self::Code>;
}

macro_rules! arm_traits {
    ($name:ident, $code:ty, $addr_type:expr, $width:expr, $fetch:ident, $store:ident,
     $decode:ident, $encode:ident, $read:ident, $write:ident) => {
        #[derive(Debug, Clone, Copy)]
        pub struct $name;
        impl ArmAddrTraits for $name {
            type Code = $code;
            const ADDR_TYPE: u8 = $addr_type;
            const CODE_WIDTH: usize = $width;
            fn fetch(image: &[u8], idx: usize) -> Option<$code> {
                $fetch(image, idx)
            }
            fn store(image: &mut [u8], idx: usize, code: $code) -> bool {
                $store(image, idx, code)
            }
            fn decode(code: $code) -> Option<(ArmAlign, ArmDisp)> {
                $decode(code)
            }
            fn encode(disp: ArmDisp, code: $code) -> Option<$code> {
                $encode(disp, code)
            }
            fn read(instr_rva: Rva, code: $code) -> Option<Rva> {
                $read(instr_rva, code)
            }
            fn write(instr_rva: Rva, target_rva: Rva, code: $code) -> Option<$code> {
                $write(instr_rva, target_rva, code)
            }
        }
    };
}

arm_traits!(AddrTraitsA24, u32, 0, 4, fetch_arm_code32, store_arm_code32,
    decode_a24, encode_a24, read_a24, write_a24);
arm_traits!(AddrTraitsT8, u16, 1, 2, fetch_thumb2_code16, store_thumb2_code16,
    decode_t8, encode_t8, read_t8, write_t8);
arm_traits!(AddrTraitsT11, u16, 2, 2, fetch_thumb2_code16, store_thumb2_code16,
    decode_t11, encode_t11, read_t11, write_t11);
arm_traits!(AddrTraitsT20, u32, 3, 4, fetch_thumb2_code32, store_thumb2_code32,
    decode_t20, encode_t20, read_t20, write_t20);
arm_traits!(AddrTraitsT24, u32, 4, 4, fetch_thumb2_code32, store_thumb2_code32,
    decode_t24, encode_t24, read_t24, write_t24);
arm_traits!(AddrTraitsImmd14, u32, 0, 4, fetch_arm_code32, store_arm_code32,
    decode_immd14, encode_immd14, read_immd14, write_immd14);
arm_traits!(AddrTraitsImmd19, u32, 1, 4, fetch_arm_code32, store_arm_code32,
    decode_immd19, encode_immd19, read_immd19, write_immd19);
arm_traits!(AddrTraitsImmd26, u32, 2, 4, fetch_arm_code32, store_arm_code32,
    decode_immd26, encode_immd26, read_immd26, write_immd26);

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod tests_support {
    pub(crate) use super::tests::Prng;
}
