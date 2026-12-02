//! Verified port of `arm_utils.{h,cc}`: AArch32 (ARM / THUMB2) and AArch64
//! branch displacement decode / encode / read / write, fetch / store and RVA
//! translation helpers. T1: total, no panic, no overflow, in-bounds.
//!
//! Instruction words are `u32`; the 16-bit THUMB2 types (T8, T11) use the low
//! 16 bits (the upper bits are ignored by `fetch`, `decode`, `encode`, `read`,
//! `write`, and `store` truncates). `None` is C++ `kArmAlignFail` / failure.
//! The C++ address-type traits become the enum [`ArmAddrType`] with `match`
//! dispatch.

use vstd::prelude::*;

verus! {

/// `ArmAlign` without `Fail` (a failed decode is `None`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArmAlign {
    Align2,
    Align4,
}

pub open spec fn align_value(a: ArmAlign) -> u32 {
    match a {
        ArmAlign::Align2 => 2u32,
        ArmAlign::Align4 => 4u32,
    }
}

/// `ArmAlign::value()`.
pub fn align_val(a: ArmAlign) -> (r: u32)
    ensures
        r == align_value(a),
{
    match a {
        ArmAlign::Align2 => 2,
        ArmAlign::Align4 => 4,
    }
}

/// All ARM rel32 address types (`AArch32Rel32Translator::AddrType` and
/// `AArch64Rel32Translator::AddrType`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArmAddrType {
    A24,
    T8,
    T11,
    T20,
    T24,
    Immd14,
    Immd19,
    Immd26,
}

/// `sizeof(code_t)`: width in bytes of an instruction of this type.
pub open spec fn code_width_spec(t: ArmAddrType) -> usize {
    match t {
        ArmAddrType::T8 | ArmAddrType::T11 => 2usize,
        _ => 4usize,
    }
}

pub fn code_width(t: ArmAddrType) -> (r: usize)
    ensures
        r == code_width_spec(t),
{
    match t {
        ArmAddrType::T8 | ArmAddrType::T11 => 2,
        _ => 4,
    }
}

/// `GetThumb2InstructionSize`: 4 for 32-bit THUMB2 instructions, else 2.
pub fn get_thumb2_instruction_size(code16: u16) -> (r: usize)
    ensures
        r == 2 || r == 4,
{
    if (code16 & 0xF000u16) == 0xF000u16 || (code16 & 0xF800u16) == 0xE800u16 {
        4
    } else {
        2
    }
}

// ---- Bit helpers (`algorithm.h`), specialized to 32-bit values. ----

pub fn get_bit(v: u32, pos: u32) -> (r: u32)
    requires
        pos < 32,
{
    (v >> pos) & 1u32
}

/// `GetUnsignedBits<lo, hi>`.
pub fn get_unsigned_bits(v: u32, lo: u32, hi: u32) -> (r: u32)
    requires
        lo <= hi,
        hi < 32,
{
    (v << (31 - hi)) >> (31 - hi + lo)
}

/// `GetSignedBits<lo, hi>`.
pub fn get_signed_bits(v: u32, lo: u32, hi: u32) -> (r: i32)
    requires
        lo <= hi,
        hi < 32,
{
    ((v << (31 - hi)) as i32) >> (31 - hi + lo)
}

/// `SignExtend<pos>`: copies bit `pos` to all higher bits.
pub fn sign_extend(pos: u32, v: u32) -> (r: i32)
    requires
        pos < 32,
{
    let shift = 31 - pos;
    ((v << shift) as i32) >> shift
}

/// `SignedFit<digs>`.
pub fn signed_fit(digs: u32, v: i32) -> (r: bool)
    requires
        1 <= digs <= 32,
{
    v == sign_extend(digs - 1, v as u32)
}

/// `x << 2` with C++ / Rust wrapping behaviour.
fn shl2(d: i32) -> (r: i32) {
    ((d as u32) << 2u32) as i32
}

fn shl1(d: i32) -> (r: i32) {
    ((d as u32) << 1u32) as i32
}

/// `IsMisaligned`: `rva & (align - 1) != 0`.
pub fn is_misaligned(rva: u32, align: ArmAlign) -> (r: bool) {
    let mask = align_val(align) - 1;
    (rva & mask) != 0
}

// ---- Fetch / Store ----

/// Little-endian `u16` at `idx`; `Some` iff `idx + 2 <= image.len()`.
pub fn fetch_u16(image: &[u8], idx: usize) -> (r: Option<u16>)
    ensures
        r is Some <==> idx + 2 <= image.len(),
{
    if idx > image.len() || image.len() - idx < 2 {
        return None;
    }
    let b0 = image[idx] as u16;
    let b1 = image[idx + 1] as u16;
    Some(b0 | (b1 << 8u16))
}

/// Little-endian `u32` at `idx`; `Some` iff `idx + 4 <= image.len()`.
pub fn fetch_u32(image: &[u8], idx: usize) -> (r: Option<u32>)
    ensures
        r is Some <==> idx + 4 <= image.len(),
{
    if idx > image.len() || image.len() - idx < 4 {
        return None;
    }
    let b0 = image[idx] as u32;
    let b1 = image[idx + 1] as u32;
    let b2 = image[idx + 2] as u32;
    let b3 = image[idx + 3] as u32;
    Some(b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32))
}

/// `FetchArmCode32` / `FetchCode32`.
pub fn fetch_arm_code32(image: &[u8], idx: usize) -> (r: Option<u32>)
    ensures
        r is Some <==> idx + 4 <= image.len(),
{
    fetch_u32(image, idx)
}

/// `FetchThumb2Code16`.
pub fn fetch_thumb2_code16(image: &[u8], idx: usize) -> (r: Option<u16>)
    ensures
        r is Some <==> idx + 2 <= image.len(),
{
    fetch_u16(image, idx)
}

/// `FetchThumb2Code32`: two little-endian halfwords, first halfword high.
pub fn fetch_thumb2_code32(image: &[u8], idx: usize) -> (r: Option<u32>)
    ensures
        r is Some <==> idx + 4 <= image.len(),
{
    if idx > image.len() || image.len() - idx < 4 {
        return None;
    }
    let hi = fetch_u16(image, idx)? as u32;
    let lo = fetch_u16(image, idx + 2)? as u32;
    Some((hi << 16u32) | lo)
}

/// Writes `v` little-endian at `idx`; no effect and `false` if out of bounds.
pub fn store_u16(image: &mut [u8], idx: usize, v: u16) -> (r: bool)
    ensures
        r <==> idx + 2 <= old(image).len(),
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(idx <= j < idx as int + 2) ==> #[trigger] final(image)@[j]
                == old(image)@[j],
        !r ==> final(image)@ == old(image)@,
{
    if idx > image.len() || image.len() - idx < 2 {
        return false;
    }
    image[idx] = (v & 0xFFu16) as u8;
    image[idx + 1] = ((v >> 8u16) & 0xFFu16) as u8;
    true
}

/// Writes `v` little-endian at `idx`; no effect and `false` if out of bounds.
pub fn store_u32(image: &mut [u8], idx: usize, v: u32) -> (r: bool)
    ensures
        r <==> idx + 4 <= old(image).len(),
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(idx <= j < idx as int + 4) ==> #[trigger] final(image)@[j]
                == old(image)@[j],
        !r ==> final(image)@ == old(image)@,
{
    if idx > image.len() || image.len() - idx < 4 {
        return false;
    }
    image[idx] = (v & 0xFFu32) as u8;
    image[idx + 1] = ((v >> 8u32) & 0xFFu32) as u8;
    image[idx + 2] = ((v >> 16u32) & 0xFFu32) as u8;
    image[idx + 3] = ((v >> 24u32) & 0xFFu32) as u8;
    true
}

/// `StoreArmCode32` / `StoreCode32`.
pub fn store_arm_code32(image: &mut [u8], idx: usize, code: u32) -> (r: bool)
    ensures
        r <==> idx + 4 <= old(image).len(),
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(idx <= j < idx as int + 4) ==> #[trigger] final(image)@[j]
                == old(image)@[j],
        !r ==> final(image)@ == old(image)@,
{
    store_u32(image, idx, code)
}

/// `StoreThumb2Code16`.
pub fn store_thumb2_code16(image: &mut [u8], idx: usize, code: u16) -> (r: bool)
    ensures
        r <==> idx + 2 <= old(image).len(),
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(idx <= j < idx as int + 2) ==> #[trigger] final(image)@[j]
                == old(image)@[j],
        !r ==> final(image)@ == old(image)@,
{
    store_u16(image, idx, code)
}

/// `StoreThumb2Code32`: first halfword (high) first. Bounds are checked up
/// front, so a failure writes nothing.
pub fn store_thumb2_code32(image: &mut [u8], idx: usize, code: u32) -> (r: bool)
    ensures
        r <==> idx + 4 <= old(image).len(),
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(idx <= j < idx as int + 4) ==> #[trigger] final(image)@[j]
                == old(image)@[j],
        !r ==> final(image)@ == old(image)@,
{
    if idx > image.len() || image.len() - idx < 4 {
        return false;
    }
    let ok1 = store_u16(image, idx, ((code >> 16u32) & 0xFFFFu32) as u16);
    let ok2 = store_u16(image, idx + 2, (code & 0xFFFFu32) as u16);
    ok1 && ok2
}

// ---- RVA <-> displacement helpers ----

/// `GetArmTargetRvaFromDisp`.
pub fn get_arm_target_rva_from_disp(instr_rva: u32, disp: i32, align: ArmAlign) -> (r: u32) {
    let ret = instr_rva.wrapping_add(8).wrapping_add(disp as u32);
    ret.wrapping_sub(ret & (align_val(align) - 1))
}

/// `GetThumb2TargetRvaFromDisp`.
pub fn get_thumb2_target_rva_from_disp(instr_rva: u32, disp: i32, align: ArmAlign) -> (r: u32) {
    let ret = instr_rva.wrapping_add(4).wrapping_add(disp as u32);
    ret.wrapping_sub(ret & (align_val(align) - 1))
}

/// `GetArmDispFromTargetRva`: rounds the displacement up to `align`.
pub fn get_arm_disp_from_target_rva(instr_rva: u32, target_rva: u32, align: ArmAlign) -> (r: i32) {
    let ret = target_rva.wrapping_sub(instr_rva.wrapping_add(8));
    let neg = 0u32.wrapping_sub(ret);
    ret.wrapping_add(neg & (align_val(align) - 1)) as i32
}

/// `GetThumb2DispFromTargetRva`.
pub fn get_thumb2_disp_from_target_rva(instr_rva: u32, target_rva: u32, align: ArmAlign) -> (r: i32) {
    let ret = target_rva.wrapping_sub(instr_rva.wrapping_add(4));
    let neg = 0u32.wrapping_sub(ret);
    ret.wrapping_add(neg & (align_val(align) - 1)) as i32
}

/// `AArch64Rel32Translator::GetTargetRvaFromDisp`.
pub fn get_aarch64_target_rva_from_disp(instr_rva: u32, disp: i32) -> (r: u32) {
    instr_rva.wrapping_add(disp as u32)
}

/// `AArch64Rel32Translator::GetDispFromTargetRva`.
pub fn get_aarch64_disp_from_target_rva(instr_rva: u32, target_rva: u32) -> (r: i32) {
    target_rva.wrapping_sub(instr_rva) as i32
}

// ---- AArch32 ----

/// `DecodeA24`: B / BL (cond != 1111) and BLX encoding A2 (cond == 1111).
pub fn decode_a24(code32: u32) -> (r: Option<(ArmAlign, i32)>) {
    let bits = get_unsigned_bits(code32, 24, 27);
    if bits == 0xA || bits == 0xB {
        let mut disp = shl2(get_signed_bits(code32, 0, 23));
        let cond = get_unsigned_bits(code32, 28, 31);
        if cond == 0xF {
            // BLX.
            let h = get_bit(code32, 24);
            disp = ((disp as u32) | (h << 1u32)) as i32;
            return Some((ArmAlign::Align2, disp));
        }
        return Some((ArmAlign::Align4, disp));
    }
    None
}

/// `EncodeA24`: merges `disp` into `code32`.
pub fn encode_a24(disp: i32, code32: u32) -> (r: Option<u32>) {
    let mut t = code32;
    let bits = get_unsigned_bits(t, 24, 27);
    if bits == 0xA || bits == 0xB {
        if !signed_fit(26, disp) {
            return None;
        }
        let cond = get_unsigned_bits(t, 28, 31);
        if cond == 0xF {
            if ((disp as u32) & 1u32) != 0 {
                // BLX (encoding A2) requires 2-byte alignment.
                return None;
            }
            let h = get_bit(disp as u32, 1);
            t = (t & 0xFEFF_FFFFu32) | (h << 24u32);
        } else if ((disp as u32) & 3u32) != 0 {
            // B and BL require 4-byte alignment.
            return None;
        }
        t = (t & 0xFF00_0000u32) | (((disp >> 2u32) as u32) & 0x00FF_FFFFu32);
        return Some(t);
    }
    None
}

/// `ReadA24`.
pub fn read_a24(instr_rva: u32, code32: u32) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align4) {
        return None;
    }
    let (target_align, disp) = match decode_a24(code32) {
        Some(x) => x,
        None => {
            return None;
        },
    };
    Some(get_arm_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteA24`.
pub fn write_a24(instr_rva: u32, target_rva: u32, code32: u32) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align4) {
        return None;
    }
    // Dummy decode to get `target_align`.
    let (target_align, _d) = match decode_a24(code32) {
        Some(x) => x,
        None => {
            return None;
        },
    };
    if is_misaligned(target_rva, target_align) {
        return None;
    }
    let disp = get_arm_disp_from_target_rva(instr_rva, target_rva, target_align);
    encode_a24(disp, code32)
}

/// `DecodeT8`.
pub fn decode_t8(code16: u16) -> (r: Option<(ArmAlign, i32)>) {
    if (code16 & 0xF000u16) == 0xD000u16 && (code16 & 0x0F00u16) != 0x0F00u16 {
        let disp = shl1(get_signed_bits(code16 as u32, 0, 7));
        return Some((ArmAlign::Align2, disp));
    }
    None
}

/// `EncodeT8`.
pub fn encode_t8(disp: i32, code16: u16) -> (r: Option<u16>) {
    let t = code16;
    if (t & 0xF000u16) == 0xD000u16 && (t & 0x0F00u16) != 0x0F00u16 {
        if ((disp as u32) & 1u32) != 0 {
            return None;
        }
        if !signed_fit(9, disp) {
            return None;
        }
        return Some((t & 0xFF00u16) | ((((disp >> 1u32) as u32) & 0x00FFu32) as u16));
    }
    None
}

/// `ReadT8`.
pub fn read_t8(instr_rva: u32, code16: u16) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    let (target_align, disp) = match decode_t8(code16) {
        Some(x) => x,
        None => {
            return None;
        },
    };
    Some(get_thumb2_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteT8`.
pub fn write_t8(instr_rva: u32, target_rva: u32, code16: u16) -> (r: Option<u16>) {
    if is_misaligned(instr_rva, ArmAlign::Align2) || is_misaligned(target_rva, ArmAlign::Align2) {
        return None;
    }
    let disp = get_thumb2_disp_from_target_rva(instr_rva, target_rva, ArmAlign::Align2);
    encode_t8(disp, code16)
}

/// `DecodeT11`.
pub fn decode_t11(code16: u16) -> (r: Option<(ArmAlign, i32)>) {
    if (code16 & 0xF800u16) == 0xE000u16 {
        let disp = shl1(get_signed_bits(code16 as u32, 0, 10));
        return Some((ArmAlign::Align2, disp));
    }
    None
}

/// `EncodeT11`.
pub fn encode_t11(disp: i32, code16: u16) -> (r: Option<u16>) {
    let t = code16;
    if (t & 0xF800u16) == 0xE000u16 {
        if ((disp as u32) & 1u32) != 0 {
            return None;
        }
        if !signed_fit(12, disp) {
            return None;
        }
        return Some((t & 0xF800u16) | ((((disp >> 1u32) as u32) & 0x07FFu32) as u16));
    }
    None
}

/// `ReadT11`.
pub fn read_t11(instr_rva: u32, code16: u16) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    let (target_align, disp) = match decode_t11(code16) {
        Some(x) => x,
        None => {
            return None;
        },
    };
    Some(get_thumb2_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteT11`.
pub fn write_t11(instr_rva: u32, target_rva: u32, code16: u16) -> (r: Option<u16>) {
    if is_misaligned(instr_rva, ArmAlign::Align2) || is_misaligned(target_rva, ArmAlign::Align2) {
        return None;
    }
    let disp = get_thumb2_disp_from_target_rva(instr_rva, target_rva, ArmAlign::Align2);
    encode_t11(disp, code16)
}

/// `DecodeT20`: B encoding T3.
pub fn decode_t20(code32: u32) -> (r: Option<(ArmAlign, i32)>) {
    if (code32 & 0xF800_D000u32) == 0xF000_8000u32 && (code32 & 0x03C0_0000u32) != 0x03C0_0000u32 {
        // Note the reversal of "(J1)" and "(J2)".
        let imm11 = get_unsigned_bits(code32, 0, 10);
        let j2 = get_bit(code32, 11);
        let j1 = get_bit(code32, 13);
        let imm6 = get_unsigned_bits(code32, 16, 21);
        let s = get_bit(code32, 26);
        // imm6 < 64, imm11 < 2048, bits fit in 21 bits.
        let mut t = (imm6 << 12u32) | (imm11 << 1u32);
        t = t | (s << 20u32) | (j2 << 19u32) | (j1 << 18u32);
        return Some((ArmAlign::Align2, sign_extend(20, t)));
    }
    None
}

/// `EncodeT20`.
pub fn encode_t20(disp: i32, code32: u32) -> (r: Option<u32>) {
    let mut t = code32;
    if (t & 0xF800_D000u32) == 0xF000_8000u32 && (t & 0x03C0_0000u32) != 0x03C0_0000u32 {
        if ((disp as u32) & 1u32) != 0 {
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
        t = t & 0xFBC0_D000u32;
        t = t | (s << 26u32) | (imm6 << 16u32) | (j1 << 13u32) | (j2 << 11u32) | imm11;
        return Some(t);
    }
    None
}

/// `ReadT20`.
pub fn read_t20(instr_rva: u32, code32: u32) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    let (target_align, disp) = match decode_t20(code32) {
        Some(x) => x,
        None => {
            return None;
        },
    };
    Some(get_thumb2_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteT20`.
pub fn write_t20(instr_rva: u32, target_rva: u32, code32: u32) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align2) || is_misaligned(target_rva, ArmAlign::Align2) {
        return None;
    }
    let disp = get_thumb2_disp_from_target_rva(instr_rva, target_rva, ArmAlign::Align2);
    encode_t20(disp, code32)
}

/// `DecodeT24`: B (T4), BL (T1) and BLX (T2). BLX with H set is illegal.
pub fn decode_t24(code32: u32) -> (r: Option<(ArmAlign, i32)>) {
    let bits = code32 & 0xF800_D000u32;
    if bits == 0xF000_9000u32 || bits == 0xF000_D000u32 || bits == 0xF000_C000u32 {
        // Let I1 = J1 ^ S ^ 1, I2 = J2 ^ S ^ 1.
        let imm11 = get_unsigned_bits(code32, 0, 10);
        let j2 = get_bit(code32, 11);
        let j1 = get_bit(code32, 13);
        let imm10 = get_unsigned_bits(code32, 16, 25);
        let s = get_bit(code32, 26);
        let mut t = (imm10 << 12u32) | (imm11 << 1u32);
        t = t | (s << 24u32) | ((j1 ^ s ^ 1u32) << 23u32) | ((j2 ^ s ^ 1u32) << 22u32);
        let t = sign_extend(24, t);
        // BLX encoding T2 requires the final target to be 4-byte aligned by
        // rounding downward. This is applied *after* clipping.
        let mut target_align = ArmAlign::Align2;
        if bits == 0xF000_C000u32 {
            let h = get_bit(code32, 0);
            if h != 0 {
                return None;  // Illegal instruction: H must be 0.
            }
            target_align = ArmAlign::Align4;
        }
        return Some((target_align, t));
    }
    None
}

/// `EncodeT24`.
pub fn encode_t24(disp: i32, code32: u32) -> (r: Option<u32>) {
    let mut t = code32;
    let bits = t & 0xF800_D000u32;
    if bits == 0xF000_9000u32 || bits == 0xF000_D000u32 || bits == 0xF000_C000u32 {
        if ((disp as u32) & 1u32) != 0 {
            return None;
        }
        let d = disp as u32;
        // BLX encoding T2 requires H == 0 (`disp` a multiple of 4).
        if bits == 0xF000_C000u32 && get_bit(d, 1) != 0 {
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
        t = t & 0xF800_D000u32;
        t = t | (s << 26u32) | (imm10 << 16u32) | ((i1 ^ s ^ 1u32) << 13u32) | ((i2 ^ s ^ 1u32)
            << 11u32) | imm11;
        return Some(t);
    }
    None
}

/// `ReadT24`.
pub fn read_t24(instr_rva: u32, code32: u32) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    let (target_align, disp) = match decode_t24(code32) {
        Some(x) => x,
        None => {
            return None;
        },
    };
    Some(get_thumb2_target_rva_from_disp(instr_rva, disp, target_align))
}

/// `WriteT24`.
pub fn write_t24(instr_rva: u32, target_rva: u32, code32: u32) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align2) {
        return None;
    }
    // Dummy decode to get `target_align`.
    let (target_align, _d) = match decode_t24(code32) {
        Some(x) => x,
        None => {
            return None;
        },
    };
    if is_misaligned(target_rva, target_align) {
        return None;
    }
    let disp = get_thumb2_disp_from_target_rva(instr_rva, target_rva, target_align);
    encode_t24(disp, code32)
}

// ---- AArch64 ----

/// `DecodeImmd14`: TBZ / TBNZ.
pub fn decode_immd14(code32: u32) -> (r: Option<(ArmAlign, i32)>) {
    let bits = code32 & 0x7F00_0000u32;
    if bits == 0x3600_0000u32 || bits == 0x3700_0000u32 {
        return Some((ArmAlign::Align4, shl2(get_signed_bits(code32, 5, 18))));
    }
    None
}

/// `EncodeImmd14`.
pub fn encode_immd14(disp: i32, code32: u32) -> (r: Option<u32>) {
    let mut t = code32;
    let bits = t & 0x7F00_0000u32;
    if bits == 0x3600_0000u32 || bits == 0x3700_0000u32 {
        if ((disp as u32) & 3u32) != 0 {
            return None;
        }
        if !signed_fit(16, disp) {
            return None;
        }
        let imm14 = get_unsigned_bits(disp as u32, 2, 15);
        t = t & 0xFFF8_001Fu32;
        t = t | (imm14 << 5u32);
        return Some(t);
    }
    None
}

/// `DecodeImmd19`: B.cond, CBZ, CBNZ.
pub fn decode_immd19(code32: u32) -> (r: Option<(ArmAlign, i32)>) {
    let bits1 = code32 & 0xFF00_0010u32;
    let bits2 = code32 & 0x7F00_0000u32;
    if bits1 == 0x5400_0000u32 || bits2 == 0x3400_0000u32 || bits2 == 0x3500_0000u32 {
        return Some((ArmAlign::Align4, shl2(get_signed_bits(code32, 5, 23))));
    }
    None
}

/// `EncodeImmd19`.
pub fn encode_immd19(disp: i32, code32: u32) -> (r: Option<u32>) {
    let mut t = code32;
    let bits1 = t & 0xFF00_0010u32;
    let bits2 = t & 0x7F00_0000u32;
    if bits1 == 0x5400_0000u32 || bits2 == 0x3400_0000u32 || bits2 == 0x3500_0000u32 {
        if ((disp as u32) & 3u32) != 0 {
            return None;
        }
        if !signed_fit(21, disp) {
            return None;
        }
        let imm19 = get_unsigned_bits(disp as u32, 2, 20);
        t = t & 0xFF00_001Fu32;
        t = t | (imm19 << 5u32);
        return Some(t);
    }
    None
}

/// `DecodeImmd26`: B, BL.
pub fn decode_immd26(code32: u32) -> (r: Option<(ArmAlign, i32)>) {
    let bits = code32 & 0xFC00_0000u32;
    if bits == 0x1400_0000u32 || bits == 0x9400_0000u32 {
        return Some((ArmAlign::Align4, shl2(get_signed_bits(code32, 0, 25))));
    }
    None
}

/// `EncodeImmd26`.
pub fn encode_immd26(disp: i32, code32: u32) -> (r: Option<u32>) {
    let mut t = code32;
    let bits = t & 0xFC00_0000u32;
    if bits == 0x1400_0000u32 || bits == 0x9400_0000u32 {
        if ((disp as u32) & 3u32) != 0 {
            return None;
        }
        if !signed_fit(28, disp) {
            return None;
        }
        let imm26 = get_unsigned_bits(disp as u32, 2, 27);
        t = t & 0xFC00_0000u32;
        t = t | imm26;
        return Some(t);
    }
    None
}

/// `ReadImmd14` / `19` / `26` share this shape: PC = instruction address.
fn read_aarch64(instr_rva: u32, dec: Option<(ArmAlign, i32)>) -> (r: Option<u32>) {
    if is_misaligned(instr_rva, ArmAlign::Align4) {
        return None;
    }
    match dec {
        Some((_a, disp)) => Some(get_aarch64_target_rva_from_disp(instr_rva, disp)),
        None => None,
    }
}

fn aarch64_disp(instr_rva: u32, target_rva: u32) -> (r: Option<i32>) {
    if is_misaligned(instr_rva, ArmAlign::Align4) || is_misaligned(target_rva, ArmAlign::Align4) {
        return None;
    }
    Some(get_aarch64_disp_from_target_rva(instr_rva, target_rva))
}

/// `ReadImmd14`.
pub fn read_immd14(instr_rva: u32, code32: u32) -> (r: Option<u32>) {
    read_aarch64(instr_rva, decode_immd14(code32))
}

/// `WriteImmd14`.
pub fn write_immd14(instr_rva: u32, target_rva: u32, code32: u32) -> (r: Option<u32>) {
    match aarch64_disp(instr_rva, target_rva) {
        Some(d) => encode_immd14(d, code32),
        None => None,
    }
}

/// `ReadImmd19`.
pub fn read_immd19(instr_rva: u32, code32: u32) -> (r: Option<u32>) {
    read_aarch64(instr_rva, decode_immd19(code32))
}

/// `WriteImmd19`.
pub fn write_immd19(instr_rva: u32, target_rva: u32, code32: u32) -> (r: Option<u32>) {
    match aarch64_disp(instr_rva, target_rva) {
        Some(d) => encode_immd19(d, code32),
        None => None,
    }
}

/// `ReadImmd26`.
pub fn read_immd26(instr_rva: u32, code32: u32) -> (r: Option<u32>) {
    read_aarch64(instr_rva, decode_immd26(code32))
}

/// `WriteImmd26`.
pub fn write_immd26(instr_rva: u32, target_rva: u32, code32: u32) -> (r: Option<u32>) {
    match aarch64_disp(instr_rva, target_rva) {
        Some(d) => encode_immd26(d, code32),
        None => None,
    }
}

// ---- Dispatch by address type (`ArmAddrTraits`) ----

/// `Traits::Fetch`: the code at `idx` (16-bit types zero-extended).
pub fn fetch(t: ArmAddrType, image: &[u8], idx: usize) -> (r: Option<u32>)
    ensures
        r is Some <==> idx + code_width_spec(t) <= image.len(),
{
    match t {
        ArmAddrType::A24 | ArmAddrType::Immd14 | ArmAddrType::Immd19 | ArmAddrType::Immd26 =>
            fetch_arm_code32(image, idx),
        ArmAddrType::T8 | ArmAddrType::T11 => match fetch_thumb2_code16(image, idx) {
            Some(c) => Some(c as u32),
            None => None,
        },
        ArmAddrType::T20 | ArmAddrType::T24 => fetch_thumb2_code32(image, idx),
    }
}

/// `Traits::Store`. Only `[idx, idx + width)` is modified; `false` (and no
/// effect) if out of bounds. For 16-bit types the upper 16 bits are ignored.
pub fn store(t: ArmAddrType, image: &mut [u8], idx: usize, code: u32) -> (r: bool)
    ensures
        r <==> idx + code_width_spec(t) <= old(image).len(),
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(idx <= j < idx as int + code_width_spec(t))
                ==> #[trigger] final(image)@[j] == old(image)@[j],
        !r ==> final(image)@ == old(image)@,
{
    match t {
        ArmAddrType::A24 | ArmAddrType::Immd14 | ArmAddrType::Immd19 | ArmAddrType::Immd26 =>
            store_arm_code32(image, idx, code),
        ArmAddrType::T8 | ArmAddrType::T11 => store_thumb2_code16(
            image,
            idx,
            (code & 0xFFFFu32) as u16,
        ),
        ArmAddrType::T20 | ArmAddrType::T24 => store_thumb2_code32(image, idx, code),
    }
}

/// `Traits::Decode`: alignment and displacement, `None` is `kArmAlignFail`.
pub fn decode(t: ArmAddrType, code: u32) -> (r: Option<(ArmAlign, i32)>) {
    match t {
        ArmAddrType::A24 => decode_a24(code),
        ArmAddrType::T8 => decode_t8((code & 0xFFFFu32) as u16),
        ArmAddrType::T11 => decode_t11((code & 0xFFFFu32) as u16),
        ArmAddrType::T20 => decode_t20(code),
        ArmAddrType::T24 => decode_t24(code),
        ArmAddrType::Immd14 => decode_immd14(code),
        ArmAddrType::Immd19 => decode_immd19(code),
        ArmAddrType::Immd26 => decode_immd26(code),
    }
}

/// `Traits::Encode`.
pub fn encode(t: ArmAddrType, disp: i32, code: u32) -> (r: Option<u32>) {
    match t {
        ArmAddrType::A24 => encode_a24(disp, code),
        ArmAddrType::T8 => match encode_t8(disp, (code & 0xFFFFu32) as u16) {
            Some(c) => Some(c as u32),
            None => None,
        },
        ArmAddrType::T11 => match encode_t11(disp, (code & 0xFFFFu32) as u16) {
            Some(c) => Some(c as u32),
            None => None,
        },
        ArmAddrType::T20 => encode_t20(disp, code),
        ArmAddrType::T24 => encode_t24(disp, code),
        ArmAddrType::Immd14 => encode_immd14(disp, code),
        ArmAddrType::Immd19 => encode_immd19(disp, code),
        ArmAddrType::Immd26 => encode_immd26(disp, code),
    }
}

/// `Traits::Read`: the target RVA of the instruction `code` at `instr_rva`.
pub fn read(t: ArmAddrType, instr_rva: u32, code: u32) -> (r: Option<u32>) {
    match t {
        ArmAddrType::A24 => read_a24(instr_rva, code),
        ArmAddrType::T8 => read_t8(instr_rva, (code & 0xFFFFu32) as u16),
        ArmAddrType::T11 => read_t11(instr_rva, (code & 0xFFFFu32) as u16),
        ArmAddrType::T20 => read_t20(instr_rva, code),
        ArmAddrType::T24 => read_t24(instr_rva, code),
        ArmAddrType::Immd14 => read_immd14(instr_rva, code),
        ArmAddrType::Immd19 => read_immd19(instr_rva, code),
        ArmAddrType::Immd26 => read_immd26(instr_rva, code),
    }
}

/// `Traits::Write`: the instruction re-targeted at `target_rva`, `None` on failure.
pub fn write(t: ArmAddrType, instr_rva: u32, target_rva: u32, code: u32) -> (r: Option<u32>) {
    match t {
        ArmAddrType::A24 => write_a24(instr_rva, target_rva, code),
        ArmAddrType::T8 => match write_t8(instr_rva, target_rva, (code & 0xFFFFu32) as u16) {
            Some(c) => Some(c as u32),
            None => None,
        },
        ArmAddrType::T11 => match write_t11(instr_rva, target_rva, (code & 0xFFFFu32) as u16) {
            Some(c) => Some(c as u32),
            None => None,
        },
        ArmAddrType::T20 => write_t20(instr_rva, target_rva, code),
        ArmAddrType::T24 => write_t24(instr_rva, target_rva, code),
        ArmAddrType::Immd14 => write_immd14(instr_rva, target_rva, code),
        ArmAddrType::Immd19 => write_immd19(instr_rva, target_rva, code),
        ArmAddrType::Immd26 => write_immd26(instr_rva, target_rva, code),
    }
}

} // verus!
