//! Port of the ARM parts of `rel32_finder.{h,cc}`: `Rel32FinderArm<ADDR_TYPE>`,
//! `Rel32FinderAArch32` (ARM and THUMB2 modes) and `Rel32FinderAArch64`.
//!
//! These plug into the generic [`Rel32Finder`] driver as [`Rel32Scanner`]s.
//! As in the x86 port, C++ iterators become image offsets.

use crate::types::{Offset, INVALID_OFFSET};

use super::address_translator::{AddressTranslator, Rva, INVALID_RVA};
use super::arm_utils::*;
use super::rel32_finder::{NextIterators, Rel32Finder, Rel32Scanner};

/// `Rel32FinderArm<ADDR_TYPE>::Result`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rel32ArmResult<T: ArmAddrType> {
    pub location: Offset,
    pub target_rva: Rva,
    pub addr_type: T,
}

/// Shared state of the ARM scanners: the cached result plus `SetResult` /
/// `SetEmptyResult`.
#[derive(Debug, Clone)]
pub struct Rel32ArmCore<T: ArmAddrType> {
    rel32: Rel32ArmResult<T>,
}

impl<T: ArmAddrType> Default for Rel32ArmCore<T> {
    fn default() -> Self {
        Rel32ArmCore {
            rel32: Rel32ArmResult { location: INVALID_OFFSET, target_rva: INVALID_OFFSET, addr_type: T::NONE },
        }
    }
}

impl<T: ArmAddrType> Rel32ArmCore<T> {
    pub fn rel32(&self) -> Rel32ArmResult<T> {
        self.rel32
    }

    /// `SetResult`: both iterators advance past the instruction.
    pub fn set_result(
        &mut self,
        result: Rel32ArmResult<T>,
        cursor: usize,
        instr_size: usize,
    ) -> Option<NextIterators> {
        self.rel32 = result;
        let next = cursor + instr_size;
        Some(NextIterators { reject: next, accept: next })
    }

    /// `SetEmptyResult`: end of scan.
    pub fn set_empty_result(&mut self) -> Option<NextIterators> {
        self.rel32 =
            Rel32ArmResult { location: INVALID_OFFSET, target_rva: INVALID_OFFSET, addr_type: T::NONE };
        None
    }
}

/// `IncrementForAlignCeil2` / `Ceil4` for an offset `pos`.
fn increment_for_align_ceil(pos: usize, align: usize) -> usize {
    pos.wrapping_neg() & (align - 1)
}

/// Scanner for AArch32 code (`Rel32FinderAArch32`).
#[derive(Debug, Clone)]
pub struct AArch32Scanner {
    is_thumb2: bool,
    core: Rel32ArmCore<AArch32AddrType>,
}

impl AArch32Scanner {
    pub fn new(is_thumb2: bool) -> Self {
        AArch32Scanner { is_thumb2, core: Rel32ArmCore::default() }
    }

    pub fn rel32(&self) -> Rel32ArmResult<AArch32AddrType> {
        self.core.rel32()
    }

    fn scan_a32(
        &mut self,
        image: &[u8],
        translator: &AddressTranslator,
        begin: usize,
        end: usize,
    ) -> Option<NextIterators> {
        // Guard against alignment potentially causing |cursor > region.end()|.
        if end < begin || end - begin < 4 {
            return self.core.set_empty_result();
        }
        let mut cursor = begin + increment_for_align_ceil(begin, 4);
        while end >= cursor + 4 {
            let offset = cursor as Offset;
            let instr_rva = translator.offset_to_rva(offset);
            let code32 = match fetch_arm_code32(image, cursor) {
                Some(c) => c,
                None => break,
            };
            if let Some(target_rva) = read_a24(instr_rva, code32) {
                return self.core.set_result(
                    Rel32ArmResult { location: offset, target_rva, addr_type: AArch32AddrType::A24 },
                    cursor,
                    4,
                );
            }
            cursor += 4;
        }
        self.core.set_empty_result()
    }

    fn scan_t32(
        &mut self,
        image: &[u8],
        translator: &AddressTranslator,
        begin: usize,
        end: usize,
    ) -> Option<NextIterators> {
        if end < begin || end - begin < 2 {
            return self.core.set_empty_result();
        }
        let mut cursor = begin + increment_for_align_ceil(begin, 2);
        while end >= cursor + 2 {
            let offset = cursor as Offset;
            let mut addr_type = AArch32AddrType::None;
            let instr_rva = translator.offset_to_rva(offset);
            let code16 = match fetch_thumb2_code16(image, cursor) {
                Some(c) => c,
                None => break,
            };
            let instr_size = get_thumb2_instruction_size(code16);
            let mut target_rva: Rva = INVALID_RVA;
            if instr_size == 2 {
                // 16-bit THUMB2 instruction.
                if let Some(t) = read_t8(instr_rva, code16) {
                    target_rva = t;
                    addr_type = AArch32AddrType::T8;
                } else if let Some(t) = read_t11(instr_rva, code16) {
                    target_rva = t;
                    addr_type = AArch32AddrType::T11;
                }
            } else if end - cursor >= 4 {
                // 32-bit THUMB2 instruction.
                if let Some(code32) = fetch_thumb2_code32(image, cursor) {
                    if let Some(t) = read_t20(instr_rva, code32) {
                        target_rva = t;
                        addr_type = AArch32AddrType::T20;
                    } else if let Some(t) = read_t24(instr_rva, code32) {
                        target_rva = t;
                        addr_type = AArch32AddrType::T24;
                    }
                }
            }
            if addr_type != AArch32AddrType::None {
                return self.core.set_result(
                    Rel32ArmResult { location: offset, target_rva, addr_type },
                    cursor,
                    instr_size,
                );
            }
            cursor += instr_size;
        }
        self.core.set_empty_result()
    }
}

impl Rel32Scanner for AArch32Scanner {
    fn scan(
        &mut self,
        image: &[u8],
        translator: &AddressTranslator,
        begin: usize,
        end: usize,
    ) -> Option<NextIterators> {
        let end = end.min(image.len());
        if self.is_thumb2 {
            self.scan_t32(image, translator, begin, end)
        } else {
            self.scan_a32(image, translator, begin, end)
        }
    }
}

/// `Rel32FinderAArch32`.
pub type Rel32FinderAArch32<'a> = Rel32Finder<'a, AArch32Scanner>;

impl<'a> Rel32Finder<'a, AArch32Scanner> {
    pub fn new_aarch32(image: &'a [u8], translator: &'a AddressTranslator, is_thumb2: bool) -> Self {
        Self::with_scanner(image, translator, AArch32Scanner::new(is_thumb2))
    }

    /// `GetRel32`: cached result of the last `find_next`.
    pub fn rel32(&self) -> Rel32ArmResult<AArch32AddrType> {
        self.scanner().rel32()
    }
}

/// Scanner for AArch64 code (`Rel32FinderAArch64`).
#[derive(Debug, Clone, Default)]
pub struct AArch64Scanner {
    core: Rel32ArmCore<AArch64AddrType>,
}

impl AArch64Scanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn rel32(&self) -> Rel32ArmResult<AArch64AddrType> {
        self.core.rel32()
    }
}

impl Rel32Scanner for AArch64Scanner {
    fn scan(
        &mut self,
        image: &[u8],
        translator: &AddressTranslator,
        begin: usize,
        end: usize,
    ) -> Option<NextIterators> {
        let end = end.min(image.len());
        if end < begin || end - begin < 4 {
            return self.core.set_empty_result();
        }
        let mut cursor = begin + increment_for_align_ceil(begin, 4);
        while end >= cursor + 4 {
            let offset = cursor as Offset;
            let instr_rva = translator.offset_to_rva(offset);
            let code32 = match fetch_arm_code32(image, cursor) {
                Some(c) => c,
                None => break,
            };
            let found = if let Some(t) = read_immd14(instr_rva, code32) {
                Some((t, AArch64AddrType::Immd14))
            } else if let Some(t) = read_immd19(instr_rva, code32) {
                Some((t, AArch64AddrType::Immd19))
            } else {
                read_immd26(instr_rva, code32).map(|t| (t, AArch64AddrType::Immd26))
            };
            if let Some((target_rva, addr_type)) = found {
                return self.core.set_result(
                    Rel32ArmResult { location: offset, target_rva, addr_type },
                    cursor,
                    4,
                );
            }
            cursor += 4;
        }
        self.core.set_empty_result()
    }
}

/// `Rel32FinderAArch64`.
pub type Rel32FinderAArch64<'a> = Rel32Finder<'a, AArch64Scanner>;

impl<'a> Rel32Finder<'a, AArch64Scanner> {
    pub fn new_aarch64(image: &'a [u8], translator: &'a AddressTranslator) -> Self {
        Self::with_scanner(image, translator, AArch64Scanner::new())
    }

    /// `GetRel32`: cached result of the last `find_next`.
    pub fn rel32(&self) -> Rel32ArmResult<AArch64AddrType> {
        self.scanner().rel32()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::address_translator::{TranslatorStatus, Unit};
    use crate::disasm::rel32_finder::Abs32GapFinder;

    fn trivial_translator(size: usize) -> AddressTranslator {
        let mut t = AddressTranslator::new();
        let s = size as u32;
        assert_eq!(
            t.initialize(vec![Unit { offset_begin: 0, offset_size: s, rva_begin: 0, rva_size: s }]),
            TranslatorStatus::Success
        );
        t
    }

    /// `ArmExtractRel32`: nested gap / finder loop. `rel32` fetches the cached
    /// result of the finder.
    fn extract<S: Rel32Scanner, R>(
        image: &[u8],
        abs32: &[Offset],
        abs32_width: usize,
        mut finder: Rel32Finder<'_, S>,
        rel32: impl Fn(&Rel32Finder<'_, S>) -> R,
    ) -> Vec<R> {
        let mut results = Vec::new();
        let mut gaps = Abs32GapFinder::new((0, image.len()), abs32, abs32_width);
        while gaps.find_next() {
            finder.set_region(gaps.gap());
            while finder.find_next() {
                let r = rel32(&finder);
                finder.accept();
                results.push(r);
            }
        }
        results
    }

    use AArch32AddrType as A32;
    use AArch64AddrType as A64;

    fn r32(location: Offset, target_rva: Rva, addr_type: A32) -> Rel32ArmResult<A32> {
        Rel32ArmResult { location, target_rva, addr_type }
    }
    fn r64(location: Offset, target_rva: Rva, addr_type: A64) -> Rel32ArmResult<A64> {
        Rel32ArmResult { location, target_rva, addr_type }
    }

    #[rustfmt::skip]
    const DATA_A32: [u8; 0x1C] = [
        0x00, 0x01, 0x02, 0xEA, // 00: B 00080408
        0x00, 0x01, 0x02, 0xEA, // 04
        0x00, 0x01, 0x02, 0xEA, // 08
        0x00, 0x01, 0x02, 0xEA, // 0C
        0x00, 0x01, 0x02, 0xEA, // 10
        0x00, 0x01, 0x02, 0xEA, // 14
        0x00, 0x01, 0x02, 0xEA, // 18
    ];
    const ABS32_A32: [Offset; 2] = [0x6, 0x13];

    fn run32(data: &[u8], abs32: &[Offset], thumb2: bool) -> Vec<Rel32ArmResult<A32>> {
        let tr = trivial_translator(data.len());
        let f = Rel32FinderAArch32::new_aarch32(data, &tr, thumb2);
        extract(data, abs32, 4, f, |f| f.rel32())
    }

    #[test]
    fn aarch32_arm_without_abs32() {
        let expected = vec![
            r32(0x00, 0x80408, A32::A24),
            r32(0x04, 0x8040C, A32::A24),
            r32(0x08, 0x80410, A32::A24),
            r32(0x0C, 0x80414, A32::A24),
            r32(0x10, 0x80418, A32::A24),
            r32(0x14, 0x8041C, A32::A24),
            r32(0x18, 0x80420, A32::A24),
        ];
        assert_eq!(expected, run32(&DATA_A32, &[], false));
    }

    #[test]
    fn aarch32_arm_with_abs32() {
        let expected = vec![
            r32(0x00, 0x80408, A32::A24),
            r32(0x0C, 0x80414, A32::A24),
            r32(0x18, 0x80420, A32::A24),
        ];
        assert_eq!(expected, run32(&DATA_A32, &ABS32_A32, false));
    }

    #[rustfmt::skip]
    const DATA_T32: [u8; 0x3C] = [
        0x00, 0xDE,                   // 00: B.AL  00000004 ; T1
        0x00, 0xDE,                   // 02
        0x00, 0xDE,                   // 04
        0x00, 0xDE,                   // 06
        0x00, 0xE0,                   // 08: B     0000000C ; T2
        0x00, 0xE0,                   // 0A
        0x00, 0xE0,                   // 0C
        0x00, 0xE0,                   // 0E
        0x00, 0xF0, 0x00, 0x80,       // 10: B     00000014 ; T3
        0x00, 0xF0, 0x00, 0x80,       // 14
        0x00, 0xF0, 0x00, 0x80,       // 18
        0x00, 0xF0, 0x00, 0x80,       // 1C
        0x00, 0xF0, 0x00, 0xB8,       // 20: B     00000024 ; T4
        0x00, 0xF0, 0x00, 0xB8,       // 24
        0xFE, 0xDE,                   // 28: B.AL  00000028 ; T1
        0x00, 0xF0, 0x00, 0xF8,       // 2A: BL    0000002E ; BL T1
        0x00, 0xF0, 0x00, 0xE8,       // 2E: BLX   00000030 ; BLX T2
        0x00, 0x0B,                   // 32: NOP
        0x00, 0xF0, 0x00, 0xE8,       // 34: BLX   00000038 ; BLX T2
        0x00, 0xF0, 0x00, 0xB8,       // 38: B     0000003C ; T4
    ];
    const ABS32_T32: [Offset; 4] = [0x05, 0x0E, 0x18, 0x27];

    #[test]
    fn aarch32_thumb2_without_abs32() {
        let expected = vec![
            r32(0x00, 0x04, A32::T8),
            r32(0x02, 0x06, A32::T8),
            r32(0x04, 0x08, A32::T8),
            r32(0x06, 0x0A, A32::T8),
            r32(0x08, 0x0C, A32::T11),
            r32(0x0A, 0x0E, A32::T11),
            r32(0x0C, 0x10, A32::T11),
            r32(0x0E, 0x12, A32::T11),
            r32(0x10, 0x14, A32::T20),
            r32(0x14, 0x18, A32::T20),
            r32(0x18, 0x1C, A32::T20),
            r32(0x1C, 0x20, A32::T20),
            r32(0x20, 0x24, A32::T24),
            r32(0x24, 0x28, A32::T24),
            r32(0x28, 0x28, A32::T8),
            r32(0x2A, 0x2E, A32::T24),
            r32(0x2E, 0x30, A32::T24),
            r32(0x34, 0x38, A32::T24),
            r32(0x38, 0x3C, A32::T24),
        ];
        assert_eq!(expected, run32(&DATA_T32, &[], true));
    }

    #[test]
    fn aarch32_thumb2_with_abs32() {
        // Abs32 reference 0x27 disrupts alignment; THUMB2 disassembly resumes
        // at 0x2C, so 0x2E is excluded.
        let expected = vec![
            r32(0x00, 0x04, A32::T8),
            r32(0x02, 0x06, A32::T8),
            r32(0x0A, 0x0E, A32::T11),
            r32(0x0C, 0x10, A32::T11),
            r32(0x14, 0x18, A32::T20),
            r32(0x1C, 0x20, A32::T20),
            r32(0x20, 0x24, A32::T24),
            r32(0x34, 0x38, A32::T24),
            r32(0x38, 0x3C, A32::T24),
        ];
        assert_eq!(expected, run32(&DATA_T32, &ABS32_T32, true));
    }

    #[rustfmt::skip]
    const DATA_A64: [u8; 0x28] = [
        0x0E, 0x00, 0x00, 0x36, // 00: TBZ  ; Immd14
        0x0E, 0x00, 0x00, 0x36, // 04
        0x0E, 0x00, 0x00, 0x36, // 08
        0x0E, 0x00, 0x00, 0x54, // 0C: B.AL ; Immd19
        0x0E, 0x00, 0x00, 0x54, // 10
        0x0E, 0x00, 0x00, 0x54, // 14
        0x00, 0x00, 0x00, 0x94, // 18: BL   ; Immd26
        0x00, 0x00, 0x00, 0x14, // 1C: B
        0x00, 0x00, 0x00, 0x94, // 20
        0x00, 0x00, 0x00, 0x14, // 24
    ];
    const ABS32_A64: [Offset; 2] = [0x07, 0x14];

    fn run64(abs32: &[Offset]) -> Vec<Rel32ArmResult<A64>> {
        let tr = trivial_translator(DATA_A64.len());
        let f = Rel32FinderAArch64::new_aarch64(&DATA_A64, &tr);
        extract(&DATA_A64, abs32, 8, f, |f| f.rel32())
    }

    #[test]
    fn aarch64_without_abs32() {
        let expected = vec![
            r64(0x00, 0x00, A64::Immd14),
            r64(0x04, 0x04, A64::Immd14),
            r64(0x08, 0x08, A64::Immd14),
            r64(0x0C, 0x0C, A64::Immd19),
            r64(0x10, 0x10, A64::Immd19),
            r64(0x14, 0x14, A64::Immd19),
            r64(0x18, 0x18, A64::Immd26),
            r64(0x1C, 0x1C, A64::Immd26),
            r64(0x20, 0x20, A64::Immd26),
            r64(0x24, 0x24, A64::Immd26),
        ];
        assert_eq!(expected, run64(&[]));
    }

    #[test]
    fn aarch64_with_abs32() {
        let expected = vec![
            r64(0x00, 0x00, A64::Immd14),
            r64(0x10, 0x10, A64::Immd19),
            r64(0x1C, 0x1C, A64::Immd26),
            r64(0x20, 0x20, A64::Immd26),
            r64(0x24, 0x24, A64::Immd26),
        ];
        assert_eq!(expected, run64(&ABS32_A64));
    }

    #[test]
    fn empty_and_tiny_regions() {
        let tr = trivial_translator(DATA_A64.len());
        let mut f = Rel32FinderAArch64::new_aarch64(&DATA_A64, &tr);
        f.set_region((1, 4));
        assert!(!f.find_next());
        assert_eq!(f.rel32().addr_type, A64::None);
        // Region beyond the image is clamped, never panics.
        f.set_region((0x20, 0x1000));
        assert!(f.find_next());
        assert_eq!(f.rel32().location, 0x20);
        f.set_region((0x1000, 0x2000));
        assert!(!f.find_next());
        let mut f = Rel32FinderAArch32::new_aarch32(&DATA_T32, &tr, true);
        f.set_region((0x3B, 0x3C));
        assert!(!f.find_next());
    }
}
