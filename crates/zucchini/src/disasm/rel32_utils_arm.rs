//! Port of the ARM parts of `rel32_utils.{h,cc}`: `Rel32ReaderArm`,
//! `Rel32WriterArm`, `ArmCopyDisp` and `Rel32MixerArm`.
//!
//! # Mixer hook for gen (implemented in 4c)
//!
//! C++ `GenerateRawDelta` (zucchini_gen.cc) takes
//! `map<TypeTag, unique_ptr<ReferenceMixer>>`; for each reference found in the
//! new image inside an equivalence it calls `mixer->Mix(src_off + i,
//! dst_off + i)` (when the mixer is non-null) and emits one raw-delta unit for
//! each of the `width` bytes where `mixed[j] - old[src_off + i + j] != 0`.
//! Rust `gen::generate_raw_delta` now takes a `ReferenceMixers` map (below); before 4c it skipped those
//! bytes. The intended hook is:
//!
//! ```ignore
//! pub fn generate_raw_delta(
//!     old_image: &[u8], new_image: &[u8], equivalence_map: &EquivalenceMap,
//!     new_image_index: &ImageIndex<'_>,
//!     mixers: &BTreeMap<TypeTag, Option<Box<dyn ReferenceMixer + '_>>>,
//!     patch_writer: &mut PatchElementWriter,
//! ) -> Result<(), Error>
//! // ... in the `is_reference` branch, after computing `width`:
//! if let Some(Some(mixer)) = mixers.get(&type_tag) {
//!     let mixed = mixer.mix(equivalence.src_offset + i, equivalence.dst_offset + i)?;
//!     for (j, &b) in mixed.as_slice().iter().enumerate() {
//!         let diff = b.wrapping_sub(old_image[(equivalence.src_offset + i) as usize + j]) as i8;
//!         if diff != 0 {
//!             raw_delta_sink.put_next(RawDeltaUnit { copy_offset: base_copy_offset + i + j as u32, diff });
//!         }
//!     }
//! }
//! ```
//!
//! Disassemblers (4c) build the map from their reference groups, with
//! `Rel32MixerArm::<T>::new(old_image, new_image)` boxed for ARM rel32 types
//! and `None` for types without mixing (abs32, x86 rel32). The
//! `ReferenceMixer` trait is defined here and may be re-exported from
//! `disasm/mod.rs` by 4c.

use std::marker::PhantomData;

use crate::status::{Error, Status};
use crate::types::{Offset, Reference, INVALID_OFFSET};

use super::address_translator::{AddressTranslator, Rva};
use super::arm_utils::ArmAddrTraits;

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// `Rel32ReaderArm`: reads ARM rel32 references at sorted `locations` in
/// `[lo, hi)`. Locations whose code cannot be fetched (outside the image),
/// cannot be read, or whose target does not translate to an offset are skipped.
#[derive(Debug, Clone)]
pub struct Rel32ReaderArm<'a, T: ArmAddrTraits> {
    image: &'a [u8],
    translator: &'a AddressTranslator,
    locations: &'a [Offset],
    current: usize,
    hi: Offset,
    _traits: PhantomData<T>,
}

impl<'a, T: ArmAddrTraits> Rel32ReaderArm<'a, T> {
    pub fn new(
        translator: &'a AddressTranslator,
        image: &'a [u8],
        locations: &'a [Offset],
        lo: Offset,
        hi: Offset,
    ) -> Self {
        let current = locations.partition_point(|&l| l < lo);
        Rel32ReaderArm { image, translator, locations, current, hi, _traits: PhantomData }
    }

    pub fn get_next(&mut self) -> Option<Reference> {
        while self.current < self.locations.len() && self.locations[self.current] < self.hi {
            let location = self.locations[self.current];
            self.current += 1;
            // C++ would CHECK on an out-of-image location; skip instead.
            let code = match T::fetch(self.image, location as usize) {
                Some(c) => c,
                None => continue,
            };
            let instr_rva: Rva = self.translator.offset_to_rva(location);
            if let Some(target_rva) = T::read(instr_rva, code) {
                let target = self.translator.rva_to_offset(target_rva);
                if target != INVALID_OFFSET {
                    return Some(Reference { location, target });
                }
            }
        }
        None
    }
}

/// `Rel32WriterArm`. Owns its translator; the image is passed to `put_next`.
#[derive(Debug, Clone)]
pub struct Rel32WriterArm<T: ArmAddrTraits> {
    translator: AddressTranslator,
    _traits: PhantomData<T>,
}

impl<T: ArmAddrTraits> Rel32WriterArm<T> {
    pub fn new(translator: AddressTranslator) -> Self {
        Rel32WriterArm { translator, _traits: PhantomData }
    }

    /// Writes `r`. Returns `Ok(true)` if the code was updated, `Ok(false)` if
    /// `Write` rejected the target (C++ logs an error and leaves the code
    /// untouched), and `Err` where C++ would abort (location outside image).
    pub fn put_next_checked(&mut self, image: &mut [u8], r: Reference) -> Result<bool, Error> {
        let loc = r.location as usize;
        let code = T::fetch(image, loc).ok_or(fatal("rel32 writer: out of bounds"))?;
        let instr_rva = self.translator.offset_to_rva(r.location);
        let target_rva = self.translator.offset_to_rva(r.target);
        match T::write(instr_rva, target_rva, code) {
            Some(new_code) => {
                if T::store(image, loc, new_code) {
                    Ok(true)
                } else {
                    Err(fatal("rel32 writer: out of bounds"))
                }
            }
            None => Ok(false),
        }
    }

    /// `PutNext`: a rejected write is not an error.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        self.put_next_checked(image, r).map(|_| ())
    }
}

/// `ArmCopyDisp`: copies the displacement of the instruction at `src[src_idx]`
/// into the instruction at `dst[dst_idx]`, keeping the destination's other
/// bits. Returns `false` (leaving `dst` unmodified) if either instruction does
/// not match `T`, the displacement does not fit, or either index is out of
/// bounds (C++ would `CHECK`).
pub fn arm_copy_disp<T: ArmAddrTraits>(
    src: &[u8],
    src_idx: usize,
    dst: &mut [u8],
    dst_idx: usize,
) -> bool {
    let src_code = match T::fetch(src, src_idx) {
        Some(c) => c,
        None => return false,
    };
    let (_, disp) = match T::decode(src_code) {
        Some(d) => d,
        None => return false,
    };
    let dst_code = match T::fetch(dst, dst_idx) {
        Some(c) => c,
        None => return false,
    };
    match T::encode(disp, dst_code) {
        Some(new_code) => T::store(dst, dst_idx, new_code),
        None => false,
    }
}

/// The bytes returned by a [`ReferenceMixer`]: `width` bytes (at most 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixedReference {
    bytes: [u8; 4],
    len: usize,
}

impl MixedReference {
    /// A mixed reference of `len` (at most 4) bytes.
    pub fn new(bytes: [u8; 4], len: usize) -> Self {
        MixedReference { bytes, len: len.min(4) }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// `ReferenceMixer`: produces the reference bytes that would result from
/// combining the old reference's payload with the new reference's operation
/// bits.
pub trait ReferenceMixer {
    /// `Mix`. `Err` where C++ would read out of bounds.
    fn mix(&self, src_offset: Offset, dst_offset: Offset) -> Result<MixedReference, Error>;
}

/// `Rel32MixerArm`: copies the displacement from the old (src) instruction
/// into the new (dst) instruction's other bits. If that fails (e.g. a BL whose
/// payload has `disp % 4 == 2` turning into a BLX), falls back to the plain
/// new bytes (C++ also logs a rate-limited warning; not ported).
#[derive(Debug, Clone)]
pub struct Rel32MixerArm<'a, T: ArmAddrTraits> {
    src_image: &'a [u8],
    dst_image: &'a [u8],
    _traits: PhantomData<T>,
}

impl<'a, T: ArmAddrTraits> Rel32MixerArm<'a, T> {
    pub fn new(src_image: &'a [u8], dst_image: &'a [u8]) -> Self {
        Rel32MixerArm { src_image, dst_image, _traits: PhantomData }
    }
}

impl<T: ArmAddrTraits> ReferenceMixer for Rel32MixerArm<'_, T> {
    fn mix(&self, src_offset: Offset, dst_offset: Offset) -> Result<MixedReference, Error> {
        let width = T::CODE_WIDTH;
        debug_assert!(width <= 4);
        let d = dst_offset as usize;
        let new_bytes = self
            .dst_image
            .get(d..d + width)
            .ok_or(fatal("mixer: dst reference out of bounds"))?;
        let mut out = MixedReference { bytes: [0; 4], len: width };
        out.bytes[..width].copy_from_slice(new_bytes);
        if self.src_image.len() < (src_offset as usize) + width {
            return Err(fatal("mixer: src reference out of bounds"));
        }
        let mut copy = out.bytes;
        if arm_copy_disp::<T>(self.src_image, src_offset as usize, &mut copy[..width], 0) {
            out.bytes = copy;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::address_translator::{TranslatorStatus, Unit};
    use crate::disasm::arm_utils::*;

    fn translator(image_size: u32, rva_begin: u32) -> AddressTranslator {
        let mut t = AddressTranslator::new();
        let st = t.initialize(vec![Unit {
            offset_begin: 0,
            offset_size: image_size,
            rva_begin,
            rva_size: image_size,
        }]);
        assert_eq!(st, TranslatorStatus::Success);
        t
    }

    fn r(l: u32, t: u32) -> Reference {
        Reference { location: l, target: t }
    }

    fn check_reader<T: ArmAddrTraits>(expected: &[Reference], mut rd: Rel32ReaderArm<'_, T>) {
        for e in expected {
            assert_eq!(Some(*e), rd.get_next());
        }
        assert_eq!(None, rd.get_next());
    }

    #[test]
    fn reader_aarch32() {
        let tr = translator(0x0010_0000, 0x0003_0000);
        #[rustfmt::skip]
        let bytes: Vec<u8> = vec![
            0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0xEA, // 08: B 00030010
            0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xEB, // 10: BL 00030014
            0xFF, 0xFF, 0xFF, 0xFF,
            0xFC, 0xFF, 0xFF, 0xEB, // 18: BL 00030010
            0xF8, 0xFF, 0xFF, 0xEA, // 1C: B 00030004
        ];
        let locs = [0x08, 0x10, 0x18, 0x1C];
        check_reader::<AddrTraitsA24>(
            &[r(8, 0x10), r(0x10, 0x14), r(0x18, 0x10), r(0x1C, 4)],
            Rel32ReaderArm::new(&tr, &bytes, &locs, 0, 0x20),
        );
        check_reader::<AddrTraitsA24>(
            &[r(8, 0x10), r(0x10, 0x14), r(0x18, 0x10)],
            Rel32ReaderArm::new(&tr, &bytes, &locs, 0, 0x1C),
        );
        check_reader::<AddrTraitsA24>(&[r(0x10, 0x14)], Rel32ReaderArm::new(&tr, &bytes, &locs, 0x0C, 0x18));
        // Out-of-image location is skipped rather than aborting.
        check_reader::<AddrTraitsA24>(&[], Rel32ReaderArm::new(&tr, &bytes, &[0x1E, 0x100], 0, 0x200));
    }

    #[test]
    fn writer_aarch32_easy() {
        let tr = translator(0x0010_0000, 0x0003_0000);
        #[rustfmt::skip]
        let mut bytes: Vec<u8> = vec![
            0xFF, 0xFF,
            0x01, 0xDE,             // 02: B 00030008 ; T8
            0xFF, 0xFF, 0xFF, 0xFF,
            0x01, 0xE0,             // 08: B 0003000E ; T11
            0xFF, 0xFF,
            0x80, 0xF3, 0x00, 0x80, // 0C: B 00030010 ; T20
        ];
        let mut w1 = Rel32WriterArm::<AddrTraitsT8>::new(tr.clone());
        w1.put_next(&mut bytes, r(2, 4)).unwrap();
        assert_eq!(&bytes[2..4], &[0xFF, 0xDE]);
        w1.put_next(&mut bytes, r(2, 0x0A)).unwrap();
        assert_eq!(&bytes[2..4], &[0x02, 0xDE]);

        let mut w2 = Rel32WriterArm::<AddrTraitsT11>::new(tr.clone());
        w2.put_next(&mut bytes, r(8, 8)).unwrap();
        assert_eq!(&bytes[8..10], &[0xFE, 0xE7]);
        w2.put_next(&mut bytes, r(8, 0x10)).unwrap();
        assert_eq!(&bytes[8..10], &[0x02, 0xE0]);

        let mut w3 = Rel32WriterArm::<AddrTraitsT20>::new(tr);
        w3.put_next(&mut bytes, r(0x0C, 0x0A)).unwrap();
        assert_eq!(&bytes[0x0C..0x10], &[0xBF, 0xF7, 0xFD, 0xAF]);
        w3.put_next(&mut bytes, r(0x0C, 0x10)).unwrap();
        assert_eq!(&bytes[0x0C..0x10], &[0x80, 0xF3, 0x00, 0x80]);
    }

    #[test]
    fn writer_aarch32_hard() {
        let tr = translator(0x1000_0000, 0x0C03_0000);
        #[rustfmt::skip]
        let mut bytes: Vec<u8> = vec![
            0xFF, 0xFF,
            0x00, 0xF0, 0x00, 0xB8, // 02: B 0C030006 ; T24
            0xFF, 0xFF, 0xFF, 0xFF,
            0x00, 0xF0, 0x7A, 0xE8, // 0A: BLX 0C030100 ; T24
            0xFF, 0xFF,
            0x00, 0xF0, 0x7A, 0xE8, // 10: BLX 0C030108 ; T24
        ];
        let mut w = Rel32WriterArm::<AddrTraitsT24>::new(tr);
        w.put_next(&mut bytes, r(2, 0)).unwrap();
        assert_eq!(&bytes[2..6], &[0xFF, 0xF7, 0xFD, 0xBF]);
        w.put_next(&mut bytes, r(2, 8)).unwrap();
        assert_eq!(&bytes[2..6], &[0x00, 0xF0, 0x01, 0xB8]);
        // BLX complication, location not 4-byte aligned.
        w.put_next(&mut bytes, r(0x0A, 0x10)).unwrap();
        assert_eq!(&bytes[0x0A..0x0E], &[0x00, 0xF0, 0x02, 0xE8]);
        w.put_next(&mut bytes, r(0x0A, 0x100)).unwrap();
        assert_eq!(&bytes[0x0A..0x0E], &[0x00, 0xF0, 0x7A, 0xE8]);
        w.put_next(&mut bytes, r(0x0A, 0)).unwrap();
        assert_eq!(&bytes[0x0A..0x0E], &[0xFF, 0xF7, 0xFA, 0xEF]);
        // BLX complication, location 4-byte aligned.
        w.put_next(&mut bytes, r(0x10, 0x10)).unwrap();
        assert_eq!(&bytes[0x10..0x14], &[0xFF, 0xF7, 0xFE, 0xEF]);
        w.put_next(&mut bytes, r(0x10, 0x108)).unwrap();
        assert_eq!(&bytes[0x10..0x14], &[0x00, 0xF0, 0x7A, 0xE8]);
    }

    #[test]
    fn aarch32_switch_to_thumb2() {
        let tr = translator(0x1000_0000, 0x0803_0000);
        let mut bytes: Vec<u8> = vec![0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFA];
        let mut w = Rel32WriterArm::<AddrTraitsA24>::new(tr);
        w.put_next(&mut bytes, r(4, 0x100)).unwrap();
        assert_eq!(&bytes[4..8], &[0x3D, 0x00, 0x00, 0xFA]);
        w.put_next(&mut bytes, r(4, 0x52)).unwrap();
        assert_eq!(&bytes[4..8], &[0x11, 0x00, 0x00, 0xFB]);
        w.put_next(&mut bytes, r(4, 0x0C)).unwrap();
        assert_eq!(&bytes[4..8], &[0x00, 0x00, 0x00, 0xFA]);
    }

    #[test]
    fn writer_rejection_and_bounds() {
        let tr = translator(0x100, 0);
        let mut bytes = vec![0x00, 0x00, 0x00, 0xEA, 0, 0, 0, 0];
        let mut w = Rel32WriterArm::<AddrTraitsA24>::new(tr);
        // Misaligned target: rejected without modification, not an error.
        assert_eq!(Ok(false), w.put_next_checked(&mut bytes, r(0, 6)).map_err(|e| e.status));
        assert_eq!(&bytes[..4], &[0x00, 0x00, 0x00, 0xEA]);
        assert_eq!(Ok(true), w.put_next_checked(&mut bytes, r(0, 0x10)).map_err(|e| e.status));
        // Location outside the buffer is an error.
        assert!(w.put_next(&mut bytes, r(6, 0x10)).is_err());
    }

    fn check_copy<T: ArmAddrTraits>(exp_1_to_2: &[u8], exp_2_to_1: &[u8], b1: &[u8], b2: &[u8]) {
        let run = |exp: &[u8], input: &[u8], out: &[u8]| {
            let mut out = out.to_vec();
            if exp.is_empty() {
                assert!(!arm_copy_disp::<T>(input, 0, &mut out, 0));
            } else {
                assert!(arm_copy_disp::<T>(input, 0, &mut out, 0));
                assert_eq!(exp, &out[..]);
            }
        };
        run(exp_1_to_2, b1, b2);
        run(exp_2_to_1, b2, b1);
    }

    #[test]
    fn copy_disp_aarch32() {
        let fail: [u8; 0] = [];
        check_copy::<AddrTraitsA24>(
            &[0x12, 0x34, 0x56, 0xEB],
            &[0xA0, 0xC0, 0x0E, 0x2A],
            &[0x12, 0x34, 0x56, 0x2A],
            &[0xA0, 0xC0, 0x0E, 0xEB],
        );
        check_copy::<AddrTraitsT8>(&[0x12, 0xD5], &[0xAB, 0xD8], &[0x12, 0xD8], &[0xAB, 0xD5]);
        check_copy::<AddrTraitsT11>(&[0xF5, 0xE0], &[0x12, 0xE7], &[0xF5, 0xE0], &[0x12, 0xE7]);
        check_copy::<AddrTraitsT8>(&fail, &fail, &[0xF5, 0xE0], &[0x12, 0xE7]);
        check_copy::<AddrTraitsT20>(
            &[0x41, 0xF2, 0xA5, 0x88],
            &[0x04, 0xF3, 0x3C, 0xA2],
            &[0x01, 0xF3, 0xA5, 0x88],
            &[0x44, 0xF2, 0x3C, 0xA2],
        );
        check_copy::<AddrTraitsT20>(
            &[0x7F, 0xF6, 0xFF, 0xAF],
            &[0x00, 0xF3, 0x00, 0x80],
            &[0x3F, 0xF7, 0xFF, 0xAF],
            &[0x40, 0xF2, 0x00, 0x80],
        );
        check_copy::<AddrTraitsA24>(&fail, &fail, &[0x41, 0xF2, 0xA5, 0x88], &[0x84, 0xF3, 0x3C, 0xA2]);
        check_copy::<AddrTraitsT24>(
            &[0xFF, 0xF7, 0xFF, 0xFF],
            &[0x00, 0xF0, 0x00, 0x90],
            &[0xFF, 0xF7, 0xFF, 0xBF],
            &[0x00, 0xF0, 0x00, 0xD0],
        );
        // B (T4) with BLX (T2): forward direction fails (B's target invalid for BLX).
        check_copy::<AddrTraitsT24>(
            &fail,
            &[0x00, 0xF0, 0x00, 0x90],
            &[0xFF, 0xF7, 0xFF, 0xBF],
            &[0x00, 0xF0, 0x00, 0xC0],
        );
        check_copy::<AddrTraitsT24>(
            &[0xFF, 0xF7, 0xFE, 0xEF],
            &[0x00, 0xF0, 0x00, 0x90],
            &[0xFF, 0xF7, 0xFE, 0xBF],
            &[0x00, 0xF0, 0x00, 0xC0],
        );
    }

    #[test]
    fn reader_writer_aarch64() {
        let tr = translator(0x0010_0000, 0x0003_0000);
        #[rustfmt::skip]
        let bytes: Vec<u8> = vec![
            0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF,
            0x02, 0x00, 0x00, 0x14, // 08: B 00030010 ; Immd26
            0xFF, 0xFF, 0xFF, 0xFF,
            0x25, 0x00, 0x00, 0x35, // 10: CBNZ ; Immd19
            0xFF, 0xFF, 0xFF, 0xFF,
            0xCA, 0xFF, 0xFF, 0x54, // 18: BGE 00030010 ; Immd19
            0x4C, 0xFF, 0x8F, 0x36, // 1C: TBZ 00030004 ; Immd14
        ];
        check_reader::<AddrTraitsImmd26>(&[r(8, 0x10)], Rel32ReaderArm::new(&tr, &bytes, &[8], 0, 0x20));
        check_reader::<AddrTraitsImmd19>(
            &[r(0x10, 0x14), r(0x18, 0x10)],
            Rel32ReaderArm::new(&tr, &bytes, &[0x10, 0x18], 0, 0x20),
        );
        check_reader::<AddrTraitsImmd14>(&[r(0x1C, 4)], Rel32ReaderArm::new(&tr, &bytes, &[0x1C], 0, 0x20));

        let mut bytes = bytes;
        let mut w1 = Rel32WriterArm::<AddrTraitsImmd26>::new(tr.clone());
        w1.put_next(&mut bytes, r(8, 0)).unwrap();
        assert_eq!(&bytes[8..12], &[0xFE, 0xFF, 0xFF, 0x17]);
        let mut w2 = Rel32WriterArm::<AddrTraitsImmd19>::new(tr.clone());
        w2.put_next(&mut bytes, r(0x10, 0)).unwrap();
        assert_eq!(&bytes[0x10..0x14], &[0x85, 0xFF, 0xFF, 0x35]);
        w2.put_next(&mut bytes, r(0x18, 0x1C)).unwrap();
        assert_eq!(&bytes[0x18..0x1C], &[0x2A, 0x00, 0x00, 0x54]);
        let mut w3 = Rel32WriterArm::<AddrTraitsImmd14>::new(tr);
        w3.put_next(&mut bytes, r(0x1C, 0x10)).unwrap();
        assert_eq!(&bytes[0x1C..0x20], &[0xAC, 0xFF, 0x8F, 0x36]);
    }

    #[test]
    fn copy_disp_aarch64() {
        let fail: [u8; 0] = [];
        check_copy::<AddrTraitsImmd26>(
            &[0x12, 0x34, 0x56, 0x94],
            &[0xA1, 0xC0, 0x0E, 0x17],
            &[0x12, 0x34, 0x56, 0x14],
            &[0xA1, 0xC0, 0x0E, 0x97],
        );
        check_copy::<AddrTraitsImmd19>(
            &[0x24, 0x12, 0x34, 0x54],
            &[0xD7, 0xA5, 0xFC, 0xB4],
            &[0x37, 0x12, 0x34, 0xB4],
            &[0xC4, 0xA5, 0xFC, 0x54],
        );
        check_copy::<AddrTraitsImmd14>(
            &[0x00, 0x00, 0x00, 0x36],
            &[0xFF, 0xFF, 0xFF, 0xB7],
            &[0x1F, 0x00, 0xF8, 0xB7],
            &[0xE0, 0xFF, 0x07, 0x36],
        );
        check_copy::<AddrTraitsImmd26>(&fail, &fail, &[0x1F, 0x00, 0xF8, 0xB7], &[0xE0, 0xFF, 0x07, 0x36]);
    }

    #[test]
    fn mixer_arm() {
        // Old: BCS 0158D150-style payload; new: BL with a different payload.
        let old = [0x12u8, 0x34, 0x56, 0x2A, 0, 0, 0, 0];
        let new = [0xA0u8, 0xC0, 0x0E, 0xEB, 0, 0, 0, 0];
        let m = Rel32MixerArm::<AddrTraitsA24>::new(&old, &new);
        // Payload from old, opcode bits from new.
        assert_eq!(&[0x12, 0x34, 0x56, 0xEB], m.mix(0, 0).unwrap().as_slice());
        // Fallback: old is not a branch -> plain new bytes.
        assert_eq!(&[0xA0, 0xC0, 0x0E, 0xEB], m.mix(4, 0).unwrap().as_slice());
        // 16-bit width.
        let old16 = [0xF5u8, 0xE0];
        let new16 = [0x12u8, 0xE7];
        let m16 = Rel32MixerArm::<AddrTraitsT11>::new(&old16, &new16);
        assert_eq!(&[0xF5, 0xE0], m16.mix(0, 0).unwrap().as_slice());
        // Out of bounds is an error, not a panic.
        assert!(m16.mix(1, 0).is_err());
        assert!(m16.mix(0, 1).is_err());
        assert!(m.mix(0, u32::MAX).is_err());
        // BL -> BLX fallback: payload disp%4==2 cannot encode into BLX T2.
        let old_b = [0xFFu8, 0xF7, 0xFF, 0xBF]; // B.W 00000102
        let new_blx = [0x00u8, 0xF0, 0x00, 0xC0];
        let m24 = Rel32MixerArm::<AddrTraitsT24>::new(&old_b, &new_blx);
        assert_eq!(&new_blx, m24.mix(0, 0).unwrap().as_slice());
    }

    #[test]
    fn prop_writer_reader_roundtrip() {
        use crate::disasm::arm_utils::tests_support::Prng;
        let tr = translator(0x1_0000, 0x0010_0000);
        let mut rng = Prng::new(77);
        let mut ok = 0;
        for _ in 0..20_000 {
            let loc = (rng.next_u32() % 0x3000) & !3;
            let tgt = (rng.next_u32() % 0x1_0000) & !3;
            let mut img = vec![0u8; 0x1_0000];
            // BL (A24) with cond AL and a random payload.
            img[loc as usize..loc as usize + 4].copy_from_slice(&(0xEB00_0000 | (rng.next_u32() & 0xFF_FFFF)).to_le_bytes());
            let mut w = Rel32WriterArm::<AddrTraitsA24>::new(tr.clone());
            if w.put_next_checked(&mut img, r(loc, tgt)).unwrap() {
                ok += 1;
                let locs = [loc];
                let mut rd = Rel32ReaderArm::<AddrTraitsA24>::new(&tr, &img, &locs, 0, 0x1_0000);
                assert_eq!(Some(r(loc, tgt)), rd.get_next());
            }
        }
        assert!(ok > 1000);
    }
}
