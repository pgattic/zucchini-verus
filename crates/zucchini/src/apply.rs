//! Port of `zucchini_apply.cc`. Every C++ `CHECK` becomes `Err(Fatal)`.
//!
//! Two implementations live here:
//!
//! - **Verified path** (`apply_buffer`, `zucchini::apply`): when every element
//!   of the patch is `NoOp` (raw patches, which is everything the generator
//!   emits until disassemblers are ported), application is delegated to
//!   `zucchini_verified::apply::apply_verified`, which is formally verified
//!   to be total (T1), to produce output of the header's size and CRC (T2) and
//!   to equal `apply_spec` in bytes and status (T3); see `docs/PHASE1.md`.
//!   Its `Status` maps to this crate's `Status` with the same numeric codes.
//! - **Unverified path** (`apply_buffer_unchecked`, `apply_buffer_unverified`):
//!   the straightforward port below. It is used only for patches containing
//!   non-`NoOp` elements (needs the disassembler/reference-correction code,
//!   which the verified crate does not model: it answers `Fatal`), and as the
//!   reference implementation of the differential tests.

use std::collections::BTreeMap;

use crate::disasm::{Disassembler, ReferenceTypeTraits};
use crate::offset_mapper::OffsetMapper;
use crate::patch::reader::{EnsemblePatchReader, PatchElementReader};
use crate::status::{Error, Status};
use crate::target_pool::TargetPool;
use crate::types::{ExecutableType, Offset, PoolTag};

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// Copies extra data and equivalences from `old_image` into `new_image`.
pub fn apply_equivalence_and_extra_data(
    old_image: &[u8],
    patch_reader: &PatchElementReader<'_>,
    new_image: &mut [u8],
) -> Result<(), Error> {
    let mut equiv_source = patch_reader.equivalence_source();
    let mut extra_source = patch_reader.extra_data_source();
    let mut dst_it = 0usize;

    while let Some(eq) = equiv_source.get_next() {
        let next_dst = eq.dst_offset as usize;
        if next_dst < dst_it || next_dst > new_image.len() {
            return Err(fatal("Equivalence destination out of order or out of bounds"));
        }
        let gap = (next_dst - dst_it) as Offset;
        let extra = extra_source.get_next(gap).ok_or(fatal("Error reading extra_data"))?;
        if extra.len() != gap as usize {
            return Err(fatal("Error reading extra_data"));
        }
        new_image[dst_it..next_dst].copy_from_slice(extra);

        let src = eq.src_offset as usize;
        let len = eq.length as usize;
        let src_end = src.checked_add(len).ok_or(fatal("Equivalence source overflow"))?;
        let dst_end = next_dst.checked_add(len).ok_or(fatal("Equivalence dest overflow"))?;
        if src_end > old_image.len() || dst_end > new_image.len() {
            return Err(fatal("Equivalence out of bounds"));
        }
        new_image[next_dst..dst_end].copy_from_slice(&old_image[src..src_end]);
        dst_it = dst_end;
    }
    let gap = u32::try_from(new_image.len() - dst_it).map_err(|_| fatal("Image too large"))?;
    let extra = extra_source.get_next(gap).ok_or(fatal("Error reading extra_data"))?;
    if extra.len() != gap as usize {
        return Err(fatal("Error reading extra_data"));
    }
    new_image[dst_it..].copy_from_slice(extra);
    if !equiv_source.done() || !extra_source.done() {
        return Err(fatal("Found trailing equivalence and extra_data"));
    }
    Ok(())
}

/// Adds raw byte deltas into `new_image`.
pub fn apply_raw_delta(patch_reader: &PatchElementReader<'_>, new_image: &mut [u8]) -> Result<(), Error> {
    let mut equiv_source = patch_reader.equivalence_source();
    let mut delta_source = patch_reader.raw_delta_source();
    let mut equivalence = equiv_source.get_next();
    let mut base_copy_offset: Offset = 0;
    while let Some(delta) = delta_source.get_next() {
        while let Some(eq) = equivalence {
            let end = base_copy_offset.checked_add(eq.length).ok_or(fatal("Raw delta overflow"))?;
            if end <= delta.copy_offset {
                base_copy_offset = end;
                equivalence = equiv_source.get_next();
            } else {
                break;
            }
        }
        let eq = equivalence.ok_or(fatal("Error reading equivalences"))?;
        if delta.copy_offset < base_copy_offset {
            return Err(fatal("Raw delta before equivalence"));
        }
        let rel = delta.copy_offset - base_copy_offset;
        if rel >= eq.length {
            return Err(fatal("Raw delta beyond equivalence"));
        }
        let idx = (eq.dst_offset as usize)
            .checked_add(rel as usize)
            .ok_or(fatal("Raw delta overflow"))?;
        let slot = new_image.get_mut(idx).ok_or(fatal("Raw delta out of bounds"))?;
        *slot = slot.wrapping_add(delta.diff as u8);
    }
    if !delta_source.done() {
        return Err(fatal("Found trailing raw_delta"));
    }
    Ok(())
}

/// Corrects reference targets in `new_image` using the reference deltas.
pub fn apply_references_correction(
    exe_type: ExecutableType,
    old_image: &[u8],
    patch: &PatchElementReader<'_>,
    new_image: &mut [u8],
) -> Result<(), Error> {
    let mut old_disasm = Disassembler::make(old_image, exe_type)
        .ok_or(fatal("Failed to create Disassembler"))?;
    let mut new_disasm = Disassembler::make(new_image, exe_type)
        .ok_or(fatal("Failed to create Disassembler"))?;
    if old_disasm.size() != old_image.len() || new_disasm.size() != new_image.len() {
        return Err(fatal("Disassembler and element size mismatch"));
    }

    let mut ref_delta_source = patch.reference_delta_source();
    let old_groups = old_disasm.reference_groups();
    let new_groups = new_disasm.reference_groups();

    if !old_groups.is_empty() {
        let old_size = u32::try_from(old_image.len()).map_err(|_| fatal("Image too large"))?;
        let new_size = u32::try_from(new_image.len()).map_err(|_| fatal("Image too large"))?;

        let mut pool_groups: BTreeMap<PoolTag, Vec<ReferenceTypeTraits>> = BTreeMap::new();
        let mut i = 0;
        while i < old_groups.len() {
            pool_groups.entry(old_groups[i].pool_tag).or_default().push(old_groups[i]);
            i += 1;
        }
        let offset_mapper = OffsetMapper::from_source(patch.equivalence_source(), old_size, new_size);

        for (&pool_tag, sub_groups) in pool_groups.iter() {
            let mut targets = TargetPool::new();
            let mut g = 0;
            while g < sub_groups.len() {
                let refs = old_disasm.try_read_references(sub_groups[g].type_tag, 0, old_size)?;
                targets.insert_targets_from_references(&refs);
                g += 1;
            }
            targets.filter_and_project(&offset_mapper);

            let mut target_source = patch.extra_target_source(pool_tag);
            targets.insert_targets_from_source(&mut target_source);
            if !target_source.done() {
                return Err(fatal("Found trailing extra_targets"));
            }

            let mut g = 0;
            while g < sub_groups.len() {
                let group = sub_groups[g];
                g += 1;
                // The writer group is looked up by type_tag, as in C++.
                let new_group = new_groups
                    .get(group.type_tag.value() as usize)
                    .ok_or(fatal("Missing new reference group"))?;
                let mut ref_writer = new_disasm.make_writer(new_group.type_tag);
                let mut equiv_source = patch.equivalence_source();
                while let Some(eq) = equiv_source.get_next() {
                    let refs = old_disasm.try_read_references(group.type_tag, eq.src_offset, eq.src_end())?;
                    let mut r = 0;
                    while r < refs.len() {
                        let mut reference = refs[r];
                        r += 1;
                        debug_assert!(reference.location >= eq.src_offset);
                        debug_assert!(reference.location < eq.src_end());

                        let projected = offset_mapper.extended_forward_project(reference.target);
                        let expected_key = targets.key_for_nearest_offset(projected);
                        let delta = ref_delta_source
                            .get_next()
                            .ok_or(fatal("Error reading reference_delta"))?;
                        let key = expected_key.wrapping_add(delta as u32);
                        if !targets.key_is_valid(key) {
                            return Err(fatal("Invalid reference_delta"));
                        }
                        reference.target = targets.offset_for_key(key);
                        reference.location = reference
                            .location
                            .wrapping_sub(eq.src_offset)
                            .wrapping_add(eq.dst_offset);
                        ref_writer.put_next(new_image, reference)?;
                    }
                }
            }
        }
    }
    if !ref_delta_source.done() {
        return Err(fatal("Found trailing ref_delta_source"));
    }
    Ok(())
}

/// Applies one element patch: equivalences + extra data, raw delta, then
/// reference correction.
pub fn apply_element(
    exe_type: ExecutableType,
    old_image: &[u8],
    patch_reader: &PatchElementReader<'_>,
    new_image: &mut [u8],
) -> Result<(), Error> {
    apply_equivalence_and_extra_data(old_image, patch_reader, new_image)?;
    apply_raw_delta(patch_reader, new_image)?;
    apply_references_correction(exe_type, old_image, patch_reader, new_image)
}

/// Applies a parsed patch to `old`, returning the new image. Uses the formally
/// verified implementation when every element is `NoOp` (see the module docs).
pub fn apply_buffer(old: &[u8], patch: &EnsemblePatchReader<'_>) -> Result<Vec<u8>, Error> {
    if all_noop(patch) {
        return apply_verified(old, patch.patch_bytes());
    }
    apply_buffer_unverified(old, patch)
}

fn all_noop(patch: &EnsemblePatchReader<'_>) -> bool {
    let mut i = 0;
    while i < patch.elements().len() {
        if patch.elements()[i].element_match().exe_type() != ExecutableType::NoOp {
            return false;
        }
        i += 1;
    }
    true
}

/// Runs `zucchini_verified::apply::apply_verified` and maps its status.
pub fn apply_verified(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Error> {
    use zucchini_verified::apply::{apply_verified, Status as VStatus};
    apply_verified(old, patch).map_err(|s| match s {
        VStatus::PatchReadError => Error::new(Status::PatchReadError, "Invalid patch."),
        VStatus::InvalidOldImage => Error::new(Status::InvalidOldImage, "Invalid old_image."),
        VStatus::InvalidNewImage => Error::new(Status::InvalidNewImage, "Invalid new_image."),
        VStatus::Fatal => fatal("Patch application failed."),
    })
}

/// The unverified port of `Apply` (including the final new-file check). Kept
/// for non-`NoOp` elements and as the reference for differential tests.
#[doc(hidden)]
pub fn apply_buffer_unverified(old: &[u8], patch: &EnsemblePatchReader<'_>) -> Result<Vec<u8>, Error> {
    let new_image = apply_buffer_unchecked(old, patch)?;
    if !patch.check_new_file(&new_image) {
        return Err(Error::new(Status::InvalidNewImage, "Invalid new_image."));
    }
    Ok(new_image)
}

/// Like `apply_buffer_unverified` but skips the final new-file size/CRC check. For differential testing only.
#[doc(hidden)]
pub fn apply_buffer_unchecked(old: &[u8], patch: &EnsemblePatchReader<'_>) -> Result<Vec<u8>, Error> {
    if !patch.check_old_file(old) {
        return Err(Error::new(Status::InvalidOldImage, "Invalid old_image."));
    }
    let mut new_image = vec![0u8; patch.header().new_size as usize];
    let mut i = 0;
    while i < patch.elements().len() {
        let element = &patch.elements()[i];
        i += 1;
        let m = element.element_match();
        let old_r = m.old_element.region();
        let new_r = m.new_element.region();
        let old_end = old_r.offset.checked_add(old_r.size).ok_or(fatal("Old region overflow"))?;
        let new_end = new_r.offset.checked_add(new_r.size).ok_or(fatal("New region overflow"))?;
        let old_slice = old.get(old_r.offset..old_end).ok_or(fatal("Old region out of bounds"))?;
        let new_slice = new_image
            .get_mut(new_r.offset..new_end)
            .ok_or(fatal("New region out of bounds"))?;
        apply_element(m.exe_type(), old_slice, element, new_slice)?;
    }
    Ok(new_image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::header::RawDeltaUnit;
    use crate::patch::writer::*;
    use crate::types::{Element, ElementMatch, Equivalence};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn noop_match(old_len: usize, new_len: usize) -> ElementMatch {
        ElementMatch {
            old_element: Element::new(0, old_len, ExecutableType::NoOp),
            new_element: Element::new(0, new_len, ExecutableType::NoOp),
        }
    }

    /// Builds a one-element raw patch: new = old[2..6] ++ "XY" ++ old[0..3]
    /// with the byte at new[1] incremented by 3.
    fn build_patch() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let old = b"abcdefghij".to_vec();
        let mut new = Vec::new();
        new.extend_from_slice(&old[2..6]);
        new.extend_from_slice(b"XY");
        new.extend_from_slice(&old[0..3]);
        new[1] = new[1].wrapping_add(3);

        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(noop_match(old.len(), new.len()));
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 2, dst_offset: 0, length: 4 });
        es.put_next(Equivalence { src_offset: 0, dst_offset: 6, length: 3 });
        pe.set_equivalence_sink(es);
        let mut xs = ExtraDataSink::new();
        xs.put_next(b"XY");
        pe.set_extra_data_sink(xs);
        let mut rs = RawDeltaSink::new();
        rs.put_next(RawDeltaUnit { copy_offset: 1, diff: 3 });
        pe.set_raw_delta_sink(rs);
        w.add_element(pe);
        let mut out = Vec::new();
        w.serialize_into(&mut out).unwrap();
        (old, new, out)
    }


    #[test]
    fn verified_path_matches_unverified_port() {
        let (old, new, patch) = build_patch();
        assert_eq!(apply_verified(&old, &patch).unwrap(), new);
        assert_eq!(crate::apply_unverified(&old, &patch).unwrap(), new);
        let mut bad = patch.clone();
        bad[20] ^= 1; // new_crc
        assert_eq!(apply_verified(&old, &bad).unwrap_err().status, Status::InvalidNewImage);
        assert_eq!(apply_verified(&old, &patch[..10]).unwrap_err().status, Status::PatchReadError);
        let mut wrong = old.clone();
        wrong[0] ^= 1;
        assert_eq!(apply_verified(&wrong, &patch).unwrap_err().status, Status::InvalidOldImage);
    }
    #[test]
    fn apply_raw_patch() {
        let (old, new, patch) = build_patch();
        let reader = EnsemblePatchReader::new(&patch).unwrap();
        assert_eq!(apply_buffer(&old, &reader).unwrap(), new);
        assert_eq!(crate::apply(&old, &patch).unwrap(), new);
    }

    #[test]
    fn wrong_old_image() {
        let (mut old, _, patch) = build_patch();
        old[0] ^= 1;
        let reader = EnsemblePatchReader::new(&patch).unwrap();
        assert_eq!(apply_buffer(&old, &reader).unwrap_err().status, Status::InvalidOldImage);
        assert_eq!(apply_buffer(&old[1..], &reader).unwrap_err().status, Status::InvalidOldImage);
    }

    #[test]
    fn wrong_new_crc() {
        let (old, _, mut patch) = build_patch();
        // new_crc is header bytes 20..24.
        patch[20] ^= 0xFF;
        let reader = EnsemblePatchReader::new(&patch).unwrap();
        assert_eq!(apply_buffer(&old, &reader).unwrap_err().status, Status::InvalidNewImage);
    }

    #[test]
    fn parse_error_maps_to_patch_read_error() {
        let e = crate::apply(b"abc", b"garbage").unwrap_err();
        assert_eq!(e.status, Status::PatchReadError);
    }

    #[test]
    fn pure_extra_data_patch() {
        let old = b"old".to_vec();
        let new = b"brand new".to_vec();
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(noop_match(old.len(), new.len()));
        let mut xs = ExtraDataSink::new();
        xs.put_next(&new);
        pe.set_extra_data_sink(xs);
        w.add_element(pe);
        let mut out = Vec::new();
        w.serialize_into(&mut out).unwrap();
        assert_eq!(crate::apply(&old, &out).unwrap(), new);
    }

    #[test]
    fn trailing_reference_delta_is_fatal() {
        let old = b"abcdefghij".to_vec();
        let new = old.clone();
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(noop_match(old.len(), new.len()));
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 0, dst_offset: 0, length: 10 });
        pe.set_equivalence_sink(es);
        let mut rd = ReferenceDeltaSink::new();
        rd.put_next(5);
        pe.set_reference_delta_sink(rd);
        w.add_element(pe);
        let mut out = Vec::new();
        w.serialize_into(&mut out).unwrap();
        assert_eq!(crate::apply(&old, &out).unwrap_err().status, Status::Fatal);
    }

    #[test]
    fn extra_targets_for_missing_pool_ignored() {
        let old = b"abcdefghij".to_vec();
        let new = old.clone();
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(noop_match(old.len(), new.len()));
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 0, dst_offset: 0, length: 10 });
        pe.set_equivalence_sink(es);
        let mut ts = TargetSink::new();
        ts.put_next(3);
        pe.set_target_sink(PoolTag(0), ts);
        w.add_element(pe);
        let mut out = Vec::new();
        w.serialize_into(&mut out).unwrap();
        assert_eq!(crate::apply(&old, &out).unwrap(), new);
    }

    #[test]
    fn raw_delta_without_equivalence_is_fatal() {
        let old = b"abcdefghij".to_vec();
        let new = b"0123456789".to_vec();
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(noop_match(old.len(), new.len()));
        let mut xs = ExtraDataSink::new();
        xs.put_next(&new);
        pe.set_extra_data_sink(xs);
        let mut rs = RawDeltaSink::new();
        rs.put_next(RawDeltaUnit { copy_offset: 0, diff: 1 });
        pe.set_raw_delta_sink(rs);
        w.add_element(pe);
        let mut out = Vec::new();
        w.serialize_into(&mut out).unwrap();
        assert_eq!(crate::apply(&old, &out).unwrap_err().status, Status::Fatal);
    }

    #[test]
    fn unported_exe_type_is_fatal() {
        let old = b"abcdefghij".to_vec();
        let new = old.clone();
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut m = noop_match(10, 10);
        m.old_element.exe_type = ExecutableType::Win32X86;
        m.new_element.exe_type = ExecutableType::Win32X86;
        let mut pe = PatchElementWriter::new(m);
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 0, dst_offset: 0, length: 10 });
        pe.set_equivalence_sink(es);
        w.add_element(pe);
        let mut out = Vec::new();
        w.serialize_into(&mut out).unwrap();
        assert_eq!(crate::apply(&old, &out).unwrap_err().status, Status::Fatal);
    }

    #[test]
    fn mutated_patches_never_panic() {
        let (old, _, patch) = build_patch();
        let mut rng = Rng(0x9E3779B97F4A7C15);
        for _ in 0..20000 {
            let mut p = patch.clone();
            let n = 1 + rng.next() % 4;
            for _ in 0..n {
                let idx = (rng.next() % p.len() as u64) as usize;
                match rng.next() % 3 {
                    0 => p[idx] = rng.next() as u8,
                    1 => p[idx] ^= 1 << (rng.next() % 8),
                    _ => {
                        if rng.next().is_multiple_of(2) && p.len() > 1 {
                            p.truncate(idx.max(1));
                        } else {
                            p.insert(idx, rng.next() as u8);
                        }
                    }
                }
            }
            let _ = crate::apply(&old, &p);
        }
    }

    /// Mutations that keep the CRC/header valid so apply logic is reached:
    /// mutate only the element body (past the 24+4 byte headers).
    #[test]
    fn mutated_bodies_never_panic() {
        let (old, _, patch) = build_patch();
        let mut rng = Rng(0xDEADBEEFCAFEF00D);
        let mut reached = 0;
        for _ in 0..20000 {
            let mut p = patch.clone();
            let idx = 28 + 22 + (rng.next() % (p.len() as u64 - 50)) as usize;
            p[idx] = rng.next() as u8;
            if let Ok(r) = EnsemblePatchReader::new(&p) {
                reached += 1;
                let _ = apply_buffer(&old, &r);
            }
        }
        assert!(reached > 0);
    }
}
