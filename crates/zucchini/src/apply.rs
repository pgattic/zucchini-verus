//! `zucchini_apply.cc`: every patch is delegated to `zucchini_verified::apply::apply`
//! (`VerifiedDisassembler`), which is formally verified to be total (T1), to produce
//! output of the header's size and CRC (T2) and to equal `apply_spec` in bytes and
//! status (T3). Executable elements go through the trusted `Disasm` boundary
//! (`disasm_link.rs` in the verified crate); see `docs/PHASE8.md`.

use crate::status::{Error, Status};

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// Runs `zucchini_verified::apply::apply` and maps its status.
pub fn apply_verified(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Error> {
    use zucchini_verified::apply::{apply, Status as VStatus};
    apply(old, patch).map_err(|s| match s {
        VStatus::PatchReadError => Error::new(Status::PatchReadError, "Invalid patch."),
        VStatus::InvalidOldImage => Error::new(Status::InvalidOldImage, "Invalid old_image."),
        VStatus::InvalidNewImage => Error::new(Status::InvalidNewImage, "Invalid new_image."),
        VStatus::Fatal => fatal("Patch application failed."),
    })
}

/// Like [`apply_verified`] but skips the final new-file size/CRC check: the
/// element application is the verified `apply_element` with the verified
/// dispatcher, only the last comparison with the header is left out. Used by
/// the hostile-patch tests to reach the success path of mutated patches (they
/// recompute `new_crc` from this output). Not part of the public API.
#[doc(hidden)]
pub fn apply_without_new_check(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Error> {
    use zucchini_verified::apply::append_range;
    use zucchini_verified::apply::apply_element;
    use zucchini_verified::crc32::calculate_crc32;
    use zucchini_verified::dispatch::VerifiedDisassembler;

    let reader = zucchini_verified::patch::parse_patch(patch)
        .ok_or(Error::new(Status::PatchReadError, "Invalid patch."))?;
    let header = reader.header;
    if old.len() as u64 != u64::from(header.old_size) || calculate_crc32(old) != header.old_crc {
        return Err(Error::new(Status::InvalidOldImage, "Invalid old_image."));
    }
    let mut out: Vec<u8> = Vec::new();
    for er in &reader.elements {
        let a = er.em.old_offset as usize;
        let b = a + er.em.old_length as usize;
        let region = old.get(a..b).ok_or(fatal("Old region out of bounds"))?;
        let v = apply_element::<VerifiedDisassembler>(region, er).ok_or(fatal("Patch application failed."))?;
        append_range(&mut out, &v, 0, v.len());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::header::RawDeltaUnit;
    use crate::patch::writer::*;
    use crate::types::{Element, ElementMatch, Equivalence, ExecutableType, PoolTag};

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
    fn apply_status_codes() {
        let (old, new, patch) = build_patch();
        assert_eq!(apply_verified(&old, &patch).unwrap(), new);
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
        assert_eq!(crate::apply(&old, &patch).unwrap(), new);
    }

    #[test]
    fn wrong_old_image() {
        let (mut old, _, patch) = build_patch();
        old[0] ^= 1;
        assert_eq!(crate::apply(&old, &patch).unwrap_err().status, Status::InvalidOldImage);
        assert_eq!(crate::apply(&old[1..], &patch).unwrap_err().status, Status::InvalidOldImage);
    }

    #[test]
    fn wrong_new_crc() {
        let (old, _, mut patch) = build_patch();
        // new_crc is header bytes 20..24.
        patch[20] ^= 0xFF;
        assert_eq!(crate::apply(&old, &patch).unwrap_err().status, Status::InvalidNewImage);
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
            if zucchini_verified::patch::parse_patch(&p).is_some() {
                reached += 1;
                let _ = crate::apply(&old, &p);
            }
        }
        assert!(reached > 0);
    }
}
