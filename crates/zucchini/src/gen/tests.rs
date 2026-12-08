//! Tests for the raw generation path.

use super::*;
use std::num::NonZeroUsize;

pub(crate) struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

fn serialize(w: &EnsemblePatchWriter) -> Vec<u8> {
    let mut out = Vec::new();
    w.serialize_into(&mut out).unwrap();
    out
}

/// Test-only reconstruction of `new` from `old` and a parsed raw patch.
fn reconstruct(old: &[u8], patch: &[u8]) -> Vec<u8> {
    let reader = zucchini_verified::patch::parse_patch(patch).expect("patch must parse");
    let h = reader.header;
    assert!(old.len() == h.old_size as usize && crate::crc32::calculate_crc32(old) == h.old_crc);
    let mut new = vec![0u8; h.new_size as usize];
    for el in &reader.elements {
        let (old_off, old_len) = (el.em.old_offset as usize, el.em.old_length as usize);
        let (new_off, new_len) = (el.em.new_offset as usize, el.em.new_length as usize);
        assert_eq!(ExecutableType::from_u32(el.em.exe_type), ExecutableType::NoOp);
        let old_sub = &old[old_off..old_off + old_len];
        let new_sub = &mut new[new_off..new_off + new_len];
        let mut eqs = el.equivalence_source();
        let mut extra = el.extra_data_source();
        let mut raw = el.raw_delta_source();
        // Copy regions in dst order, interleaved with extra data.
        let mut dst_pos: usize = 0;
        let mut copied: u32 = 0; // position in the concatenated copy regions
        let mut pending = raw.get_next();
        while let Some(e) = eqs.get_next() {
            let gap = e.dst_offset as usize - dst_pos;
            let gap_data = extra.get_next(gap as u32).expect("extra data");
            new_sub[dst_pos..dst_pos + gap].copy_from_slice(gap_data);
            for k in 0..e.length as usize {
                let mut b = old_sub[e.src_offset as usize + k];
                if let Some(d) = pending
                    && d.copy_offset == copied
                {
                    b = b.wrapping_add(d.diff as u8);
                    pending = raw.get_next();
                }
                new_sub[e.dst_offset as usize + k] = b;
                copied += 1;
            }
            dst_pos = e.dst_offset as usize + e.length as usize;
        }
        let tail = new_sub.len() - dst_pos;
        let tail_data = extra.get_next(tail as u32).expect("tail extra data");
        new_sub[dst_pos..].copy_from_slice(tail_data);
        assert!(extra.done());
        assert!(pending.is_none());
        assert!(raw.done());
        assert!(el.reference_delta_source().done());
    }
    assert!(new.len() == h.new_size as usize && crate::crc32::calculate_crc32(&new) == h.new_crc);
    new
}

fn roundtrip(old: &[u8], new: &[u8]) -> usize {
    let w = generate_buffer_raw(old, new).unwrap();
    let patch = serialize(&w);
    assert_eq!(reconstruct(old, &patch), new);
    patch.len()
}

#[test]
fn identical_is_small() {
    let data: Vec<u8> = (0..4000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    let size = roundtrip(&data, &data);
    assert!(size < 100, "patch size {size}");
}

#[test]
fn small_cases() {
    roundtrip(b"x", b"x");
    roundtrip(b"x", b"y");
    roundtrip(b"banana", b"banana");
    roundtrip(b"banana", b"zzzz");
    roundtrip(b"bananaxxxxxxxxpineapple", b"bananayyyyyyyypineapple");
    roundtrip(b"foobanana11xxpineapplexx", b"banana11yypineappleyy");
    roundtrip(b"The quick brown fox jumps over the lazy dog", b"The quick brown cat jumped over the lazy dogs!");
}

#[test]
fn generate_buffer_matches_raw() {
    let old = b"hello hello hello world, this is old data".to_vec();
    let new = b"hello hello world, this is new data!".to_vec();
    let a = serialize(&generate_buffer(&old, &new).unwrap());
    let b = serialize(&generate_buffer_raw(&old, &new).unwrap());
    assert_eq!(a, b);
}

#[test]
fn raw_delta_and_extra_data_content() {
    let old: Vec<u8> = (0..200u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut new = old.clone();
    new[50] = new[50].wrapping_add(3);
    new.extend_from_slice(b"TAIL-DATA");
    let w = generate_buffer_raw(&old, &new).unwrap();
    let patch = serialize(&w);
    let reader = zucchini_verified::patch::parse_patch(&patch).unwrap();
    let el = &reader.elements[0];
    let mut raw = el.raw_delta_source();
    let d = raw.get_next().unwrap();
    assert_eq!((d.copy_offset, d.diff), (50, 3));
    assert!(raw.get_next().is_none());
    assert_eq!(el.extra_data, b"TAIL-DATA");
    assert_eq!(reconstruct(&old, &patch), new);
}

fn random_bytes(rng: &mut Rng, len: usize, alpha: u64) -> Vec<u8> {
    (0..len).map(|_| rng.below(alpha) as u8).collect()
}

fn mutate(rng: &mut Rng, old: &[u8]) -> Vec<u8> {
    let mut new = old.to_vec();
    let edits = 1 + rng.below(12);
    for _ in 0..edits {
        let pos = rng.below(new.len() as u64 + 1) as usize;
        match rng.below(3) {
            0 => {
                let n = 1 + rng.below(20) as usize;
                let ins = random_bytes(rng, n, 256);
                new.splice(pos..pos, ins);
            }
            1 => {
                let end = (pos + 1 + rng.below(20) as usize).min(new.len());
                new.drain(pos.min(end)..end);
            }
            _ => {
                if !new.is_empty() {
                    let p = pos.min(new.len() - 1);
                    new[p] ^= 1 + rng.below(255) as u8;
                }
            }
        }
    }
    new
}

#[test]
fn property_roundtrip() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for iter in 0..300 {
        let len = rng.below(2000) as usize;
        let alpha = [2, 4, 16, 256][rng.below(4) as usize];
        let old = random_bytes(&mut rng, len, alpha);
        let new = match iter % 3 {
            0 => mutate(&mut rng, &old),
            1 => {
                let l2 = rng.below(2000) as usize;
                random_bytes(&mut rng, l2, alpha)
            }
            _ => {
                // Block-shuffled copy of old.
                let mut v = Vec::new();
                for _ in 0..4 {
                    if old.is_empty() {
                        break;
                    }
                    let a = rng.below(old.len() as u64) as usize;
                    let b = (a + rng.below(300) as usize).min(old.len());
                    v.extend_from_slice(&old[a..b]);
                }
                v
            }
        };
        if new.is_empty() {
            continue; // zero-size elements are rejected by the patch reader
        }
        let w = generate_buffer_raw(&old, &new).unwrap();
        let patch = serialize(&w);
        assert_eq!(reconstruct(&old, &patch), new, "iter {iter}");
    }
}

#[test]
fn mutated_data_gives_compact_patch() {
    let mut rng = Rng(12345);
    let old = random_bytes(&mut rng, 20000, 256);
    let new = mutate(&mut rng, &old);
    let size = roundtrip(&old, &new);
    assert!(size < 1500, "patch size {size}");
}

#[test]
#[ignore]
fn perf_one_megabyte() {
    let mut rng = Rng(987654321);
    let old = random_bytes(&mut rng, 1 << 20, 256);
    let mut new = old.clone();
    for _ in 0..200 {
        let pos = rng.below(new.len() as u64) as usize;
        match rng.below(3) {
            0 => {
                new.insert(pos, rng.below(256) as u8);
            }
            1 => {
                new.remove(pos);
            }
            _ => new[pos] ^= 0x55,
        }
    }
    let t = std::time::Instant::now();
    let w = generate_buffer_raw(&old, &new).unwrap();
    let patch = serialize(&w);
    eprintln!("1 MiB gen: {:?}, patch {} bytes", t.elapsed(), patch.len());
    assert_eq!(reconstruct(&old, &patch), new);
}

// ---------- ported from zucchini_gen_unittest.cc ----------

mod gen_unittest {
    use super::*;
    use crate::buffer_source::BufferSource;
    use crate::disasm::ReferenceTypeTraits;
    use crate::patch::reader::ReferenceDeltaSource;
    use crate::target_pool::TargetPool;
    use crate::types::{Equivalence, EquivalenceCandidate, PoolTag, Reference, TypeTag};
    use reference_set::ReferenceSet;

    fn refs(v: &[(u32, u32)]) -> Vec<Reference> {
        v.iter().map(|&(location, target)| Reference { location, target }).collect()
    }

    #[test]
    fn find_extra_targets_cases() {
        let f = |a: &[u32], b: &[u32]| find_extra_targets(a, b);
        assert_eq!(f(&[], &[]), Vec::<u32>::new());
        assert_eq!(f(&[3], &[]), Vec::<u32>::new());
        assert_eq!(f(&[3], &[3]), Vec::<u32>::new());
        assert_eq!(f(&[3], &[4]), vec![4]);
        assert_eq!(f(&[3], &[3, 4]), vec![4]);
        assert_eq!(f(&[2, 3], &[3, 4]), vec![4]);
        assert_eq!(f(&[2, 4], &[3, 5]), vec![3, 5]);
    }

    fn references_delta(
        old_refs: &[(u32, u32)],
        new_refs: &[(u32, u32)],
        exp_old_targets: &[u32],
        exp_projected: &[u32],
        eqs: &[(u32, u32, u32)],
    ) -> Vec<i32> {
        let traits = ReferenceTypeTraits { width: 1, type_tag: TypeTag(0), pool_tag: PoolTag(0) };
        let make = |r: &[(u32, u32)]| {
            let r = refs(r);
            let mut targets = TargetPool::new();
            targets.insert_targets_from_references(&r);
            let mut set = ReferenceSet::new(traits);
            set.init_references(&r);
            (targets, set)
        };
        let (old_targets, old_set) = make(old_refs);
        assert_eq!(old_targets.targets(), exp_old_targets);
        let (new_targets, new_set) = make(new_refs);
        let map = EquivalenceMap::from_candidates(
            eqs.iter()
                .map(|&(s, d, l)| EquivalenceCandidate {
                    eq: Equivalence { src_offset: s, dst_offset: d, length: l },
                    similarity: 0.0,
                })
                .collect(),
        );
        let list: Vec<Equivalence> = map.iter().map(|c| c.eq).collect();
        let mapper = OffsetMapper::from_equivalences(&list, 1_000_000, 1_001_000);
        let mut projected = old_targets.clone();
        projected.filter_and_project(&mapper);
        let extra = find_extra_targets(projected.targets(), new_targets.targets());
        projected.insert_targets(&extra);
        assert_eq!(projected.targets(), exp_projected);

        let mut sink = ReferenceDeltaSink::new();
        generate_references_delta(&old_set, &new_set, &projected, &mapper, &map, &mut sink).unwrap();
        let mut buf = Vec::new();
        sink.serialize_into(&mut buf).unwrap();
        let mut src = BufferSource::new(&buf);
        let mut source = ReferenceDeltaSource::parse(&mut src).unwrap();
        let mut out = Vec::new();
        while let Some(d) = source.get_next() {
            out.push(d);
        }
        assert!(source.done());
        out
    }

    #[test]
    fn references_delta_cases() {
        let d = references_delta;
        assert_eq!(d(&[], &[], &[], &[], &[]), Vec::<i32>::new());
        assert_eq!(d(&[(10, 0)], &[(20, 0)], &[0], &[0], &[]), Vec::<i32>::new());
        assert_eq!(d(&[(10, 3)], &[(20, 3)], &[3], &[3], &[(3, 3, 1), (10, 20, 4)]), vec![0]);
        assert_eq!(d(&[(10, 3)], &[(20, 3)], &[3], &[3, 4], &[(3, 4, 1), (10, 20, 4)]), vec![-1]);
        assert_eq!(d(&[(10, 3)], &[(20, 3)], &[3], &[2, 3], &[(3, 2, 1), (10, 20, 4)]), vec![1]);
        assert_eq!(
            d(
                &[(10, 3), (11, 4)],
                &[(20, 3), (21, 4)],
                &[3, 4],
                &[2, 3, 4, 5],
                &[(3, 2, 1), (4, 5, 1), (10, 20, 4)]
            ),
            vec![1, -1]
        );
        assert_eq!(
            d(
                &[(10, 3), (11, 4), (12, 5), (13, 6)],
                &[(20, 3), (21, 4), (22, 5), (23, 6)],
                &[3, 4, 5, 6],
                &[3, 4, 5, 6],
                &[(3, 3, 4), (11, 21, 2)]
            ),
            vec![0, 0]
        );
        assert_eq!(
            d(&[(10, 0), (12, 1)], &[(10, 0), (12, 1)], &[0, 1], &[0, 1], &[(0, 0, 2), (12, 10, 2), (10, 12, 2)]),
            vec![-1, 1]
        );
        assert_eq!(
            d(&[(0, 0), (2, 2)], &[(0, 0), (2, 2)], &[0, 2], &[0, 2], &[(2, 0, 2), (0, 2, 2)]),
            vec![0, 0]
        );
        assert_eq!(
            d(
                &[(10, 0), (12, 1), (14, 2)],
                &[(10, 0), (12, 1), (14, 2)],
                &[0, 1, 2],
                &[0, 1, 2],
                &[(0, 0, 3), (14, 10, 2), (10, 14, 2)]
            ),
            vec![-2, 2]
        );
        assert_eq!(
            d(
                &[(11, 0), (14, 1), (17, 2)],
                &[(11, 0), (14, 1), (17, 2)],
                &[0, 1, 2],
                &[0, 1, 2],
                &[(0, 0, 3), (16, 10, 3), (10, 16, 3)]
            ),
            vec![-2, 2]
        );
        assert_eq!(
            d(
                &[(10, 0), (14, 2), (16, 1)],
                &[(10, 0), (14, 2)],
                &[0, 1, 2],
                &[0, 1, 2],
                &[(0, 0, 3), (14, 10, 2), (12, 12, 2), (10, 14, 2)]
            ),
            vec![-2, 2]
        );
    }
}

#[test]
fn run_jobs_returns_results_in_index_order() {
    for t in [1, 2, 3, 8] {
        let r = run_jobs(20, NonZeroUsize::new(t), |i| i % 5, |i| i * i);
        assert_eq!(r, (0..20).map(|i| i * i).collect::<Vec<_>>());
    }
    assert!(run_jobs(0, NonZeroUsize::new(4), |_| 0, |i| i).is_empty());
}

/// A worker panic surfaces on the calling thread (and so in `generate_total`'s `catch_unwind`).
#[test]
fn run_jobs_worker_panic_reaches_caller() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(|| {
        run_jobs(8, NonZeroUsize::new(4), |_| 0, |i| if i == 5 { panic!("worker") } else { i })
    });
    let patch = crate::generate_total(
        b"old data to patch",
        b"new data to patch!!",
        || {
            run_jobs(4, NonZeroUsize::new(4), |_| 0, |i| if i == 2 { panic!("worker") } else { i });
            unreachable!()
        },
        None::<fn() -> Result<Vec<u8>, Error>>,
    );
    std::panic::set_hook(prev);
    assert!(r.is_err());
    // Falls back to the proven literal patch.
    assert_eq!(crate::apply(b"old data to patch", &patch.unwrap()).unwrap(), b"new data to patch!!");
}
