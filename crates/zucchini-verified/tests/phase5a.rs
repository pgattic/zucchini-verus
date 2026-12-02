//! Differential tests for the stage 5a building blocks (sorts, `OffsetMapper`,
//! `TargetPool`) against the unverified `zucchini` crate.

use std::time::Instant;

use zucchini::offset_mapper::OffsetMapper as RefOm;
use zucchini::target_pool::TargetPool as RefPool;
use zucchini::types::Equivalence as RefEq;
use zucchini_verified::offset_mapper::OffsetMapper as VerOm;
use zucchini_verified::patch_spec::Equivalence as VerEq;
use zucchini_verified::sort::{sort_and_uniquify_u32, sort_eqs, sort_u32};
use zucchini_verified::target_pool::TargetPool as VerPool;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// A u32 from one of several distributions (small, near MAX, near the
    /// fake-offset bound, uniform).
    fn offset(&mut self, small: u32) -> u32 {
        match self.below(10) {
            0 => u32::MAX - self.below(24) as u32,
            1 => (u32::MAX / 2).wrapping_add(self.below(24) as u32).wrapping_sub(12),
            2 => self.next() as u32,
            _ => self.below(small as u64 + 1) as u32,
        }
    }
}

fn to_ref(e: &VerEq) -> RefEq {
    RefEq { src_offset: e.src_offset, dst_offset: e.dst_offset, length: e.length }
}

fn ver_eq(s: u32, d: u32, l: u32) -> VerEq {
    VerEq { src_offset: s, dst_offset: d, length: l }
}

fn rand_eqs(rng: &mut Rng) -> Vec<VerEq> {
    let n = rng.below(40) as usize;
    let small = [8u32, 30, 200][rng.below(3) as usize];
    (0..n)
        .map(|_| {
            let len = match rng.below(8) {
                0 => 0,
                1 => rng.offset(small),
                _ => rng.below(small as u64 / 2 + 2) as u32,
            };
            ver_eq(rng.offset(small), rng.offset(small), len)
        })
        .collect()
}

#[test]
fn sort_u32_random() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for it in 0..3000 {
        let n = if it % 100 == 0 { rng.below(3000) as usize } else { rng.below(64) as usize };
        let range = [3u32, 20, u32::MAX][rng.below(3) as usize];
        let v: Vec<u32> = (0..n)
            .map(|_| if range == u32::MAX { rng.offset(100) } else { rng.below(range as u64) as u32 })
            .collect();
        let mut want = v.clone();
        want.sort_unstable();
        let mut got = v.clone();
        sort_u32(&mut got);
        assert_eq!(got, want);
        let mut want_u = want.clone();
        want_u.dedup();
        let mut got_u = v;
        sort_and_uniquify_u32(&mut got_u);
        assert_eq!(got_u, want_u);
    }
    let mut e: Vec<u32> = vec![];
    sort_u32(&mut e);
    assert!(e.is_empty());
}

#[test]
fn sort_eqs_random() {
    let mut rng = Rng(0xdead_beef_1234_5678);
    for _ in 0..3000 {
        let v = rand_eqs(&mut rng);
        let mut want = v.clone();
        want.sort_unstable_by_key(|e| (e.src_offset, e.length.wrapping_neg(), e.dst_offset));
        let mut got = v;
        sort_eqs(&mut got);
        let key = |e: &VerEq| (e.src_offset, e.length, e.dst_offset);
        assert_eq!(got.iter().map(key).collect::<Vec<_>>(), want.iter().map(key).collect::<Vec<_>>());
    }
}

#[test]
fn sort_u32_perf() {
    let mut rng = Rng(42);
    let mut v: Vec<u32> = (0..1_000_000).map(|_| rng.next() as u32).collect();
    let mut want = v.clone();
    want.sort_unstable();
    let t = Instant::now();
    sort_u32(&mut v);
    let dt = t.elapsed();
    eprintln!("sort_u32 1e6: {dt:?}");
    assert_eq!(v, want);
    assert!(dt.as_secs_f64() < 2.0, "sort too slow: {dt:?}");
}

fn check_mapper(eqs: &[VerEq], old: u32, new: u32, rng: &mut Rng) {
    let ref_eqs: Vec<RefEq> = eqs.iter().map(to_ref).collect();
    let r = RefOm::from_equivalences(&ref_eqs, old, new);
    let v = VerOm::new(eqs.to_vec(), old, new);
    let got: Vec<RefEq> = v.equivalences.iter().map(to_ref).collect();
    assert_eq!(got, r.equivalences(), "prune {eqs:?}", eqs = ref_eqs);
    // Extended forward projection at interesting and random offsets.
    let mut probes: Vec<u32> = (0..old.min(80).saturating_add(10)).collect();
    probes.extend([
        old.wrapping_sub(1),
        old,
        old.wrapping_add(1),
        u32::MAX,
        u32::MAX - 1,
        u32::MAX / 2,
        u32::MAX / 2 - 1,
        u32::MAX / 2 + 1,
    ]);
    for _ in 0..30 {
        probes.push(rng.offset(old.max(1)));
    }
    for &o in &probes {
        assert_eq!(
            v.extended_forward_project(o),
            r.extended_forward_project(o),
            "efp({o}) old={old} new={new} eqs={:?}",
            r.equivalences()
        );
    }
    // Forward project all (sorted offsets, with duplicates).
    for _ in 0..4 {
        let m = rng.below(30) as usize;
        let mut offs: Vec<u32> = (0..m).map(|_| rng.offset(old.max(1))).collect();
        offs.sort_unstable();
        let mut a = offs.clone();
        let mut b = offs;
        v.forward_project_all(&mut a);
        r.forward_project_all(&mut b);
        assert_eq!(a, b, "fpa");
    }
    // Naive projection with a random unit.
    let unit = VerEq {
        src_offset: rng.offset(old.max(1)),
        dst_offset: rng.offset(new.max(1)),
        length: rng.below(10) as u32,
    };
    for &o in probes.iter().take(20) {
        assert_eq!(
            v.naive_extended_forward_project(&unit, o),
            r.naive_extended_forward_project(&to_ref(&unit), o)
        );
    }
}

#[test]
fn offset_mapper_random() {
    let mut rng = Rng(0x000f_f5e7_0001);
    for _ in 0..4000 {
        let eqs = rand_eqs(&mut rng);
        let old = [1u32, 10, 40, 200, u32::MAX - 3][rng.below(5) as usize];
        let new = [1u32, 10, 40, 200, u32::MAX / 2 + 5][rng.below(5) as usize];
        check_mapper(&eqs, old, new, &mut rng);
    }
}

#[test]
fn offset_mapper_edge_cases() {
    let mut rng = Rng(7);
    let cases: Vec<Vec<VerEq>> = vec![
        vec![],
        vec![ver_eq(0, 10, 0)],
        vec![ver_eq(0, 10, 2), ver_eq(1, 12, 2)],
        vec![ver_eq(0, 10, 3), ver_eq(1, 13, 3), ver_eq(3, 16, 2)],
        vec![ver_eq(0, 10, 6), ver_eq(3, 20, 5), ver_eq(3, 30, 1)],
        vec![ver_eq(5, 1, 3), ver_eq(5, 2, 0), ver_eq(5, 3, 3)],
        vec![ver_eq(u32::MAX - 2, 4, 10), ver_eq(u32::MAX - 1, 9, 5), ver_eq(3, 3, 2)],
        vec![ver_eq(0, u32::MAX - 1, 5), ver_eq(7, u32::MAX - 2, 4)],
        vec![ver_eq(1, 0, u32::MAX), ver_eq(2, 5, 3)],
        vec![ver_eq(10, 10, 5); 6],
    ];
    for eqs in &cases {
        for old in [1u32, 5, 12, 100, u32::MAX] {
            for new in [1u32, 12, 100, u32::MAX / 2] {
                check_mapper(eqs, old, new, &mut rng);
            }
        }
    }
}

#[test]
fn prune_large_pattern() {
    let mut v = vec![ver_eq(0, 10, 300000)];
    for i in 0..100000u32 {
        v.push(ver_eq(200000 + i, 20, 200000 - 2 * i));
    }
    v.push(ver_eq(300000, 30, 300000));
    let m = VerOm::new(v, 700000, 700000);
    let got: Vec<RefEq> = m.equivalences.iter().map(to_ref).collect();
    let want = vec![
        RefEq { src_offset: 0, dst_offset: 10, length: 300000 },
        RefEq { src_offset: 300000, dst_offset: 30, length: 300000 },
    ];
    assert_eq!(got, want);
}

fn rand_targets(rng: &mut Rng, small: u32) -> Vec<u32> {
    let n = rng.below(30) as usize;
    (0..n).map(|_| rng.offset(small)).collect()
}

#[test]
fn target_pool_random() {
    let mut rng = Rng(0x7a76_e700_0001);
    for _ in 0..3000 {
        let small = [10u32, 50, 300][rng.below(3) as usize];
        let mut rp = RefPool::new();
        let mut vp = VerPool::new();
        for _ in 0..rng.below(4) {
            let ts = rand_targets(&mut rng, small);
            rp.insert_targets(&ts);
            vp.insert_targets(&ts);
            assert_eq!(vp.targets, rp.targets());
        }
        assert_eq!(vp.size(), rp.size());
        for _ in 0..40 {
            let x = rng.offset(small);
            assert_eq!(vp.key_for_nearest_offset(x), rp.key_for_nearest_offset(x), "nearest {x}");
        }
        for k in 0..(rp.size() as u32 + 3) {
            assert_eq!(vp.key_is_valid(k), rp.key_is_valid(k));
            if rp.key_is_valid(k) {
                assert_eq!(vp.offset_for_key(k), rp.offset_for_key(k));
            }
        }
        // Filter and project through a mapper.
        let eqs = rand_eqs(&mut rng);
        let ref_eqs: Vec<RefEq> = eqs.iter().map(to_ref).collect();
        let rm = RefOm::from_equivalences(&ref_eqs, small + 1, small + 1);
        let vm = VerOm::new(eqs, small + 1, small + 1);
        rp.filter_and_project(&rm);
        vp.filter_and_project(&vm);
        assert_eq!(vp.targets, rp.targets());
        for _ in 0..20 {
            let x = rng.offset(small);
            assert_eq!(vp.key_for_nearest_offset(x), rp.key_for_nearest_offset(x));
        }
    }
}

#[test]
fn target_pool_empty_and_ties() {
    let vp = VerPool::new();
    assert_eq!(vp.key_for_nearest_offset(5), 0);
    assert!(!vp.key_is_valid(0));
    let vp = VerPool::from_sorted(vec![1, 3]);
    assert_eq!(vp.key_for_nearest_offset(2), 0); // tie prefers lower key
    assert_eq!(vp.key_for_nearest_offset(u32::MAX), 1);
}
