//! Verified port of `address_translator.{h,cc}` (T1: total, no panic).
//!
//! Mirrors `crates/zucchini/src/disasm/address_translator.rs`. The std sorts
//! of the port are stable; here stability is obtained by sorting packed
//! `(key << 32 | index)` `u64`s with the verified merge sort of `sort.rs`.

use vstd::prelude::*;
use crate::sort::{sort, SortKey};
#[cfg(verus_keep_ghost)]
use crate::sort::{lemma_sorted_spec, sorted_spec};

verus! {

pub type Rva = u32;
/// Exclusive upper bound of valid RVAs (`u32::MAX / 2`).
pub const RVA_BOUND: u32 = 0x7FFF_FFFF;
/// Sentinel for an invalid RVA.
pub const INVALID_RVA: u32 = 0xFFFF_FFFE;
/// `kOffsetBound`.
pub const OFFSET_BOUND: u32 = 0x7FFF_FFFF;
/// `kInvalidOffset`.
pub const INVALID_OFFSET: u32 = 0xFFFF_FFFE;

/// `RangeIsBounded` for `u32` (`bound` fits `u32`).
pub fn range_is_bounded(begin: u32, size: u32, bound: u32) -> (r: bool) {
    begin < bound && size <= bound - begin
}

/// `RangeCovers`.
pub fn range_covers(begin: u32, size: u32, value: u32) -> (r: bool) {
    begin <= value && value - begin < size
}

/// A basic unit for address translation, roughly one section.
#[derive(Clone, Copy)]
pub struct Unit {
    pub offset_begin: u32,
    pub offset_size: u32,
    pub rva_begin: u32,
    pub rva_size: u32,
}

impl Unit {
    pub fn offset_end(&self) -> (r: u32) {
        self.offset_begin.wrapping_add(self.offset_size)
    }

    pub fn rva_end(&self) -> (r: u32) {
        self.rva_begin.wrapping_add(self.rva_size)
    }

    pub fn is_empty(&self) -> (r: bool) {
        self.rva_size == 0
    }

    pub fn covers_offset(&self, offset: u32) -> (r: bool) {
        range_covers(self.offset_begin, self.offset_size, offset)
    }

    pub fn covers_rva(&self, rva: u32) -> (r: bool) {
        range_covers(self.rva_begin, self.rva_size, rva)
    }

    pub fn covers_dangling_rva(&self, rva: u32) -> (r: bool) {
        self.covers_rva(rva) && rva.wrapping_sub(self.rva_begin) >= self.offset_size
    }

    pub fn offset_to_rva_unsafe(&self, offset: u32) -> (r: u32) {
        offset.wrapping_sub(self.offset_begin).wrapping_add(self.rva_begin)
    }

    pub fn rva_to_offset_unsafe(&self, rva: u32, fake_offset_begin: u32) -> (r: u32) {
        let delta = rva.wrapping_sub(self.rva_begin);
        if delta < self.offset_size {
            delta.wrapping_add(self.offset_begin)
        } else {
            fake_offset_begin.wrapping_add(rva)
        }
    }

    pub fn has_dangling_rva(&self) -> (r: bool) {
        self.rva_size > self.offset_size
    }

    pub fn same(&self, o: &Unit) -> (r: bool) {
        self.offset_begin == o.offset_begin && self.offset_size == o.offset_size
            && self.rva_begin == o.rva_begin && self.rva_size == o.rva_size
    }
}

/// Result of [`AddressTranslator::initialize`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TranslatorStatus {
    Success,
    ErrorOverflow,
    ErrorBadOverlap,
    ErrorBadOverlapDanglingRva,
    ErrorFakeOffsetBeginTooLarge,
}

impl SortKey for u64 {
    open spec fn le(a: u64, b: u64) -> bool {
        a <= b
    }

    proof fn lemma_total_order() {
    }

    fn le_exec(a: &u64, b: &u64) -> (r: bool) {
        *a <= *b
    }
}

/// Stable sort of `units` by one `u32` key: `which` 0 = `rva_size`,
/// 1 = `offset_begin`, otherwise `rva_begin`. Ties keep input order.
pub fn stable_sort_by(units: &Vec<Unit>, which: u8) -> (r: Vec<Unit>)
    requires
        units.len() <= 0x7FFF_FFFF,
    ensures
        r.len() == units.len(),
{
    let n = units.len();
    let mut keys: Vec<u64> = Vec::with_capacity(n);
    let mut i = 0;
    while i < n
        invariant
            i <= n,
            n == units.len(),
            n <= 0x7FFF_FFFF,
            keys.len() == i,
            forall|j: int| 0 <= j < i ==> (#[trigger] keys@[j] & 0xFFFF_FFFF) < n,
        decreases n - i,
    {
        let u = units[i];
        let k: u32 = if which == 0 {
            u.rva_size
        } else if which == 1 {
            u.offset_begin
        } else {
            u.rva_begin
        };
        let key: u64 = ((k as u64) << 32u64) | (i as u64);
        proof {
            let kk = k as u64;
            let ii = i as u64;
            assert(((kk << 32u64) | ii) & 0xFFFF_FFFFu64 == ii) by (bit_vector)
                requires
                    kk <= 0xFFFF_FFFFu64,
                    ii <= 0xFFFF_FFFFu64,
            ;
        }
        keys.push(key);
        i += 1;
    }
    let ghost orig = keys@;
    sort::<u64>(&mut keys);
    proof {
        lemma_sorted_spec::<u64>(orig);
        broadcast use vstd::seq_lib::group_to_multiset_ensures;
        sorted_spec::<u64>(orig).to_multiset_ensures();
        orig.to_multiset_ensures();
        assert(sorted_spec::<u64>(orig).len() == orig.len());
    }
    let mut out: Vec<Unit> = Vec::with_capacity(n);
    let mut j = 0;
    while j < n
        invariant
            j <= n,
            n == units.len(),
            keys@ == sorted_spec::<u64>(orig),
            keys.len() == n,
            orig.len() == n,
            forall|a: int| 0 <= a < n ==> (#[trigger] orig[a] & 0xFFFF_FFFF) < n,
            out.len() == j,
            sorted_spec::<u64>(orig).to_multiset() == orig.to_multiset(),
        decreases n - j,
    {
        let key = keys[j];
        proof {
            broadcast use vstd::seq_lib::group_to_multiset_ensures;
            let s = sorted_spec::<u64>(orig);
            s.to_multiset_ensures();
            orig.to_multiset_ensures();
            assert(s.contains(s[j as int]));
            assert(orig.to_multiset().count(s[j as int]) > 0);
            assert(orig.contains(s[j as int]));
            let ix = choose|ix: int| 0 <= ix < orig.len() && orig[ix] == s[j as int];
            assert((orig[ix] & 0xFFFF_FFFF) < n);
        }
        let idx = (key & 0xFFFF_FFFF) as usize;
        out.push(units[idx]);
        j += 1;
    }
    out
}

/// Translator between file offsets and RVAs (with "fake offsets" for dangling
/// RVAs). `fake_offset_begin` is the first fake offset.
pub struct AddressTranslator {
    pub units_sorted_by_offset: Vec<Unit>,
    pub units_sorted_by_rva: Vec<Unit>,
    pub fake_offset_begin: u32,
}

pub fn copy_units(v: &Vec<Unit>) -> (r: Vec<Unit>)
    ensures
        r.len() == v.len(),
{
    let mut out: Vec<Unit> = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len()
        invariant
            i <= v.len(),
            out.len() == i,
        decreases v.len() - i,
    {
        out.push(v[i]);
        i += 1;
    }
    out
}

impl AddressTranslator {
    pub fn new() -> (r: Self) {
        AddressTranslator {
            units_sorted_by_offset: Vec::new(),
            units_sorted_by_rva: Vec::new(),
            fake_offset_begin: 0,
        }
    }

    pub fn clone_translator(&self) -> (r: Self)
        ensures
            r.units_sorted_by_offset.len() == self.units_sorted_by_offset.len(),
            r.units_sorted_by_rva.len() == self.units_sorted_by_rva.len(),
    {
        AddressTranslator {
            units_sorted_by_offset: copy_units(&self.units_sorted_by_offset),
            units_sorted_by_rva: copy_units(&self.units_sorted_by_rva),
            fake_offset_begin: self.fake_offset_begin,
        }
    }

    pub fn fake_offset_begin(&self) -> (r: u32) {
        self.fake_offset_begin
    }

    /// Consumes `units` to populate this translator, with consistency checks.
    /// On failure `self` is unchanged. (More than `2^31 - 1` units report
    /// `ErrorOverflow`; unreachable for PE section tables, at most 65535.)
    pub fn initialize(&mut self, units: Vec<Unit>) -> (r: TranslatorStatus) {
        let mut units = units;
        if units.len() > 0x7FFF_FFFF {
            return TranslatorStatus::ErrorOverflow;
        }
        let n0 = units.len();
        let mut i = 0;
        while i < n0
            invariant
                i <= n0,
                units.len() == n0,
            decreases n0 - i,
        {
            let u = units[i];
            if !range_is_bounded(u.offset_begin, u.offset_size, OFFSET_BOUND)
                || !range_is_bounded(u.rva_begin, u.rva_size, RVA_BOUND) {
                return TranslatorStatus::ErrorOverflow;
            }
            let os = if u.offset_size < u.rva_size {
                u.offset_size
            } else {
                u.rva_size
            };
            units.set(i, Unit { offset_size: os, ..u });
            i += 1;
        }

        // retain(!is_empty)
        let mut kept: Vec<Unit> = Vec::new();
        let mut i = 0;
        while i < n0
            invariant
                i <= n0,
                units.len() == n0,
                kept.len() <= i,
            decreases n0 - i,
        {
            let u = units[i];
            if !u.is_empty() {
                kept.push(u);
            }
            i += 1;
        }

        // Sort by (rva_begin, rva_size): LSD stable sorts, then uniquify.
        let t1 = stable_sort_by(&kept, 0);
        let t2 = stable_sort_by(&t1, 2);
        let n1 = t2.len();
        let mut units: Vec<Unit> = Vec::new();
        let mut i = 0;
        while i < n1
            invariant
                i <= n1,
                n1 == t2.len(),
                units.len() <= i,
            decreases n1 - i,
        {
            if i == 0 || !t2[i - 1].same(&t2[i]) {
                units.push(t2[i]);
            }
            i += 1;
        }

        let n2 = units.len();
        if n2 > 1 {
            let mut slow: usize = 0;
            let mut fast: usize = 1;
            while fast < n2
                invariant
                    n2 == units.len(),
                    slow < fast,
                    fast <= n2,
                decreases n2 - fast,
            {
                let f = units[fast];
                let s = units[slow];
                if s.rva_end() < f.rva_begin {
                    // Disjoint.
                    slow += 1;
                    units.set(slow, f);
                    fast += 1;
                    continue ;
                }
                // Tangent (merge optional) or overlap (merge required).
                let merge_is_optional = s.rva_end() == f.rva_begin;
                if f.offset_begin < s.offset_begin
                    || f.offset_begin.wrapping_sub(s.offset_begin)
                    != f.rva_begin.wrapping_sub(s.rva_begin) {
                    if merge_is_optional {
                        slow += 1;
                        units.set(slow, f);
                        fast += 1;
                        continue ;
                    }
                    return TranslatorStatus::ErrorBadOverlap;
                }
                if (f.has_dangling_rva() && f.offset_end() < s.offset_end())
                    || (s.has_dangling_rva() && s.offset_end() < f.offset_end()) {
                    if merge_is_optional {
                        slow += 1;
                        units.set(slow, f);
                        fast += 1;
                        continue ;
                    }
                    return TranslatorStatus::ErrorBadOverlapDanglingRva;
                }
                // Merge fast into slow.
                let a = f.rva_end().wrapping_sub(s.rva_begin);
                let b = f.offset_end().wrapping_sub(s.offset_begin);
                let new_rva_size = if s.rva_size > a {
                    s.rva_size
                } else {
                    a
                };
                let new_offset_size = if s.offset_size > b {
                    s.offset_size
                } else {
                    b
                };
                units.set(slow, Unit {
                    offset_begin: s.offset_begin,
                    offset_size: new_offset_size,
                    rva_begin: s.rva_begin,
                    rva_size: new_rva_size,
                });
                fast += 1;
            }
            // truncate(slow + 1)
            units.truncate(slow + 1);
        }

        // After resolving RVA overlaps, any offset overlap is an error.
        let units = stable_sort_by(&units, 1);
        let n3 = units.len();
        if n3 > 1 {
            let mut k: usize = 1;
            while k < n3
                invariant
                    n3 == units.len(),
                    1 <= k,
                decreases n3 - k,
            {
                if units[k - 1].offset_end() > units[k].offset_begin {
                    return TranslatorStatus::ErrorBadOverlap;
                }
                k += 1;
            }
        }

        let mut offset_bound: u32 = 0;
        let mut rva_bound: u32 = 0;
        let mut k: usize = 0;
        while k < n3
            invariant
                k <= n3,
                n3 == units.len(),
            decreases n3 - k,
        {
            let oe = units[k].offset_end();
            let re = units[k].rva_end();
            if oe > offset_bound {
                offset_bound = oe;
            }
            if re > rva_bound {
                rva_bound = re;
            }
            k += 1;
        }
        if !range_is_bounded(offset_bound, rva_bound, OFFSET_BOUND) {
            return TranslatorStatus::ErrorFakeOffsetBeginTooLarge;
        }

        let by_rva = stable_sort_by(&units, 2);
        self.units_sorted_by_offset = units;
        self.units_sorted_by_rva = by_rva;
        self.fake_offset_begin = offset_bound;
        TranslatorStatus::Success
    }

    /// Index into `units_sorted_by_offset` of the unit covering `offset`.
    pub fn offset_to_unit(&self, offset: u32) -> (r: Option<usize>)
        ensures
            r matches Some(i) ==> i < self.units_sorted_by_offset.len(),
    {
        let units = &self.units_sorted_by_offset;
        // libstdc++ upper_bound on offset_begin (len/half loop), then step back one.
        let mut lo: usize = 0;
        let mut len: usize = units.len();
        while len > 0
            invariant
                lo + len <= units.len(),
            decreases len,
        {
            let half = len / 2;
            let mid = lo + half;
            if offset < units[mid].offset_begin {
                len = half;
            } else {
                lo = mid + 1;
                len = len - half - 1;
            }
        }
        if lo == 0 {
            return None;
        }
        if units[lo - 1].covers_offset(offset) {
            Some(lo - 1)
        } else {
            None
        }
    }

    /// Index into `units_sorted_by_rva` of the unit covering `rva`.
    pub fn rva_to_unit(&self, rva: u32) -> (r: Option<usize>)
        ensures
            r matches Some(i) ==> i < self.units_sorted_by_rva.len(),
    {
        let units = &self.units_sorted_by_rva;
        let mut lo: usize = 0;
        let mut len: usize = units.len();
        while len > 0
            invariant
                lo + len <= units.len(),
            decreases len,
        {
            let half = len / 2;
            let mid = lo + half;
            if rva < units[mid].rva_begin {
                len = half;
            } else {
                lo = mid + 1;
                len = len - half - 1;
            }
        }
        if lo == 0 {
            return None;
        }
        if units[lo - 1].covers_rva(rva) {
            Some(lo - 1)
        } else {
            None
        }
    }

    /// The (possibly dangling) RVA for `offset`, or [`INVALID_RVA`].
    pub fn offset_to_rva(&self, offset: u32) -> (r: u32) {
        if offset >= self.fake_offset_begin {
            let rva = offset - self.fake_offset_begin;
            return match self.rva_to_unit(rva) {
                Some(i) => {
                    let u = self.units_sorted_by_rva[i];
                    if u.has_dangling_rva() && u.covers_dangling_rva(rva) {
                        rva
                    } else {
                        INVALID_RVA
                    }
                },
                None => INVALID_RVA,
            };
        }
        match self.offset_to_unit(offset) {
            Some(i) => self.units_sorted_by_offset[i].offset_to_rva_unsafe(offset),
            None => INVALID_RVA,
        }
    }

    /// The (possibly fake) offset for `rva`, or [`INVALID_OFFSET`].
    pub fn rva_to_offset(&self, rva: u32) -> (r: u32) {
        match self.rva_to_unit(rva) {
            Some(i) => self.units_sorted_by_rva[i].rva_to_offset_unsafe(rva, self.fake_offset_begin),
            None => INVALID_OFFSET,
        }
    }

    /// `RvaToOffsetCache::IsValid`.
    pub fn is_rva_valid(&self, rva: u32) -> (r: bool) {
        rva != INVALID_RVA && self.rva_to_unit(rva).is_some()
    }
}

} // verus!
