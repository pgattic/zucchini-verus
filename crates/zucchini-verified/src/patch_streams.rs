//! Executable stream sources of the patch reader (`EquivalenceSource`,
//! `ExtraDataSource`, `RawDeltaSource`, `ReferenceDeltaSource`, `TargetSource`).
//!
//! Each source's `View` is the spec state of `patch_spec` and each `get_next`
//! ensures exactly one step of the corresponding `*_step` spec function, so a
//! consumer can drive them in a loop and reason with `*_run`.

#![allow(clippy::question_mark)]

use vstd::prelude::*;

verus! {

use crate::buffer_source::BufferSource;
#[cfg(verus_keep_ghost)]
use crate::patch_spec::{
    eq_done, eq_init, eq_step, eq_step_dst, eq_step_src, extra_step, raw_done, raw_init, raw_step,
    ref_step, target_done, target_init, target_step,
};
use crate::patch_spec::{Equivalence, RawDeltaUnit, SEqState, SRawState, STargetState};

// ---------------------------------------------------------------------------

pub struct EquivalenceSource<'a> {
    src_skip: BufferSource<'a>,
    dst_skip: BufferSource<'a>,
    copy_count: BufferSource<'a>,
    prev_src: Option<u32>,
    prev_dst: Option<u32>,
}

impl<'a> View for EquivalenceSource<'a> {
    type V = SEqState;

    closed spec fn view(&self) -> SEqState {
        SEqState {
            src_skip: self.src_skip@,
            dst_skip: self.dst_skip@,
            copy_count: self.copy_count@,
            prev_src: self.prev_src,
            prev_dst: self.prev_dst,
        }
    }
}

impl<'a> EquivalenceSource<'a> {
    pub fn new(src_skip: &'a [u8], dst_skip: &'a [u8], copy_count: &'a [u8]) -> (r: Self)
        ensures
            r@ == eq_init(src_skip@, dst_skip@, copy_count@),
    {
        EquivalenceSource {
            src_skip: BufferSource::new(src_skip),
            dst_skip: BufferSource::new(dst_skip),
            copy_count: BufferSource::new(copy_count),
            prev_src: Some(0),
            prev_dst: Some(0),
        }
    }

    pub fn done(&self) -> (r: bool)
        ensures
            r == eq_done(self@),
    {
        self.src_skip.is_empty() && self.dst_skip.is_empty() && self.copy_count.is_empty()
    }

    fn step_dst(&mut self, src_offset: u32, length: u32) -> (r: Option<Equivalence>)
        ensures
            (r, final(self)@) == eq_step_dst(old(self)@, src_offset, length),
    {
        let diff = match self.dst_skip.parse_var_uint32() {
            Some(v) => v,
            None => return None,
        };
        let prev = match self.prev_dst {
            Some(p) => p,
            None => return None,
        };
        let dst: u64 = prev as u64 + diff as u64;
        if dst > 0xFFFF_FFFF {
            return None;
        }
        let end: u64 = dst + length as u64;
        if end > 0xFFFF_FFFF {
            self.prev_dst = None;
            return None;
        }
        self.prev_dst = Some(end as u32);
        Some(Equivalence { src_offset, dst_offset: dst as u32, length })
    }

    #[allow(clippy::manual_range_contains)]
    fn step_src(&mut self, length: u32) -> (r: Option<Equivalence>)
        ensures
            (r, final(self)@) == eq_step_src(old(self)@, length),
    {
        let diff = match self.src_skip.parse_var_int32() {
            Some(v) => v,
            None => return None,
        };
        let prev = match self.prev_src {
            Some(p) => p,
            None => return None,
        };
        let src: i64 = prev as i64 + diff as i64;
        if src < 0 || src > 0xFFFF_FFFF {
            return None;
        }
        let end: i64 = src + length as i64;
        if end > 0xFFFF_FFFF {
            self.prev_src = None;
            return None;
        }
        self.prev_src = Some(end as u32);
        self.step_dst(src as u32, length)
    }

    /// `EquivalenceSource::GetNext`.
    pub fn get_next(&mut self) -> (r: Option<Equivalence>)
        ensures
            (r, final(self)@) == eq_step(old(self)@),
    {
        if self.src_skip.is_empty() || self.dst_skip.is_empty() || self.copy_count.is_empty() {
            return None;
        }
        let length = match self.copy_count.parse_var_uint32() {
            Some(v) => v,
            None => return None,
        };
        self.step_src(length)
    }
}

// ---------------------------------------------------------------------------

pub struct ExtraDataSource<'a> {
    extra_data: BufferSource<'a>,
}

impl<'a> View for ExtraDataSource<'a> {
    type V = Seq<u8>;

    closed spec fn view(&self) -> Seq<u8> {
        self.extra_data@
    }
}

impl<'a> ExtraDataSource<'a> {
    pub fn new(extra_data: &'a [u8]) -> (r: Self)
        ensures
            r@ == extra_data@,
    {
        ExtraDataSource { extra_data: BufferSource::new(extra_data) }
    }

    pub fn done(&self) -> (r: bool)
        ensures
            r == (self@.len() == 0),
    {
        self.extra_data.is_empty()
    }

    /// `ExtraDataSource::GetNext(size)`.
    pub fn get_next(&mut self, size: u32) -> (r: Option<&'a [u8]>)
        ensures
            match r {
                Some(b) => extra_step(old(self)@, size).0 == Some(b@),
                None => extra_step(old(self)@, size).0 is None,
            },
            final(self)@ == extra_step(old(self)@, size).1,
    {
        self.extra_data.get_region(size as usize)
    }
}

// ---------------------------------------------------------------------------

pub struct RawDeltaSource<'a> {
    skip: BufferSource<'a>,
    diff: BufferSource<'a>,
    comp: Option<u32>,
}

impl<'a> View for RawDeltaSource<'a> {
    type V = SRawState;

    closed spec fn view(&self) -> SRawState {
        SRawState { skip: self.skip@, diff: self.diff@, comp: self.comp }
    }
}

impl<'a> RawDeltaSource<'a> {
    pub fn new(skip: &'a [u8], diff: &'a [u8]) -> (r: Self)
        ensures
            r@ == raw_init(skip@, diff@),
    {
        RawDeltaSource { skip: BufferSource::new(skip), diff: BufferSource::new(diff), comp: Some(0) }
    }

    pub fn done(&self) -> (r: bool)
        ensures
            r == raw_done(self@),
    {
        self.skip.is_empty() && self.diff.is_empty()
    }

    /// `RawDeltaSource::GetNext`.
    pub fn get_next(&mut self) -> (r: Option<RawDeltaUnit>)
        ensures
            (r, final(self)@) == raw_step(old(self)@),
    {
        if self.skip.is_empty() || self.diff.is_empty() {
            return None;
        }
        let d = match self.skip.parse_var_uint32() {
            Some(v) => v,
            None => return None,
        };
        let c = match self.comp {
            Some(c) => c,
            None => return None,
        };
        let off: u64 = d as u64 + c as u64;
        if off > 0xFFFF_FFFF {
            return None;
        }
        let diff = match self.diff.get_u8() {
            Some(v) => v,
            None => return None,
        };
        if diff == 0 {
            return None;
        }
        if off + 1 > 0xFFFF_FFFF {
            self.comp = None;
            return None;
        }
        self.comp = Some((off + 1) as u32);
        Some(RawDeltaUnit { copy_offset: off as u32, diff: diff as i8 })
    }
}

// ---------------------------------------------------------------------------

pub struct ReferenceDeltaSource<'a> {
    source: BufferSource<'a>,
}

impl<'a> View for ReferenceDeltaSource<'a> {
    type V = Seq<u8>;

    closed spec fn view(&self) -> Seq<u8> {
        self.source@
    }
}

impl<'a> ReferenceDeltaSource<'a> {
    pub fn new(source: &'a [u8]) -> (r: Self)
        ensures
            r@ == source@,
    {
        ReferenceDeltaSource { source: BufferSource::new(source) }
    }

    pub fn done(&self) -> (r: bool)
        ensures
            r == (self@.len() == 0),
    {
        self.source.is_empty()
    }

    /// `ReferenceDeltaSource::GetNext`.
    pub fn get_next(&mut self) -> (r: Option<i32>)
        ensures
            (r, final(self)@) == ref_step(old(self)@),
    {
        if self.source.is_empty() {
            return None;
        }
        self.source.parse_var_int32()
    }
}

// ---------------------------------------------------------------------------

pub struct TargetSource<'a> {
    targets: BufferSource<'a>,
    comp: Option<u32>,
}

impl<'a> View for TargetSource<'a> {
    type V = STargetState;

    closed spec fn view(&self) -> STargetState {
        STargetState { targets: self.targets@, comp: self.comp }
    }
}

impl<'a> TargetSource<'a> {
    pub fn new(targets: &'a [u8]) -> (r: Self)
        ensures
            r@ == target_init(targets@),
    {
        TargetSource { targets: BufferSource::new(targets), comp: Some(0) }
    }

    pub fn done(&self) -> (r: bool)
        ensures
            r == target_done(self@),
    {
        self.targets.is_empty()
    }

    /// `TargetSource::GetNext`.
    pub fn get_next(&mut self) -> (r: Option<u32>)
        ensures
            (r, final(self)@) == target_step(old(self)@),
    {
        if self.targets.is_empty() {
            return None;
        }
        let d = match self.targets.parse_var_uint32() {
            Some(v) => v,
            None => return None,
        };
        let c = match self.comp {
            Some(c) => c,
            None => return None,
        };
        let target: u64 = d as u64 + c as u64;
        if target > 0xFFFF_FFFF {
            return None;
        }
        if target + 1 > 0xFFFF_FFFF {
            self.comp = None;
            return None;
        }
        self.comp = Some((target + 1) as u32);
        Some(target as u32)
    }
}

} // verus!
