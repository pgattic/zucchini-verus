//! Port of `zucchini_gen.cc`: the raw path, the executable path (Win32 only,
//! no reference mixers) and the default `GenerateBuffer` driver. Imposed
//! matches (`GenerateBufferImposed`) are not ported.

pub mod binary_data_histogram;
pub mod encoded_view;
pub mod ensemble_matcher;
pub mod equivalence_map;
pub mod heuristic_ensemble_matcher;
pub mod image_index;
pub mod imposed_ensemble_matcher;
pub mod reference_set;
pub mod std_sort;
pub mod suffix_array;
pub mod targets_affinity;

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::disasm::ReferenceMixer;

use crate::element_detection::{detect_element_from_disassembler_with, make_disassembler_of_type, Formats};
use crate::offset_mapper::OffsetMapper;
use crate::patch::header::RawDeltaUnit;
use crate::target_pool::TargetPool;
use crate::patch::writer::{
    EnsemblePatchWriter, EquivalenceSink, ExtraDataSink, PatchElementWriter, RawDeltaSink,
    ReferenceDeltaSink, TargetSink,
};
use crate::status::{Error, Status};
use crate::types::{BufferRegion, Element, ElementMatch, ExecutableType, Offset, PoolTag, TypeTag};

use encoded_view::EncodedView;
use ensemble_matcher::EnsembleMatcher;
use equivalence_map::EquivalenceMap;
use heuristic_ensemble_matcher::HeuristicEnsembleMatcher;
use imposed_ensemble_matcher::ImposedEnsembleMatcher;
use reference_set::ReferenceSet;
use targets_affinity::TargetsAffinity;
use image_index::ImageIndex;
use suffix_array::make_suffix_array;

/// Minimum similarity of an equivalence for it to be kept.
pub const MIN_EQUIVALENCE_SIMILARITY: f64 = 12.0;
const MIN_LABEL_AFFINITY: f64 = 64.0;

const fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}


/// `std::map<TypeTag, std::unique_ptr<ReferenceMixer>>`: one entry per
/// reference group of the old disassembler, `None` for groups without a mixer.
pub type ReferenceMixers<'a> = BTreeMap<TypeTag, Option<Box<dyn ReferenceMixer + 'a>>>;

/// Writes all equivalences, and the bytes of `new_image` not covered by them
/// ("extra data"), to `patch_writer`.
pub fn generate_equivalences_and_extra_data(
    new_image: &[u8],
    equivalence_map: &EquivalenceMap,
    patch_writer: &mut PatchElementWriter,
) -> Result<(), Error> {
    // Pass 1: write all equivalences.
    let mut equivalences_sink = EquivalenceSink::new();
    for candidate in equivalence_map.iter() {
        equivalences_sink.put_next(candidate.eq);
    }
    patch_writer.set_equivalence_sink(equivalences_sink);

    // Pass 2: write data in gaps before / between / after equivalences.
    let mut extra_data_sink = ExtraDataSink::new();
    let mut dst_offset: Offset = 0;
    for candidate in equivalence_map.iter() {
        let eq_dst = candidate.eq.dst_offset;
        if eq_dst < dst_offset || eq_dst as usize > new_image.len() {
            return Err(fatal("Equivalences overlap or exceed the new image."));
        }
        extra_data_sink.put_next(&new_image[dst_offset as usize..eq_dst as usize]);
        dst_offset = candidate.eq.dst_end();
        if dst_offset as usize > new_image.len() {
            return Err(fatal("Equivalence exceeds the new image."));
        }
    }
    extra_data_sink.put_next(&new_image[dst_offset as usize..]);
    patch_writer.set_extra_data_sink(extra_data_sink);
    Ok(())
}

/// Emits all bytewise differences within equivalences as raw delta.
///
/// Reference bytes are skipped unless the reference group has a mixer (ARM),
/// in which case the bytes that differ after mixing are emitted.
pub fn generate_raw_delta(
    old_image: &[u8],
    new_image: &[u8],
    equivalence_map: &EquivalenceMap,
    new_image_index: &ImageIndex<'_>,
    reference_mixers: &ReferenceMixers<'_>,
    patch_writer: &mut PatchElementWriter,
) -> Result<(), Error> {
    let mut raw_delta_sink = RawDeltaSink::new();

    // Visit equivalences in `new_image` order, emit all bytewise differences.
    let mut base_copy_offset: Offset = 0;
    for candidate in equivalence_map.iter() {
        let equivalence = candidate.eq;
        let src_end = equivalence.src_offset as usize + equivalence.length as usize;
        let dst_end = equivalence.dst_offset as usize + equivalence.length as usize;
        if src_end > old_image.len() || dst_end > new_image.len() {
            return Err(fatal("Equivalence out of image bounds."));
        }
        let mut i: Offset = 0;
        while i < equivalence.length {
            if new_image_index.is_reference(equivalence.dst_offset + i) {
                let type_tag = new_image_index.lookup_type(equivalence.dst_offset + i);
                let width = match new_image_index.refs(type_tag) {
                    Some(set) => set.width(),
                    None => return Err(fatal("Missing reference set.")),
                };
                let Some(mixer) = reference_mixers.get(&type_tag) else {
                    return Err(fatal("Missing reference mixer entry."));
                };
                if width == 0 {
                    return Err(fatal("Zero-width reference."));
                }
                if (i as u64) + (width as u64) > equivalence.length as u64 {
                    return Err(fatal("Reference straddles an equivalence."));
                }
                // Reference delta has its own flow. With a mixer (ARM), the
                // reference is mixed with other bits that may change, so the
                // changed bits go into raw delta.
                if let Some(mixer) = mixer {
                    let src = equivalence.src_offset + i;
                    let mixed = mixer.mix(src, equivalence.dst_offset + i)?;
                    let bytes = mixed.as_slice();
                    let mut j: Offset = 0;
                    while j < width {
                        let Some(&b) = bytes.get(j as usize) else {
                            return Err(fatal("Mixed reference shorter than width."));
                        };
                        let diff = b.wrapping_sub(old_image[(src + j) as usize]) as i8;
                        if diff != 0 {
                            raw_delta_sink
                                .put_next(RawDeltaUnit { copy_offset: base_copy_offset + i + j, diff });
                        }
                        j += 1;
                    }
                }
                i += width;
                if i > equivalence.length {
                    return Err(fatal("Reference straddles an equivalence."));
                }
            } else {
                let diff = new_image[(equivalence.dst_offset + i) as usize]
                    .wrapping_sub(old_image[(equivalence.src_offset + i) as usize])
                    as i8;
                if diff != 0 {
                    raw_delta_sink
                        .put_next(RawDeltaUnit { copy_offset: base_copy_offset + i, diff });
                }
                i += 1;
            }
        }
        base_copy_offset += equivalence.length;
    }
    patch_writer.set_raw_delta_sink(raw_delta_sink);
    Ok(())
}

/// Targets in `new_targets` but not in `projected_old_targets` (both sorted);
/// `std::set_difference`.
pub fn find_extra_targets(projected_old_targets: &[Offset], new_targets: &[Offset]) -> Vec<Offset> {
    let mut extra = Vec::new();
    let (mut a, mut b) = (0usize, 0usize);
    while a < new_targets.len() && b < projected_old_targets.len() {
        if new_targets[a] < projected_old_targets[b] {
            extra.push(new_targets[a]);
            a += 1;
        } else if projected_old_targets[b] < new_targets[a] {
            b += 1;
        } else {
            a += 1;
            b += 1;
        }
    }
    extra.extend_from_slice(&new_targets[a..]);
    extra
}

/// Builds the equivalence map of two indexed images, refining target labels
/// over `num_iterations` rounds (`CreateEquivalenceMap`).
pub fn create_equivalence_map(
    old_image_index: &ImageIndex<'_>,
    new_image_index: &ImageIndex<'_>,
    num_iterations: i32,
) -> Result<EquivalenceMap, Error> {
    let pool_count = old_image_index.pool_count();
    // Outside the loop to reduce allocation.
    let mut target_affinities: Vec<TargetsAffinity> = vec![TargetsAffinity::new(); pool_count];

    let mut equivalence_map = EquivalenceMap::new();
    let mut iteration = 0;
    while iteration < num_iterations {
        let mut old_view = EncodedView::new(old_image_index);
        let mut new_view = EncodedView::new(new_image_index);

        // Associate targets from "old" to "new" based on `equivalence_map`
        // for each reference pool.
        for (pool_tag, old_pool) in old_image_index.target_pools() {
            let Some(new_pool) = new_image_index.pool(*pool_tag) else {
                return Err(fatal("Pool missing from the new image."));
            };
            let affinity = &mut target_affinities[pool_tag.value() as usize];
            affinity.infer_from_similarities(
                &equivalence_map,
                old_pool.targets(),
                new_pool.targets(),
            );

            // Create labels for strongly associated targets.
            let mut old_labels = Vec::new();
            let mut new_labels = Vec::new();
            let label_bound = affinity.assign_labels(
                MIN_LABEL_AFFINITY,
                &mut old_labels,
                &mut new_labels,
            ) as usize;
            old_view.set_labels(*pool_tag, old_labels, label_bound);
            new_view.set_labels(*pool_tag, new_labels, label_bound);
        }
        // Build the equivalence map, where references in "old" and "new" that
        // share semantics (their targets were associated earlier) are
        // considered equivalent.
        let old_sa = make_suffix_array(old_view.projections(), old_view.cardinality() as u32);
        equivalence_map.build(
            &old_sa,
            &old_view,
            &new_view,
            &target_affinities,
            MIN_EQUIVALENCE_SIMILARITY,
        );
        iteration += 1;
    }
    Ok(equivalence_map)
}

/// Emits, for every reference of `dst_refs` inside an equivalence, the key
/// delta between its target and the projection of the matching `src_refs`
/// target (`GenerateReferencesDelta`).
pub fn generate_references_delta(
    src_refs: &ReferenceSet,
    dst_refs: &ReferenceSet,
    projected_target_pool: &TargetPool,
    offset_mapper: &OffsetMapper,
    equivalence_map: &EquivalenceMap,
    reference_delta_sink: &mut ReferenceDeltaSink,
) -> Result<(), Error> {
    let ref_width = src_refs.width();
    let src = src_refs.references();
    let dst = dst_refs.references();
    let mut dst_i = 0usize;

    // For each equivalence, for each covered dst ref and the matching src ref,
    // emit the delta between the respective target keys. By construction each
    // reference lies completely inside or outside an equivalence; straddles
    // are reported as errors.
    for candidate in equivalence_map.iter() {
        let equiv = candidate.eq;
        while dst_i < dst.len() && dst[dst_i].location < equiv.dst_offset {
            dst_i += 1;
        }
        if dst_i == dst.len() {
            break;
        }
        if dst[dst_i].location >= equiv.dst_end() {
            continue;
        }
        if dst[dst_i].location as u64 + ref_width as u64 > equiv.dst_end() as u64 {
            return Err(fatal("Reference straddles the end of an equivalence."));
        }

        let src_loc = equiv.src_offset.wrapping_add(dst[dst_i].location - equiv.dst_offset);
        let mut src_i = src.partition_point(|r| r.location < src_loc);
        while dst_i < dst.len()
            && dst[dst_i].location as u64 + ref_width as u64 <= equiv.dst_end() as u64
        {
            let Some(src_ref) = src.get(src_i) else {
                return Err(fatal("Missing source reference."));
            };
            let dst_ref = dst[dst_i];
            if src_ref.location.wrapping_sub(equiv.src_offset)
                != dst_ref.location - equiv.dst_offset
            {
                return Err(fatal("Reference locations do not match."));
            }
            let new_estimated_offset = offset_mapper.extended_forward_project(src_ref.target);
            let new_estimated_key = projected_target_pool.key_for_nearest_offset(new_estimated_offset);
            let new_key = match projected_target_pool.targets().binary_search(&dst_ref.target) {
                Ok(k) => k as u32,
                Err(_) => return Err(fatal("Target missing from the projected pool.")),
            };
            reference_delta_sink.put_next(new_key.wrapping_sub(new_estimated_key) as i32);
            dst_i += 1;
            src_i += 1;
        }
        if dst_i == dst.len() {
            break; // Done.
        }
        if dst[dst_i].location < equiv.dst_end() {
            return Err(fatal("Reference straddles the end of an equivalence."));
        }
    }
    Ok(())
}

/// Writes `extra_targets` of `pool_tag` (`GenerateExtraTargets`).
pub fn generate_extra_targets(
    extra_targets: &[Offset],
    pool_tag: PoolTag,
    patch_writer: &mut PatchElementWriter,
) {
    let mut target_sink = TargetSink::new();
    for &target in extra_targets {
        target_sink.put_next(target);
    }
    patch_writer.set_target_sink(pool_tag, target_sink);
}

/// Generates the content of one raw element: equivalences, extra data and raw
/// delta of `new_image` against `old_image`, whose suffix array is `old_sa`
/// (built over the raw encoded view, cardinality 257 or at least 256).
pub fn generate_raw_element(
    old_sa: &[Offset],
    old_image: &[u8],
    new_image: &[u8],
    patch_writer: &mut PatchElementWriter,
) -> Result<(), Error> {
    let old_image_index = ImageIndex::new(old_image);
    let new_image_index = ImageIndex::new(new_image);
    let old_view = EncodedView::new(&old_image_index);
    let new_view = EncodedView::new(&new_image_index);

    if old_sa.len() != old_image.len() {
        return Err(fatal("Suffix array size does not match the old image."));
    }
    let mut equivalences = EquivalenceMap::new();
    equivalences.build(old_sa, &old_view, &new_view, &[], MIN_EQUIVALENCE_SIMILARITY);

    patch_writer.set_reference_delta_sink(ReferenceDeltaSink::new());

    generate_equivalences_and_extra_data(new_image, &equivalences, patch_writer)?;
    let reference_mixers = ReferenceMixers::new();
    generate_raw_delta(old_image, new_image, &equivalences, &new_image_index, &reference_mixers, patch_writer)
}

/// Generates a patch treating both files as one raw (NoOp) element, like
/// `GenerateBuffer` with `options.is_raw`.
pub fn generate_buffer_raw(old: &[u8], new: &[u8]) -> Result<EnsemblePatchWriter, Error> {
    if old.len() >= u32::MAX as usize {
        return Err(Error::new(Status::InvalidOldImage, "Old image is too large."));
    }
    if new.len() >= u32::MAX as usize {
        return Err(Error::new(Status::InvalidNewImage, "New image is too large."));
    }
    let mut patch_writer = EnsemblePatchWriter::new(old, new);

    let old_image_index = ImageIndex::new(old);
    let old_view = EncodedView::new(&old_image_index);
    let old_sa = make_suffix_array(old_view.projections(), old_view.cardinality() as u32);

    let mut patch_element = PatchElementWriter::new(ElementMatch {
        old_element: Element::new(0, old.len(), ExecutableType::NoOp),
        new_element: Element::new(0, new.len(), ExecutableType::NoOp),
    });
    generate_raw_element(&old_sa, old, new, &mut patch_element)?;
    patch_writer.add_element(patch_element);
    Ok(patch_writer)
}

/// Generates the patch element for an executable of type `exe_type`
/// (`GenerateExecutableElement`). `Err` means "fall back to raw patching".
pub fn generate_executable_element(
    exe_type: ExecutableType,
    old_image: &[u8],
    new_image: &[u8],
    patch_writer: &mut PatchElementWriter,
) -> Result<(), Error> {
    let (Some(mut old_disasm), Some(mut new_disasm)) = (
        make_disassembler_of_type(old_image, exe_type),
        make_disassembler_of_type(new_image, exe_type),
    ) else {
        return Err(fatal("Failed to create Disassembler."));
    };
    debug_assert_eq!(old_disasm.exe_type(), new_disasm.exe_type());
    // Deliberate deviation from C++ (see docs/PORTING.md): apply rejects an element whose
    // disassembler size differs from the element size (`ApplyReferencesCorrection`,
    // zucchini_apply.cc), but C++ generation never checks. With `-impose`, the region can be
    // larger than what the disassembler parses. Fail the element so it becomes a raw gap.
    if old_disasm.size() != old_image.len() || new_disasm.size() != new_image.len() {
        return Err(fatal("Disassembler and element size mismatch."));
    }

    let mut old_image_index = ImageIndex::new(old_image);
    let mut new_image_index = ImageIndex::new(new_image);
    if !old_image_index.initialize(&mut old_disasm) || !new_image_index.initialize(&mut new_disasm)
    {
        return Err(fatal("Failed to create ImageIndex: overlapping references found?"));
    }
    if old_image_index.pool_count() != new_image_index.pool_count() {
        return Err(fatal("Pool counts differ."));
    }

    let equivalences = create_equivalence_map(
        &old_image_index,
        &new_image_index,
        new_disasm.num_equivalence_iterations(),
    )?;
    let (Ok(old_size), Ok(new_size)) =
        (Offset::try_from(old_image.len()), Offset::try_from(new_image.len()))
    else {
        return Err(fatal("Image too large."));
    };
    let eqs: Vec<_> = equivalences.iter().map(|c| c.eq).collect();
    let offset_mapper = OffsetMapper::from_equivalences(&eqs, old_size, new_size);

    let mut reference_delta_sink = ReferenceDeltaSink::new();
    for (pool_tag, old_pool) in old_image_index.target_pools() {
        let Some(new_pool) = new_image_index.pool(*pool_tag) else {
            return Err(fatal("Pool missing from the new image."));
        };
        let mut projected_old_targets = old_pool.clone();
        projected_old_targets.filter_and_project(&offset_mapper);
        let extra_target = find_extra_targets(projected_old_targets.targets(), new_pool.targets());
        projected_old_targets.insert_targets(&extra_target);

        generate_extra_targets(&extra_target, *pool_tag, patch_writer);
        for type_tag in old_pool.types() {
            let (Some(old_refs), Some(new_refs)) =
                (old_image_index.refs(*type_tag), new_image_index.refs(*type_tag))
            else {
                return Err(fatal("Missing reference set."));
            };
            generate_references_delta(
                old_refs,
                new_refs,
                &projected_old_targets,
                &offset_mapper,
                &equivalences,
                &mut reference_delta_sink,
            )?;
        }
    }
    // Mixers come from the old disassembler's groups (src = old image, dst = new image).
    let mut reference_mixers = ReferenceMixers::new();
    for group in old_disasm.reference_groups() {
        reference_mixers
            .insert(group.type_tag, old_disasm.make_mixer(group.type_tag, old_image, new_image));
    }
    patch_writer.set_reference_delta_sink(reference_delta_sink);
    generate_equivalences_and_extra_data(new_image, &equivalences, patch_writer)?;
    generate_raw_delta(
        old_image,
        new_image,
        &equivalences,
        &new_image_index,
        &reference_mixers,
        patch_writer,
    )
}

fn check_sizes(old: &[u8], new: &[u8]) -> Result<(), Error> {
    if old.len() >= u32::MAX as usize {
        return Err(Error::new(Status::InvalidOldImage, "Old image is too large."));
    }
    if new.len() >= u32::MAX as usize {
        return Err(Error::new(Status::InvalidNewImage, "New image is too large."));
    }
    Ok(())
}

/// Runs `f(0..n)` and returns the results in index order. With more than one thread, jobs are
/// handed out through a shared atomic counter (largest `weight` first, for load balance) to
/// scoped workers; with one thread (or one job) everything runs inline, in order. A worker panic
/// is re-raised on the calling thread once the scope has joined all workers.
fn run_jobs<T, F>(n: usize, threads: Option<NonZeroUsize>, weight: impl Fn(usize) -> usize, f: F) -> Vec<T>
where
    T: Send,
    F: Fn(usize) -> T + Sync,
{
    let wanted = threads
        .map(NonZeroUsize::get)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, NonZeroUsize::get));
    let workers = wanted.min(n);
    if workers <= 1 {
        return (0..n).map(f).collect();
    }
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(weight(i)));
    let next = AtomicUsize::new(0);
    let mut slots: Vec<Option<T>> = (0..n).map(|_| None).collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&i) = order.get(k) else { break };
                        done.push((i, f(i)));
                    }
                    done
                })
            })
            .collect();
        for h in handles {
            match h.join() {
                Ok(done) => {
                    for (i, t) in done {
                        slots[i] = Some(t);
                    }
                }
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    });
    slots.into_iter().map(|t| t.expect("every job ran")).collect()
}

/// `GenerateBufferCommon`: patches element matches found by `matcher` as
/// executables, and everything else (gaps, and elements whose generation
/// failed) as raw data against the entire old image.
///
/// Elements, and then raw gaps, are independent, so they are generated on up to `threads`
/// scoped threads (`None`: `available_parallelism`; `Some(1)`: no threads). Results are
/// assembled in the original order, so the patch and the reported error (the first one in
/// sequential order) do not depend on `threads`.
pub fn generate_buffer_common<M: EnsembleMatcher>(
    old_image: &[u8],
    new_image: &[u8],
    mut matcher: M,
    threads: Option<NonZeroUsize>,
) -> Result<EnsemblePatchWriter, Error> {
    check_sizes(old_image, new_image)?;
    if !matcher.run_match(old_image, new_image) {
        return generate_buffer_raw(old_image, new_image);
    }
    let matches = matcher.matches();
    if matches.is_empty() {
        return generate_buffer_raw(old_image, new_image);
    }

    let mut patch_writer = EnsemblePatchWriter::new(old_image, new_image);

    // Results keyed by "new" offset so elements and gaps can be computed
    // separately and serialized in order.
    let mut patch_element_map: BTreeMap<Offset, PatchElementWriter> = BTreeMap::new();
    let mut covered_new_regions: Vec<BufferRegion> = Vec::new();
    let mut covered_new_bytes: usize = 0;

    // Validate the matches in order, up to and including the first invalid one (generation of
    // the earlier ones still happens: whether they succeed decides if "Duplicate match" is
    // reported before a later validation error).
    type Prep<'i> = Result<(&'i [u8], &'i [u8], Offset), Error>;
    let mut preps: Vec<Prep<'_>> = Vec::new();
    for m in matches {
        let new_region = m.new_element.region();
        let old_region = m.old_element.region();
        let prep: Prep<'_> = (|| {
            let (Some(old_sub), Some(new_sub)) = (
                old_image.get(old_region.lo()..old_region.hi()),
                new_image.get(new_region.lo()..new_region.hi()),
            ) else {
                return Err(fatal("Match outside of the images."));
            };
            let Ok(key) = Offset::try_from(new_region.lo()) else {
                return Err(fatal("Offset too large."));
            };
            Ok((old_sub, new_sub, key))
        })();
        let bad = prep.is_err();
        preps.push(prep);
        if bad {
            break;
        }
    }

    // Process elements first, since non-fatal failures may turn some into gaps.
    let element_results = run_jobs(
        preps.len(),
        threads,
        |i| preps[i].as_ref().map_or(0, |p| p.0.len() + p.1.len()),
        |i| {
            let &(old_sub, new_sub, _) = preps[i].as_ref().ok()?;
            let m = &matches[i];
            let mut patch_element = PatchElementWriter::new(*m);
            generate_executable_element(m.exe_type(), old_sub, new_sub, &mut patch_element)
                .is_ok()
                .then_some(patch_element)
        },
    );
    for ((m, prep), result) in matches.iter().zip(preps).zip(element_results) {
        let key = prep?.2;
        if patch_element_map.contains_key(&key) {
            return Err(fatal("Duplicate match."));
        }
        // `None`: generation failed, fall back to raw patching.
        if let Some(patch_element) = result {
            patch_element_map.insert(key, patch_element);
            covered_new_regions.push(m.new_element.region());
            covered_new_bytes += m.new_element.region().size;
        }
    }

    if covered_new_bytes < new_image.len() {
        // "Gaps" are patched against the entire old image, sharing one suffix
        // array (read-only; the only state the gap jobs share).
        let entire_old_element = Element::new(0, old_image.len(), ExecutableType::NoOp);
        let old_image_index = ImageIndex::new(old_image);
        let old_view_raw = EncodedView::new(&old_image_index);
        let old_sa_raw = make_suffix_array(old_view_raw.projections(), 256);

        let mut gap_lo: usize = 0;
        // Sentinel pointing at the end of the "new" file.
        covered_new_regions.push(BufferRegion { offset: new_image.len(), size: 0 });

        let mut gaps: Vec<(usize, usize)> = Vec::new();
        let mut overlapping = false;
        for covered in &covered_new_regions {
            let gap_hi = covered.lo();
            if gap_hi < gap_lo {
                overlapping = true;
                break;
            }
            if gap_hi > gap_lo {
                gaps.push((gap_lo, gap_hi));
            }
            gap_lo = covered.hi();
        }

        let gap_results = run_jobs(
            gaps.len(),
            threads,
            |i| gaps[i].1 - gaps[i].0,
            |i| {
                let (lo, hi) = gaps[i];
                let gap_match = ElementMatch {
                    old_element: entire_old_element,
                    new_element: Element::new(lo, hi - lo, ExecutableType::NoOp),
                };
                let mut patch_element = PatchElementWriter::new(gap_match);
                generate_raw_element(&old_sa_raw, old_image, &new_image[lo..hi], &mut patch_element)
                    .map(|()| patch_element)
            },
        );
        for (&(lo, _), result) in gaps.iter().zip(gap_results) {
            if patch_element_map.insert(lo as Offset, result?).is_some() {
                return Err(fatal("Gap collides with an element."));
            }
        }
        if overlapping {
            return Err(fatal("Overlapping matches."));
        }
    }

    // Write all PatchElementWriter sorted by "new" offset.
    for (_, patch_element) in patch_element_map {
        patch_writer.add_element(patch_element);
    }
    Ok(patch_writer)
}

/// Generates the default (non-raw) patch from `old` to `new`: ensemble
/// matching of detected executables plus raw patching of the rest.
pub fn generate_buffer(old: &[u8], new: &[u8]) -> Result<EnsemblePatchWriter, Error> {
    generate_buffer_with(old, new, false, "", 0)
}

/// `GenerateBuffer` with `GenerateOptions`: non-empty `imposed_matches` take
/// precedence (and make `start_scan_at` meaningless), then `is_raw`; otherwise
/// the heuristic matcher scans for elements from `start_scan_at`.
pub fn generate_buffer_with(
    old: &[u8],
    new: &[u8],
    is_raw: bool,
    imposed_matches: &str,
    start_scan_at: Offset,
) -> Result<EnsemblePatchWriter, Error> {
    generate_buffer_with_formats(old, new, is_raw, imposed_matches, start_scan_at, Formats::default(), None)
}

/// [`generate_buffer_with`] with explicit element-detection [`Formats`] (Rust-specific).
pub fn generate_buffer_with_formats(
    old: &[u8],
    new: &[u8],
    is_raw: bool,
    imposed_matches: &str,
    start_scan_at: Offset,
    formats: Formats,
    threads: Option<NonZeroUsize>,
) -> Result<EnsemblePatchWriter, Error> {
    let detect = move |image: &[u8]| detect_element_from_disassembler_with(image, formats);
    if !imposed_matches.is_empty() {
        return generate_buffer_common(
            old,
            new,
            ImposedEnsembleMatcher::new(imposed_matches, detect),
            threads,
        );
    }
    if is_raw {
        return generate_buffer_raw(old, new);
    }
    generate_buffer_common(old, new, HeuristicEnsembleMatcher::new(start_scan_at, detect), threads)
}

/// `GenerateBufferImposed`.
pub fn generate_buffer_imposed(old: &[u8], new: &[u8], imposed_matches: &str) -> Result<EnsemblePatchWriter, Error> {
    generate_buffer_with(old, new, false, imposed_matches, 0)
}

#[cfg(test)]
mod tests;
