//! Port of the raw (no-disassembler) path of `zucchini_gen.cc`.
//!
//! TODO(disassemblers): `generate_executable_element`, `create_equivalence_map`
//! (iterative target-affinity refinement), `generate_references_delta`,
//! `generate_extra_targets`, reference mixers and the ensemble-matching driver
//! (`GenerateBufferCommon`).

pub mod encoded_view;
pub mod equivalence_map;
pub mod image_index;
pub mod suffix_array;
pub mod targets_affinity;

use crate::patch::header::RawDeltaUnit;
use crate::patch::writer::{
    EnsemblePatchWriter, EquivalenceSink, ExtraDataSink, PatchElementWriter, RawDeltaSink,
    ReferenceDeltaSink,
};
use crate::status::{Error, Status};
use crate::types::{Element, ElementMatch, ExecutableType, Offset};

use encoded_view::EncodedView;
use equivalence_map::EquivalenceMap;
use image_index::ImageIndex;
use suffix_array::make_suffix_array;

/// Minimum similarity of an equivalence for it to be kept.
pub const MIN_EQUIVALENCE_SIMILARITY: f64 = 12.0;

const fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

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
/// Raw path only: there are no reference mixers (every location is raw).
pub fn generate_raw_delta(
    old_image: &[u8],
    new_image: &[u8],
    equivalence_map: &EquivalenceMap,
    new_image_index: &ImageIndex<'_>,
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
                // TODO(disassemblers): look up the reference mixer for this
                // type, mix, and emit raw deltas for changed mixed bits; then
                // `i += width`. Unreachable for raw images.
                return Err(fatal("Reference mixing is not supported yet."));
            }
            let diff = new_image[(equivalence.dst_offset + i) as usize]
                .wrapping_sub(old_image[(equivalence.src_offset + i) as usize])
                as i8;
            if diff != 0 {
                raw_delta_sink.put_next(RawDeltaUnit { copy_offset: base_copy_offset + i, diff });
            }
            i += 1;
        }
        base_copy_offset += equivalence.length;
    }
    patch_writer.set_raw_delta_sink(raw_delta_sink);
    Ok(())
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
    generate_raw_delta(old_image, new_image, &equivalences, &new_image_index, patch_writer)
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
    let old_sa = make_suffix_array(&old_view, old_view.cardinality() as u32);

    let mut patch_element = PatchElementWriter::new(ElementMatch {
        old_element: Element::new(0, old.len(), ExecutableType::NoOp),
        new_element: Element::new(0, new.len(), ExecutableType::NoOp),
    });
    generate_raw_element(&old_sa, old, new, &mut patch_element)?;
    patch_writer.add_element(patch_element);
    Ok(patch_writer)
}

/// Generates a patch from `old` to `new`.
///
/// Element detection / ensemble matching (disassemblers, `GenerateBufferCommon`)
/// is not ported yet, and when it finds no elements C++ falls back to the raw
/// patch anyway, so this currently equals [`generate_buffer_raw`].
pub fn generate_buffer(old: &[u8], new: &[u8]) -> Result<EnsemblePatchWriter, Error> {
    // TODO(disassemblers): run the ensemble matcher and per-element generation.
    generate_buffer_raw(old, new)
}

#[cfg(test)]
mod tests;
