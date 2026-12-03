//! Port of `zucchini_tools.{h,cc}` and `MainSuffixArray` of `zucchini_commands.cc`:
//! diagnostic commands that print to a writer (C++ `std::ostream`).
//!
//! Output formats follow the C++ byte for byte: `AsHex<8>` is 8 uppercase hex
//! digits, `%.4f` / `%.2f` / `%.5f` are Rust `{:.N}`. Output is assembled in
//! memory and written once (also when the command fails), so a failing
//! command still emits the text C++ would have streamed before failing.
//!
//! Deviations: `std::vector<ConstBufferView>* sub_image_list` of `DetectAll` is a
//! `Vec<Element>` (offset and size of each detected element). I/O errors on the
//! writer are reported as `Status::IoError`.

use std::io::Write;

use crate::disasm::Disassembler;
use crate::element_detection::{
    detect_element_from_disassembler_with, make_disassembler_of_type, make_disassembler_without_fallback_with, Formats,
    ElementFinder,
};
use crate::r#gen::encoded_view::EncodedView;
use crate::r#gen::ensemble_matcher::EnsembleMatcher;
use crate::r#gen::heuristic_ensemble_matcher::HeuristicEnsembleMatcher;
use crate::r#gen::image_index::ImageIndex;
use crate::r#gen::imposed_ensemble_matcher::ImposedEnsembleMatcher;
use crate::r#gen::suffix_array::make_suffix_array;
use crate::io_utils::{as_hex8, cast_executable_type_to_string};
use crate::status::Status;
use crate::types::{Element, ElementMatch, Offset};
use crate::GenerateOptions;

fn emit(out: &mut dyn Write, text: &str) -> Result<(), Status> {
    out.write_all(text.as_bytes()).map_err(|_| Status::IoError)?;
    out.flush().map_err(|_| Status::IoError)
}

/// Combines the status of a command with the result of writing its output.
fn finish(out: &mut dyn Write, text: &str, status: Status) -> Status {
    match emit(out, text) {
        Ok(()) => status,
        Err(e) if status == Status::Success => e,
        Err(_) => status,
    }
}

/// `Disassembler::GetExeTypeString()`.
pub fn exe_type_string(disasm: &Disassembler) -> String {
    match disasm {
        Disassembler::NoOp(_) => "(Unknown)".to_string(),
        Disassembler::Win32X86(_) => "Windows PE x86".to_string(),
        Disassembler::Win32X64(_) => "Windows PE x64".to_string(),
        Disassembler::ElfX86(_) => "ELF x86".to_string(),
        Disassembler::ElfX64(_) => "ELF x64".to_string(),
        Disassembler::ElfAArch32(_) => "ELF ARM".to_string(),
        Disassembler::ElfAArch64(_) => "ELF ARM64".to_string(),
        Disassembler::Dex(d) => d.exe_type_string(),
        Disassembler::Ztf(d) => d.exe_type_string(),
    }
}

/// `ElementMatch::ToString`: `"old_offset+old_size=new_offset+new_size"`.
pub fn element_match_to_string(m: &ElementMatch) -> String {
    format!(
        "{}+{}={}+{}",
        m.old_element.offset, m.old_element.size, m.new_element.offset, m.new_element.size
    )
}

/// `ReadReferences`: prints stats on references found in `image`; with
/// `do_dump` also every reference (location and target).
pub fn read_references(image: &[u8], do_dump: bool, out: &mut dyn Write) -> Status {
    read_references_with(image, do_dump, Formats::default(), out)
}

/// [`read_references`] with explicit detection [`Formats`] (Rust-specific).
pub fn read_references_with(image: &[u8], do_dump: bool, formats: Formats, out: &mut dyn Write) -> Status {
    let Some(mut disasm) = make_disassembler_without_fallback_with(image, formats) else {
        return finish(out, "Input file not recognized as executable.\n", Status::InvalidOldImage);
    };
    let mut text = String::new();
    let size = Offset::try_from(disasm.size()).unwrap_or(Offset::MAX);
    for group in disasm.reference_groups() {
        // C++ aborts on a CHECK where `try_read_references` fails.
        let Ok(refs) = disasm.try_read_references(group.type_tag, 0, size) else {
            return finish(out, &text, Status::Fatal);
        };
        let mut targets: Vec<Offset> = refs.iter().map(|r| r.target).collect();
        let num_locations = targets.len();
        targets.sort_unstable();
        targets.dedup();
        let num_targets = targets.len();

        text.push_str(&format!(
            "Type {}: Pool={}, width={}, #locations={}, #targets={}",
            group.type_tag.value(),
            group.pool_tag.value(),
            group.width,
            num_locations,
            num_targets
        ));
        if num_targets > 0 {
            let ratio = num_locations as f64 / num_targets as f64;
            text.push_str(&format!(" (ratio={ratio:.4})"));
        }
        text.push('\n');

        if do_dump {
            for r in &refs {
                text.push_str(&format!(
                    "  {} {}\n",
                    as_hex8(u64::from(r.location)),
                    as_hex8(u64::from(r.target))
                ));
            }
        }
    }
    finish(out, &text, Status::Success)
}

fn print_range(text: &mut String, pos: usize, size: usize, msg: &str) {
    text.push_str(&format!("-- {} +{}: {}\n", as_hex8(pos as u64), as_hex8(size as u64), msg));
}

/// `DetectAll`: prints regions and types of all detected executables in
/// `image` (scanning from `options.start_scan_at`) and appends the detected
/// elements to `sub_image_list` (cleared first).
pub fn detect_all(
    image: &[u8],
    options: &GenerateOptions,
    out: &mut dyn Write,
    sub_image_list: &mut Vec<Element>,
) -> Status {
    sub_image_list.clear();
    let size = image.len();
    let formats = options.formats;
    let mut last_out_pos = 0usize;
    let mut total_bytes_found = 0usize;
    let mut text = String::new();

    let mut finder =
        ElementFinder::new(image, |img: &[u8]| detect_element_from_disassembler_with(img, formats), options.start_scan_at.unwrap_or(0));
    while let Some(element) = finder.get_next() {
        sub_image_list.push(element);
        let pos = element.offset;
        let prog_size = element.size;
        if last_out_pos < pos {
            print_range(&mut text, last_out_pos, pos - last_out_pos, "?");
        }
        let type_string = match image
            .get(element.lo()..element.hi())
            .and_then(|sub| make_disassembler_of_type(sub, element.exe_type))
        {
            Some(d) => exe_type_string(&d),
            // C++ would dereference a null disassembler; keep going with the raw tag.
            None => cast_executable_type_to_string(element.exe_type),
        };
        print_range(&mut text, pos, prog_size, &type_string);
        total_bytes_found += prog_size;
        last_out_pos = pos + prog_size;
    }
    if last_out_pos < size {
        print_range(&mut text, last_out_pos, size - last_out_pos, "?");
    }
    text.push('\n');

    // Summary, using decimal instead of hexadecimal.
    text.push_str(&format!("Detected {total_bytes_found}/{size} bytes => "));
    let percent = total_bytes_found as f64 * 100.0 / size as f64;
    if percent.is_nan() {
        // x86 `0.0 / 0.0` is a negative NaN, which glibc prints as "-nan".
        text.push_str("-nan%.\n");
    } else {
        text.push_str(&format!("{percent:.2}%.\n"));
    }
    finish(out, &text, Status::Success)
}

/// `MatchAll`: prints all matched regions from `old_image` to `new_image`
/// (verbose heuristic matcher diagnostics, or the imposed matches) and the
/// `-impose=` string that reproduces them.
pub fn match_all(
    old_image: &[u8],
    new_image: &[u8],
    options: &GenerateOptions,
    out: &mut dyn Write,
) -> Status {
    let imposed = options.imposed_matches.as_deref().unwrap_or("");
    let formats = options.formats;
    let detect = move |img: &[u8]| detect_element_from_disassembler_with(img, formats);
    let mut text = String::new();
    let (ok, matches, num_identical) = if imposed.is_empty() {
        let mut m =
            HeuristicEnsembleMatcher::new(options.start_scan_at.unwrap_or(0), detect);
        m.enable_verbose();
        let ok = m.run_match(old_image, new_image);
        text.push_str(&m.take_log());
        (ok, m.matches().to_vec(), m.num_identical())
    } else {
        // C++ only logs a warning when -start-scan-at is given with -impose.
        let mut m = ImposedEnsembleMatcher::new(imposed, detect);
        let ok = m.run_match(old_image, new_image);
        (ok, m.matches().to_vec(), m.num_identical())
    };
    if !ok {
        text.push_str("RunMatch() failed.");
        return finish(out, &text, Status::Fatal);
    }
    text.push_str(&format!(
        "Found {} nontrivial matches and {} identical matches.\n\
         To impose the same matches by command line, use: \n  -impose=",
        matches.len(),
        num_identical
    ));
    let mut first = true;
    for m in &matches {
        if !first {
            text.push(',');
        }
        first = false;
        text.push_str(&element_match_to_string(m));
    }
    text.push('\n');
    finish(out, &text, Status::Success)
}

/// `MainSuffixArray`: builds the suffix array of the raw encoded view of
/// `image` (prints nothing; a timing/memory benchmark in C++).
pub fn suffix_array(image: &[u8]) -> Status {
    if u32::try_from(image.len()).is_err() {
        return Status::InvalidOldImage;
    }
    let index = ImageIndex::new(image);
    let view = EncodedView::new(&index);
    let sa = make_suffix_array(&view, 256);
    debug_assert_eq!(sa.len(), image.len());
    Status::Success
}
