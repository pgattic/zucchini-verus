//! Builds Chromium's Zucchini with ALL formats enabled (PE, ELF, DEX, ZTF) into a static library.
//!
//! This is a trimmed copy of the official `zucchini-sys` 0.1.1 build script (same sources, shim and
//! patches), except that `shim/components/zucchini/buildflags.h` turns every format on, the
//! `prebuilt` feature and the optional speed patches are gone, and the Chromium tree is not
//! bundled: it is read from the directory named by an environment variable (the flake dev shell
//! unpacks the official crate tarball and exports its `chromium/` directory).
//!
//! Environment:
//!   ZUCCHINI_SYS_ALL_CHROMIUM_DIR=<dir>   Chromium checkout (the `chromium/` dir of zucchini-sys
//!                                         0.1.1); falls back to ZUCCHINI_SYS_CHROMIUM_DIR
//!   ZUCCHINI_SYS_DCHECK=1                 keep Chromium's DCHECKs

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use diffy::patch_set::{FileOperation, ParseOptions, PatchSet};
use diffy::{Line, Patch};

// Distinct from the stock crate's "zucchini" so both archives can exist side by side (they must
// still never be linked into one binary: the C symbols are the same).
const LIB: &str = "zucchini_all";

/// Unified diffs in `patches/` that build.rs applies, in this order, to copies of Chromium files.
const PATCHES: &[(&str, Option<&str>)] = &[("libstdcxx-span.patch", None)];

fn main() {
    let target = env::var("TARGET").unwrap();
    for var in ["ZUCCHINI_SYS_ALL_CHROMIUM_DIR", "ZUCCHINI_SYS_CHROMIUM_DIR", "ZUCCHINI_SYS_DCHECK", "DOCS_RS"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    for var in cxx_vars(&target) {
        println!("cargo:rerun-if-env-changed={var}");
    }

    // docs.rs has neither clang nor network access, and the bindings document without the library.
    if env::var_os("DOCS_RS").is_some() {
        return;
    }

    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    build_from_source(&manifest, &out, &target);
}

fn build_from_source(manifest: &Path, out: &Path, target: &str) {
    let Some(chromium) = env::var_os("ZUCCHINI_SYS_ALL_CHROMIUM_DIR")
        .or_else(|| env::var_os("ZUCCHINI_SYS_CHROMIUM_DIR"))
        .map(PathBuf::from)
    else {
        fail(
            "ZUCCHINI_SYS_ALL_CHROMIUM_DIR is not set.\n  Enter the flake dev shell (`nix develop`), which \
             unpacks the zucchini-sys 0.1.1 crate and exports its chromium/ directory, or point the \
             variable at such a directory.",
        )
    };
    let component = chromium.join("components/zucchini");
    let shim = manifest.join("shim");

    let Ok(gn) = fs::read_to_string(component.join("BUILD.gn")) else {
        fail(&format!("Chromium sources are missing from {} (no components/zucchini/BUILD.gn)", chromium.display()))
    };
    let sources = gn_sources(&gn, "zucchini_lib");
    if sources.is_empty() {
        fail("found no zucchini_lib sources in components/zucchini/BUILD.gn; has its layout changed?");
    }

    let patched = out.join("chromium-patched");
    let patches = enabled_patches();
    let patched_files = write_patched_files(&manifest.join("patches"), &patches, &chromium, &patched);
    // A patched source is compiled from its copy; a patched header is found there first.
    let sources: Vec<PathBuf> = sources
        .iter()
        .map(|source| {
            let file = format!("components/zucchini/{source}");
            if patched_files.contains(&file) { patched.join(file) } else { component.join(source) }
        })
        .collect();

    let msvc = target.contains("msvc");
    let mut build = cc::Build::new();
    build
        .cpp(true)
        // The standard flags Chromium's own build passes (build/config/compiler/BUILD.gn).
        .flag(if msvc { "/std:c++23preview" } else { "-std=c++23" })
        // Chromium's code is not ours to fix, so silence warnings; errors still reach cargo.
        .warnings(false)
        .flag("-w")
        // Zucchini is very slow unoptimised, so keep it fast in debug builds of its users too.
        .opt_level(2)
        .include(&shim)
        .include(&patched)
        .include(&chromium)
        .include(chromium.join("base/allocator/partition_allocator/src"))
        .file(shim.join("zucchini_c.cc"))
        .files(&sources);
    if msvc {
        // A failed CHECK throws to the C API boundary (shim/base/check.h), so exceptions stay on.
        build.flag("/EHsc");
    }
    if !env_flag("ZUCCHINI_SYS_DCHECK") {
        build.define("NDEBUG", None);
    }
    if !cxx_vars(target).iter().any(|var| env::var_os(var).is_some()) {
        build.compiler(if msvc { "clang-cl" } else { "clang++" });
    }
    build.compile(LIB);

    for path in [shim, manifest.join("patches"), component, chromium.join("base"), chromium.join("build")] {
        println!("cargo:rerun-if-changed={}", path.display());
    }

}

/// The PATCHES entries this build applies: those without a feature, and those whose feature is on.
fn enabled_patches() -> Vec<(&'static str, Option<&'static str>)> {
    PATCHES
        .iter()
        .copied()
        .filter(|(_, feature)| {
            feature.is_none_or(|feature| {
                env::var_os(format!("CARGO_FEATURE_{}", feature.to_uppercase().replace('-', "_"))).is_some()
            })
        })
        .collect()
}

/// Applies `patches` (files in `patch_dir`) to copies of Chromium files, writes the copies into
/// `dir`, which the compiler searches before `chromium`, and returns their paths relative to
/// `chromium`.
fn write_patched_files(
    patch_dir: &Path,
    patches: &[(&str, Option<&str>)],
    chromium: &Path,
    dir: &Path,
) -> Vec<String> {
    let _ = fs::remove_dir_all(dir);
    let mut files: Vec<(String, String)> = Vec::new();
    for (name, _) in patches {
        let path = patch_dir.join(name);
        let patch = fs::read_to_string(&path)
            .unwrap_or_else(|error| fail(&format!("cannot read {}: {error}", path.display())));
        apply_patch(name, &patch, chromium, &mut files);
    }
    for (file, text) in &files {
        let patched = dir.join(file);
        fs::create_dir_all(patched.parent().unwrap()).unwrap();
        fs::write(&patched, text).unwrap();
    }
    files.into_iter().map(|(file, _)| file).collect()
}

/// Applies the unified diff `patch` to `files`, (path relative to `chromium`, text) pairs, reading a
/// file from `chromium` the first time a patch changes it. Text before the first file is the patch's
/// description, and `git diff` output reads as well. Every hunk must match at exactly the line it
/// names (line endings aside), so a patch that no longer fits the pinned sources stops the build
/// instead of applying somewhere else.
fn apply_patch(name: &str, patch: &str, chromium: &Path, files: &mut Vec<(String, String)>) {
    let bad = |what: String| -> ! {
        fail(&format!(
            "patches/{name}: {what}\n  The Chromium pin has moved past this patch: regenerate it against the pin."
        ))
    };
    for file_patch in PatchSet::parse(patch, ParseOptions::unidiff()) {
        let file_patch = file_patch.unwrap_or_else(|error| bad(error.to_string()));
        let FileOperation::Modify { original, modified } = file_patch.operation().strip_prefix(1) else {
            bad(format!("only changes to existing files are supported: {:?}", file_patch.operation()))
        };
        if original != modified {
            bad(format!("`--- a/{original}` is not followed by `+++ b/{original}`"));
        }
        let file = original.as_ref();
        let Some(diff) = file_patch.patch().as_text() else { bad(format!("{file}: binary diff")) };

        let old = match files.iter().position(|(patched, _)| patched == file) {
            Some(index) => files.remove(index).1,
            None => {
                let source = chromium.join(file);
                fs::read_to_string(&source)
                    .unwrap_or_else(|error| bad(format!("cannot read {}: {error}", source.display())))
            }
        };
        // Patches hold LF lines; a Windows checkout may hold CRLF ones.
        let crlf = old.contains("\r\n");
        let base = if crlf { old.replace("\r\n", "\n") } else { old };
        // diffy looks elsewhere in the file for a hunk that does not match where it says.
        if let Some(line) = mismatch(&base, diff) {
            bad(format!("{file} line {line} does not match the patch"));
        }
        let text = diffy::apply(&base, diff).unwrap_or_else(|error| bad(format!("{file}: {error}")));
        files.push((file.to_owned(), if crlf { text.replace('\n', "\r\n") } else { text }));
    }
}

/// The first line of `base` (1-based) where a context or removed line of `diff` differs from the
/// line its hunk header puts it at.
fn mismatch(base: &str, diff: &Patch<'_, str>) -> Option<usize> {
    let lines: Vec<&str> = base.split_inclusive('\n').collect();
    for hunk in diff.hunks() {
        let mut at = hunk.old_range().start().saturating_sub(1);
        for line in hunk.lines() {
            if let Line::Context(text) | Line::Delete(text) = line {
                if lines.get(at) != Some(text) {
                    return Some(at + 1);
                }
                at += 1;
            }
        }
    }
    None
}

/// The `.cc` files a static_library lists in BUILD.gn. Reading Chromium's own list keeps the build
/// in step with the sources whenever the pinned commit moves.
fn gn_sources(gn: &str, target: &str) -> Vec<String> {
    let Some(start) = gn.find(&format!("static_library(\"{target}\")")) else {
        return Vec::new();
    };
    let block = &gn[start..];
    let block = &block[..block.find("\n}").unwrap_or(block.len())];
    // gn_sources reads only the first `sources = [ ... ]` list. A pin that appends files with
    // `sources +=` or inside a conditional would drop them silently and surface as a link error, so
    // stop with a clear message instead.
    if block.contains("sources +=") {
        fail(&format!(
            "the {target} target in components/zucchini/BUILD.gn appends sources with `sources +=`, \
             which build.rs does not read; update gn_sources to follow the new layout."
        ));
    }
    let Some(open) = block.find("sources = [") else {
        return Vec::new();
    };
    let list = &block[open..];
    let list = &list[..list.find(']').unwrap_or(list.len())];
    list.split('"').skip(1).step_by(2).filter(|name| name.ends_with(".cc")).map(str::to_owned).collect()
}

/// The variables cc reads to choose a C++ compiler for `target`.
fn cxx_vars(target: &str) -> [String; 4] {
    [
        format!("CXX_{target}"),
        format!("CXX_{}", target.replace('-', "_")),
        "TARGET_CXX".to_owned(),
        "CXX".to_owned(),
    ]
}

fn env_flag(name: &str) -> bool {
    env::var_os(name).is_some_and(|value| !value.is_empty() && value != "0")
}

fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(1);
}
