//! Port of the file-based API of `zucchini_integration.{h,cc}` (the
//! `base::FilePath` overloads of `Generate`, `Apply` and `VerifyPatch`).
//!
//! C++ semantics kept (Linux build):
//! - The output file (`patch_file` / `new_file`) is created or truncated
//!   *first*, before any input is read. Failures that happen before the
//!   output is mapped (unreadable input, patch header error, generation
//!   failure) leave that empty file behind, as in C++.
//! - Once the output is mapped (`MappedFileWriter`), it is deleted when the
//!   function returns unless `keep` is set or the operation succeeded. With
//!   `keep` it stays even if apply fails (C++ leaves the zero-filled /
//!   partially written mapping; here a failed apply leaves a zero-filled file
//!   of `new_size` bytes, and a failed write whatever was written).
//! - `MappedFileReader` cannot map an empty file (`mmap` of length 0 fails),
//!   so an empty input file is a `FileReadError`; likewise an output of
//!   length 0 is a `FileWriteError`.
//! - Status codes: unreadable input `FileReadError`, bad patch header
//!   `PatchReadError`, unwritable output `FileWriteError`, generation / apply
//!   failures as returned by the library.
//!
//! Deviation: instead of memory-mapping, files are read and written whole.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::buffer_source::BufferSource;
use crate::patch::header::PatchHeader;
use crate::status::{Error, Status};
use crate::GenerateOptions;

/// `MappedFileReader` on `path`: the whole file, or `FileReadError` if it cannot
/// be opened, read, or is empty (cannot be mapped).
pub fn read_input(path: &Path) -> Result<Vec<u8>, Error> {
    let data = fs::read(path).map_err(|_| Error::new(Status::FileReadError, "Invalid file."))?;
    if data.is_empty() {
        return Err(Error::new(Status::FileReadError, "Can't map file to memory."));
    }
    Ok(data)
}

/// `File(path, FLAG_CREATE_ALWAYS | FLAG_READ | FLAG_WRITE)`.
fn create_output(path: &Path) -> Result<File, Error> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|_| Error::new(Status::FileWriteError, "Invalid file."))
}

/// `MappedFileWriter` deletion behaviour: removes `path` on drop unless kept.
struct OutputGuard<'a> {
    path: &'a Path,
    keep: bool,
}

impl OutputGuard<'_> {
    fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for OutputGuard<'_> {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(self.path);
        }
    }
}

/// `Generate(old_path, new_path, patch_path, options, force_keep)`.
pub fn generate(
    old_path: &Path,
    new_path: &Path,
    patch_path: &Path,
    options: &GenerateOptions,
    force_keep: bool,
) -> Result<(), Error> {
    let patch_file = create_output(patch_path);
    let old = read_input(old_path)?;
    let new = read_input(new_path)?;
    let patch = crate::generate_patch_with(&old, &new, options)?;
    // Same ordering as C++: the writer is constructed (and can fail) only after generation.
    let mut patch_file = patch_file?;
    let mut guard = OutputGuard { path: patch_path, keep: false };
    if force_keep {
        guard.keep();
    }
    patch_file
        .write_all(&patch)
        .and_then(|()| patch_file.flush())
        .map_err(|_| Error::new(Status::FileWriteError, "Failed to write patch file."))?;
    guard.keep();
    Ok(())
}

/// `Apply(old_path, patch_path, new_path, force_keep)`.
pub fn apply(
    old_path: &Path,
    patch_path: &Path,
    new_path: &Path,
    force_keep: bool,
) -> Result<(), Error> {
    let new_file = create_output(new_path);
    let patch = read_input(patch_path)?;
    // The verified parser validates the patch (`EnsemblePatchReader::Create`); the header gives the output size.
    if zucchini_verified::patch::parse_patch(&patch).is_none() {
        return Err(Error::new(Status::PatchReadError, "Error reading patch header."));
    }
    let new_size = match PatchHeader::read(&mut BufferSource::new(&patch)) {
        Some(h) => h.new_size,
        None => return Err(Error::new(Status::PatchReadError, "Error reading patch header.")),
    };
    let old = read_input(old_path)?;
    let mut new_file = new_file?;
    if new_size == 0 {
        return Err(Error::new(Status::FileWriteError, "Can't map file to memory."));
    }
    let mut guard = OutputGuard { path: new_path, keep: false };
    if force_keep {
        guard.keep();
    }
    let new = match crate::apply(&old, &patch) {
        Ok(n) => n,
        Err(e) => {
            if force_keep {
                // The C++ mapping already extended the file to `new_size` zero bytes.
                let _ = new_file.set_len(u64::from(new_size));
            }
            return Err(e);
        }
    };
    new_file
        .write_all(&new)
        .and_then(|()| new_file.flush())
        .map_err(|_| Error::new(Status::FileWriteError, "Failed to write new file."))?;
    guard.keep();
    Ok(())
}

/// `VerifyPatch(patch_path)`.
pub fn verify_patch(patch_path: &Path) -> Result<(), Error> {
    let patch = read_input(patch_path)?;
    match zucchini_verified::patch::parse_patch(&patch) {
        Some(_) => Ok(()),
        None => Err(Error::new(Status::PatchReadError, "Error reading patch header.")),
    }
}
