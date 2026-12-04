//! Verus-verified building blocks for the Zucchini port: CRC-32, varint
//! decoding and a bounds-checked `BufferSource`. Under plain `cargo build` the
//! `verus!` blocks compile as ordinary Rust (specs and proofs are erased);
//! `cargo verus verify -p zucchini-verified` proves the contracts. See
//! `docs/VERUS.md` and `docs/PHASE1.md`.

pub mod buffer_source;
pub mod crc32;
pub mod sort;
pub mod arm;
pub mod pe;
pub mod elf;
pub mod ztf;
pub mod offset_mapper;
pub mod target_pool;
pub mod disasm_model;
pub mod varint;
pub mod patch_spec;
pub mod patch;
pub mod patch_streams;
pub mod apply_spec;
pub mod refs_spec;
pub mod refs;
pub mod apply;
pub mod apply_guards;
pub mod literal;
pub mod certify;
pub mod dispatch;
pub mod disasm_link;
pub mod dex;
