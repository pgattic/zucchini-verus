//! Verus-verified Zucchini Text Format disassembler (Phase 10d-ZTF, see
//! `docs/PHASE10.md`): `ZtfTranslator`, the matchers of the 24 reference types,
//! writers, reference groups and `DisassemblerZtf`. Proven: total (no panic,
//! no overflow, in-bounds, terminating); writers only touch
//! `[location, location + width)`. Which references are found is not
//! specified; fidelity to the unverified port (`crates/zucchini/src/disasm/ztf.rs`)
//! is established by differential tests.

#![allow(
    clippy::ptr_arg,
    clippy::new_without_default,
    clippy::manual_map,
    clippy::len_zero,
    clippy::needless_return,
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::vec_init_then_push,
    clippy::single_match,
    clippy::question_mark,
    clippy::manual_range_contains,
    clippy::match_like_matches_macro,
    clippy::assign_op_pattern,
    clippy::collapsible_match,
    unused_braces
)]

pub mod disassembler_ztf;
pub mod type_ztf;
