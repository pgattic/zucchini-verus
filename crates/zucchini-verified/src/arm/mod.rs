//! Verus-verified ARM (AArch32 ARM + Thumb2, AArch64) branch utilities, rel32
//! finders, readers, writers and mixer (Phase 7b, see `docs/PHASE7.md`). Proven:
//! total (no panic, no overflow, in-bounds, terminating). Ports of
//! `arm_utils`, the ARM parts of `rel32_finder` and of `rel32_utils`.

#![allow(
    clippy::ptr_arg,
    clippy::new_without_default,
    clippy::manual_map,
    clippy::len_zero,
    clippy::manual_is_multiple_of,
    clippy::needless_return,
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::single_match,
    clippy::too_many_arguments,
    clippy::identity_op,
    clippy::assign_op_pattern,
    clippy::needless_range_loop,
    clippy::precedence,
    unused_braces
)]

pub mod rel32_finder;
pub mod rel32_utils;
pub mod utils;
