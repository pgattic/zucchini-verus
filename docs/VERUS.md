# Verus in this repository

## Verify

    nix develop -c cargo verus verify -p zucchini-verified

Expected output ends with `verification results:: 136 verified, 0 errors`.
(The first run also verifies the crates.io `vstd` and prints `2047 verified`.)

`nix develop -c cargo build` / `cargo test` compile the same crate as ordinary
Rust: the `verus!` macro (from `vstd`) erases specs and proofs.

## How versions line up

- `flake.nix` takes Verus from the flake input `verus-flake`
  (`github:pgattic/verus-flake`), which builds Verus from source from its own
  `verus-src` input. This repo's `rust-overlay` input `follows`
  `verus-flake/rust-overlay`.
- The dev shell's Rust toolchain is the channel in `verus-src`'s
  `rust-toolchain.toml` (currently 1.98.1), read at evaluation time via
  `verus-flake.inputs.verus-src`. So ordinary crates, the C++ oracle crate
  and Verus all use one toolchain. `rustfmt`, `clippy`, `rust-src` and
  `rust-analyzer` are included. `verus` and `cargo-verus` (and
  `verus-analyzer`) are on `PATH`; `VERUS_Z3_PATH` and `VERUS_USE_RUSTUP=0`
  are set.
- `vstd` on crates.io is published weekly from the Verus tree as
  `0.0.0-YYYY-MM-DD-HHMM`. The Verus source build bundles `vstd`
  `0.0.0-2026-09-06-0133` (see `source/vstd/Cargo.toml` in the Verus source),
  and the exact same version exists on crates.io, so
  `crates/zucchini-verified/Cargo.toml` pins `vstd = "=0.0.0-2026-09-06-0133"`.
  `cargo verus verify -p` then builds and verifies that vstd with the
  source-built Verus, so no path dependency or direct `verus` call is needed.
  A mismatched vstd makes `cargo verus` fail with a version/interface error.

## Bumping Verus

1. `nix flake update verus-flake` (or, to pin another Verus revision, update
   `verus-src` inside the verus-flake repo and then update this input).
2. Read the bundled vstd version from the Verus source:
   `grep ^version $(nix flake prefetch github:verus-lang/verus/<rev> --json | jq -r .storePath)/source/vstd/Cargo.toml`
   and set the same version (with `=`) in `crates/zucchini-verified/Cargo.toml`.
   If no crates.io release has exactly that date, use the nearest and expect
   to need a matching Verus; the weekly dates are listed at
   https://crates.io/crates/vstd/versions.
3. Re-run `nix develop -c cargo verus verify -p zucchini-verified`,
   `cargo build`, `cargo test`, `cargo clippy --all-targets`. The Rust
   toolchain changes automatically if Verus bumps its pinned channel.

## First build

The first `nix develop` builds Verus and verus-analyzer from source (compiling
the Rust compiler-internals-based Verus and vstd). It took about 22 minutes
here (8 cores); afterwards it is cached in the Nix store until the input
changes.
