{
  description = "Rust reimplementation of Chromium's Zucchini binary patcher, with Verus verification";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";

    # Builds Verus (and verus-analyzer) from source. Its rust-overlay is the
    # one we reuse below, so the Rust toolchain we select is exactly the one
    # Verus was built with.
    verus-flake.url = "github:pgattic/verus-flake/master";
    rust-overlay.follows = "verus-flake/rust-overlay";
  };

  outputs = { self, nixpkgs, flake-utils, verus-flake, rust-overlay }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };

        # Single toolchain for ordinary crates, the C++ oracle and Verus:
        # the channel pinned by the Verus source tree itself.
        verusSrc = verus-flake.inputs.verus-src;
        toolchainChannel =
          (builtins.fromTOML (builtins.readFile "${verusSrc}/rust-toolchain.toml")).toolchain.channel;
        rustToolchain = pkgs.rust-bin.stable.${toolchainChannel}.default.override {
          extensions = [ "clippy" "rustfmt" "rust-src" "rust-analyzer" ];
        };

        verus = verus-flake.packages.${system}.default;
        verusAnalyzer = verus-flake.packages.${system}.verus-analyzer;
      in
      {
        packages = {
          inherit verus;
          verus-analyzer = verusAnalyzer;
        };

        # Development shell. Build incrementally with:
        #   nix develop -c cargo build
        #   nix develop -c cargo test
        #   nix develop -c cargo verus verify -p zucchini-verified
        devShells.default = pkgs.mkShell {
          packages = [
            rustToolchain
            verus
            verusAnalyzer
            # C++ oracle (zucchini-sys builds Chromium Zucchini from source, C++23)
            pkgs.clang
          ];
          RUST_BACKTRACE = "1";
          ZUCCHINI_SYS_FROM_SOURCE = "1";
          CXX = "clang++";
          CC = "clang";
          VERUS_Z3_PATH = "${pkgs.z3}/bin/z3";
          VERUS_USE_RUSTUP = "0";
        };
      });
}
