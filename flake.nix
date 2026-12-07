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

        # ELF test fixtures for the differential tests (all substituted from
        # cache.nixos.org, nothing is built). Layout: <arch>/<package>/bin/...
        # x86_64 / aarch64 coreutils are multicall (bin/coreutils), so
        # coreutils vs coreutils-full is a natural old/new pair; armv7l
        # coreutils has separate binaries (ls / dir / vdir are near-twins).
        lp = nixpkgs.legacyPackages;
        elfTestdata = pkgs.linkFarm "zucchini-elf-testdata" [
          { name = "x86_64/coreutils"; path = lp.x86_64-linux.coreutils; }
          { name = "x86_64/coreutils-full"; path = lp.x86_64-linux.coreutils-full; }
          { name = "x86_64/hello"; path = lp.x86_64-linux.hello; }
          { name = "i686/coreutils"; path = lp.i686-linux.coreutils; }
          { name = "i686/gnused"; path = lp.i686-linux.gnused; }
          { name = "i686/gnugrep"; path = lp.i686-linux.gnugrep; }
          { name = "aarch64/coreutils"; path = lp.aarch64-linux.coreutils; }
          { name = "aarch64/coreutils-full"; path = lp.aarch64-linux.coreutils-full; }
          { name = "aarch64/hello"; path = lp.aarch64-linux.hello; }
          { name = "armv7l/coreutils"; path = lp.x86_64-linux.pkgsCross.armv7l-hf-multiplatform.coreutils; }
          { name = "armv7l/gnused"; path = lp.x86_64-linux.pkgsCross.armv7l-hf-multiplatform.gnused; }
          { name = "armv7l/gnugrep"; path = lp.x86_64-linux.pkgsCross.armv7l-hf-multiplatform.gnugrep; }
        ];

        # Official zucchini-sys 0.1.1 crate, fetched as a fixed-output derivation. Its sha256 is
        # the Cargo.lock checksum (the sha256 of the .crate file). We only need its bundled
        # `chromium/` tree: crates/zucchini-sys-all builds it with all formats enabled.
        zucchiniSysCrate = pkgs.fetchurl {
          url = "https://static.crates.io/crates/zucchini-sys/zucchini-sys-0.1.1.crate";
          sha256 = "26631e0772fe9c35214f2f2d6042c3f6d2644bdcba5e2e164024d58d1c3a636e";
        };
        zucchiniSysSrc = pkgs.runCommand "zucchini-sys-0.1.1-src" { } ''
          mkdir $out
          tar -xzf ${zucchiniSysCrate} -C $out
        '';
        # Pinned C++ Zucchini tree: the same sources the oracles build from.
        zucchiniReference = "${zucchiniSysSrc}/zucchini-sys-0.1.1/chromium/components/zucchini";

        # DEX fixtures (Phase 10). Assembled test sources and real-world APK classes.dex pairs.
        # smali assembler: the one bundled in apktool (`apktool b` on a one-file project; the jar
        # has no standalone smali CLI). Needs a JRE: apktool's wrapper provides it.
        dexSmali = pkgs.runCommand "zucchini-dex-smali"
          { nativeBuildInputs = [ pkgs.apktool pkgs.unzip ]; } ''
          export HOME=$TMPDIR
          mkdir -p $out
          for f in ${zucchiniReference}/testdata/*.smali; do
            n=$(basename "$f" .smali)
            p=$TMPDIR/proj-$n
            mkdir -p "$p/smali"
            cp "$f" "$p/smali/"
            cat > "$p/apktool.yml" <<'YML'
          version: 3.0.3
          apkFileName: out.apk
          isFrameworkApk: false
          usesFramework:
            ids:
            - 1
          sdkInfo:
            minSdkVersion: 28
            targetSdkVersion: 28
          packageInfo:
            forced-package-id: 127
          versionInfo:
            versionCode: 1
            versionName: 1
          doNotCompress:
          - resources.arsc
          YML
            cat > "$p/AndroidManifest.xml" <<'XML'
          <?xml version="1.0" encoding="utf-8" standalone="no"?>
          <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="x.y"/>
          XML
            apktool b "$p" -o "$TMPDIR/$n.apk"
            unzip -p "$TMPDIR/$n.apk" classes.dex > "$out/$n.dex"
          done
        '';
        apkDex = { name, url, sha256 }: pkgs.runCommand "${name}-classes.dex" { nativeBuildInputs = [ pkgs.unzip ]; } ''
          unzip -p ${pkgs.fetchurl { inherit url sha256; }} classes.dex > $out
        '';
        fdroid = id: code: sha256: {
          name = "${id}_${toString code}";
          url = "https://f-droid.org/repo/${id}_${toString code}.apk";
          inherit sha256;
        };
        realDex = map (a: { name = "real/${a.name}.dex"; path = apkDex a; }) [
          (fdroid "org.billthefarmer.diary" 1103 "2f0df91989e940795ed9f72eda1b2a678c06138566cc54dac18e7bcf7b26bd75")
          (fdroid "org.billthefarmer.diary" 1104 "b0266ba50f25974569730a11256a0fd317175a21f2180f7c3e8f4be7fbb6be6b")
          (fdroid "org.billthefarmer.diary" 1105 "979e8cd8702ab5c0440c2cd094de0d6bdf109632857002966e62af5e9add93ef")
          (fdroid "de.markusfisch.android.binaryeye" 181 "fd1e1e5ab753063e0b7f44774cf2d6d3893980ddd9e5bebfecbacdbf669fc2ce")
          (fdroid "de.markusfisch.android.binaryeye" 182 "6dd3737392fe2df47caa70a4df735fc7ea37c00e4fc328b7980aea428268cd3f")
        ];
        dexTestdata = pkgs.linkFarm "zucchini-dex-testdata"
          ([ { name = "smali"; path = dexSmali; } ] ++ realDex);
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
          ZUCCHINI_ELF_TESTDATA = "${elfTestdata}";
          ZUCCHINI_DEX_TESTDATA = "${dexTestdata}";
          # Chromium tree for crates/zucchini-sys-all (all-formats C++ oracle).
          ZUCCHINI_SYS_ALL_CHROMIUM_DIR = "${zucchiniSysSrc}/zucchini-sys-0.1.1/chromium";
          # C++ Zucchini tree (the zucchini-sys pin): testdata and sources to read.
          ZUCCHINI_REFERENCE_DIR = zucchiniReference;
          shellHook = ''
            # Only at the repo root (where flake.nix is), never in subdirectories.
            if [ -f flake.nix ] && { [ ! -e reference/chromium-zucchini ] || [ -L reference/chromium-zucchini ]; }; then
              mkdir -p reference 2>/dev/null && ln -sfn "$ZUCCHINI_REFERENCE_DIR" reference/chromium-zucchini 2>/dev/null || true
            fi
          '';
        };
      });
}
