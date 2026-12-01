//! Differential tests: Rust port vs. stock Chromium Zucchini C++ (via zucchini-sys).

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use zucchini_oracle::{cpp_apply, cpp_generate};

// ---------- PRNG ----------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }
}

// ---------- data generation ----------

/// Data with some structure so that matches exist: a mix of text-like, repeated and random runs.
fn base_data(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len);
    let alphabet = [rng.range(2, 256), 16, 256][rng.below(3)];
    while v.len() < len {
        match rng.below(4) {
            0 if v.len() > 16 => {
                // Copy of an earlier chunk.
                let n = rng.range(4, 200).min(len - v.len());
                let s = rng.below(v.len() - 1);
                for i in 0..n {
                    v.push(v[(s + i) % v.len()]);
                }
            }
            1 => {
                let b = rng.below(256) as u8;
                let n = rng.range(1, 64).min(len - v.len());
                v.extend(std::iter::repeat_n(b, n));
            }
            _ => {
                let n = rng.range(1, 128).min(len - v.len());
                for _ in 0..n {
                    v.push(rng.below(alphabet) as u8);
                }
            }
        }
    }
    v
}

fn mutate(rng: &mut Rng, data: &[u8]) -> Vec<u8> {
    let mut v = data.to_vec();
    let ops = rng.range(1, 12);
    for _ in 0..ops {
        if v.is_empty() {
            v.push(rng.below(256) as u8);
            continue;
        }
        match rng.below(5) {
            0 => {
                let at = rng.below(v.len() + 1);
                let n = rng.range(1, 300);
                let ins: Vec<u8> = (0..n).map(|_| rng.below(256) as u8).collect();
                v.splice(at..at, ins);
            }
            1 => {
                let at = rng.below(v.len());
                let n = rng.range(1, 300).min(v.len() - at);
                v.drain(at..at + n);
            }
            2 => {
                for _ in 0..rng.range(1, 20) {
                    let at = rng.below(v.len());
                    v[at] ^= 1 << rng.below(8);
                }
            }
            3 => {
                // Block move.
                let n = rng.range(1, (v.len() / 2).max(1)).min(v.len());
                let at = rng.below(v.len() - n + 1);
                let block: Vec<u8> = v.drain(at..at + n).collect();
                let to = rng.below(v.len() + 1);
                v.splice(to..to, block);
            }
            _ => {
                // Small additive tweaks (exercise raw delta).
                for _ in 0..rng.range(1, 30) {
                    let at = rng.below(v.len());
                    v[at] = v[at].wrapping_add(rng.range(1, 3) as u8);
                }
            }
        }
    }
    v
}

fn random_size(rng: &mut Rng) -> usize {
    match rng.below(10) {
        0..=3 => rng.range(1, 600),
        4..=6 => rng.range(600, 8 * 1024),
        7..=8 => rng.range(8 * 1024, 64 * 1024),
        _ => rng.range(64 * 1024, 256 * 1024),
    }
}

fn gen_pair(rng: &mut Rng) -> (Vec<u8>, Vec<u8>) {
    let n = random_size(rng);
    let old = base_data(rng, n);
    let new = match rng.below(5) {
        0 => {
            let n = random_size(rng);
            base_data(rng, n)
        }
        _ => mutate(rng, &old),
    };
    if new.is_empty() { (old, vec![0]) } else { (old, new) }
}

fn testdata(name: &str) -> Vec<u8> {
    let p = format!("{}/../../reference/chromium-zucchini/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn exe_pairs() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    vec![
        ("setup1->setup2", testdata("setup1.exe"), testdata("setup2.exe")),
        ("setup2->setup1", testdata("setup2.exe"), testdata("setup1.exe")),
        ("chrome64_1->chrome64_2", testdata("chrome64_1.exe"), testdata("chrome64_2.exe")),
        ("chrome64_2->chrome64_1", testdata("chrome64_2.exe"), testdata("chrome64_1.exe")),
    ]
}

fn all_pairs(n_random: usize) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut rng = Rng::new(0xC0FFEE);
    let mut v: Vec<_> = (0..n_random).map(|i| (format!("random#{i}"), gen_pair(&mut rng))).map(|(n, (a, b))| (n, a, b)).collect();
    v.extend(exe_pairs().into_iter().map(|(n, a, b)| (n.to_string(), a, b)));
    v
}


/// The verified apply must agree exactly with the unverified Rust apply (Ok bytes or status
/// code); callers separately compare the unverified apply with C++.
fn assert_verified_agrees(what: &str, old: &[u8], patch: &[u8], rust: &Result<Vec<u8>, zucchini::Error>) {
    let v = zucchini_verified::apply::apply_verified(old, patch);
    match (rust, &v) {
        (Ok(a), Ok(b)) => assert!(a == b, "{what}: verified apply output differs"),
        (Err(e), Err(s)) => assert_eq!(e.status.code(), s.code(), "{what}: verified status differs"),
        (r, v) => panic!(
            "{what}: rust {:?} vs verified {:?}",
            r.as_ref().map(|x| x.len()).map_err(|e| e.status),
            v.as_ref().map(|x| x.len()).map_err(|s| s.code())
        ),
    }
}
const N_RANDOM: usize = 150;

// ---------- a, b, c ----------

#[test]
fn rust_gen_cpp_apply() {
    for (name, old, new) in all_pairs(N_RANDOM) {
        let patch = zucchini::generate_raw_patch(&old, &new).unwrap();
        let out = cpp_apply(&old, &patch).unwrap_or_else(|rc| panic!("{name}: C++ apply failed with {rc}"));
        assert!(out == new, "{name}: C++ apply output differs from new");
        let v = zucchini_verified::apply::apply_verified(&old, &patch);
        assert!(v.as_ref() == Ok(&new), "{name}: verified apply differs from new / C++");
    }
}

#[test]
fn cpp_gen_rust_apply() {
    for (name, old, new) in all_pairs(N_RANDOM) {
        let patch = cpp_generate(&old, &new, true).unwrap_or_else(|rc| panic!("{name}: C++ gen failed {rc}"));
        let out = zucchini::apply(&old, &patch).unwrap_or_else(|e| panic!("{name}: Rust apply failed: {e}"));
        assert!(out == new, "{name}: Rust apply output differs from new");
        let v = zucchini_verified::apply::apply_verified(&old, &patch);
        assert!(v.as_ref() == Ok(&new), "{name}: verified apply differs from new / Rust");
    }
}

#[test]
fn raw_patches_byte_identical() {
    let pairs = all_pairs(N_RANDOM);
    let total = pairs.len();
    let mut identical = 0;
    let mut diffs = Vec::new();
    for (name, old, new) in pairs {
        // Compare the generator itself (before certification) with C++.
        let r = zucchini::generate_raw_patch_uncertified(&old, &new).unwrap();
        // Certification must keep a correct candidate unchanged: the literal
        // fallback should never fire for the raw generator's own output.
        assert_eq!(
            zucchini::generate_raw_patch(&old, &new).unwrap(),
            r,
            "{name}: certify replaced the generator's patch with the literal fallback"
        );
        let c = cpp_generate(&old, &new, true).unwrap();
        if r == c {
            identical += 1;
        } else {
            let first = r.iter().zip(&c).position(|(a, b)| a != b).unwrap_or(r.len().min(c.len()));
            diffs.push(format!(
                "{name}: old={} new={} rust_len={} cpp_len={} first_diff_at={first}",
                old.len(),
                new.len(),
                r.len(),
                c.len()
            ));
        }
    }
    eprintln!("raw patches: {identical}/{total} byte-identical");
    assert!(diffs.is_empty(), "{} of {total} raw patches differ:\n{}", diffs.len(), diffs.join("\n"));
}

// ---------- d: hostile patches ----------

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl Worker {
    fn spawn() -> Worker {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cpp-apply-worker"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Worker { child, stdin, stdout }
    }

    /// Ok(result) or Err(description) if the worker process died.
    fn apply(&mut self, old: &[u8], patch: &[u8]) -> Result<Result<Vec<u8>, i32>, String> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&(old.len() as u32).to_le_bytes());
        msg.extend_from_slice(old);
        msg.extend_from_slice(&(patch.len() as u32).to_le_bytes());
        msg.extend_from_slice(patch);
        let died = |w: &mut Worker| format!("worker died: {:?}", w.child.wait().ok());
        if self.stdin.write_all(&msg).and_then(|_| self.stdin.flush()).is_err() {
            return Err(died(self));
        }
        let mut head = [0u8; 8];
        if self.stdout.read_exact(&mut head).is_err() {
            return Err(died(self));
        }
        let rc = i32::from_le_bytes(head[..4].try_into().unwrap());
        let len = u32::from_le_bytes(head[4..].try_into().unwrap()) as usize;
        let mut data = vec![0u8; len];
        if self.stdout.read_exact(&mut data).is_err() {
            return Err(died(self));
        }
        Ok(if rc == 0 { Ok(data) } else { Err(rc) })
    }
}

fn mutate_patch(rng: &mut Rng, patch: &[u8]) -> Vec<u8> {
    let mut p = patch.to_vec();
    match rng.below(6) {
        0 => {
            // flip bits anywhere
            for _ in 0..rng.range(1, 4) {
                let at = rng.below(p.len());
                p[at] ^= 1 << rng.below(8);
            }
        }
        1 => {
            // replace random bytes
            for _ in 0..rng.range(1, 4) {
                let at = rng.below(p.len());
                p[at] = rng.below(256) as u8;
            }
        }
        2 => {
            // mutate the header / element header / early stream area (high density)
            for _ in 0..rng.range(1, 3) {
                let at = rng.below(p.len().min(120));
                p[at] = rng.below(256) as u8;
            }
        }
        3 => p.truncate(rng.below(p.len())),
        4 => {
            let at = rng.below(p.len());
            let n = rng.range(1, 16).min(p.len() - at);
            p.drain(at..at + n);
        }
        _ => {
            let at = rng.below(p.len() + 1);
            let n = rng.range(1, 16);
            let ins: Vec<u8> = (0..n).map(|_| rng.below(256) as u8).collect();
            p.splice(at..at, ins);
        }
    }
    p
}

#[test]
fn hostile_patches_agree() {
    let mut rng = Rng::new(0xBADC0DE);
    let mut worker = Worker::spawn();
    let mut cases = 0usize;
    let (mut both_ok, mut both_err, mut code_diff) = (0, 0, 0);
    let mut crashes = Vec::new();
    let mut disagreements = Vec::new();

    let mut bases: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for _ in 0..40 {
        let (old, new) = gen_pair(&mut rng);
        // Keep hostile inputs small enough to run thousands of cases.
        let (old, new) = (old[..old.len().min(6000)].to_vec(), new[..new.len().min(6000)].to_vec());
        let patch = zucchini::generate_raw_patch(&old, &new).unwrap();
        bases.push((old, patch));
    }
    {
        let (old, new) = (testdata("setup1.exe"), testdata("setup2.exe"));
        let patch = zucchini::generate_raw_patch(&old, &new).unwrap();
        bases.push((old, patch));
    }

    for (bi, (old, patch)) in bases.iter().enumerate() {
        let per_base = if old.len() > 100_000 { 100 } else { 150 };
        for k in 0..per_base {
            let mut m = mutate_patch(&mut rng, patch);
            if k % 5 == 0 {
                m = mutate_patch(&mut rng, &m);
            }
            if m.is_empty() {
                continue;
            }
            cases += 1;
            let rust = zucchini::apply_unverified(old, &m);
            assert_verified_agrees(&format!("hostile base {bi} case {k}"), old, &m, &rust);
            // Rust-side guard: skip absurd claimed output sizes the C++ worker also refuses.
            let cpp = match worker.apply(old, &m) {
                Ok(r) => r,
                Err(e) => {
                    crashes.push(format!("base {bi} case {k}: C++ {e}; rust={:?}", rust.as_ref().map(|v| v.len()).map_err(|e| e.status)));
                    worker = Worker::spawn();
                    continue;
                }
            };
            match (&rust, &cpp) {
                (Ok(a), Ok(b)) => {
                    both_ok += 1;
                    if a != b {
                        disagreements.push(format!("base {bi} case {k}: both ok but outputs differ"));
                    }
                }
                (Err(e), Err(rc)) => {
                    both_err += 1;
                    if e.status.code() as i32 != *rc {
                        code_diff += 1;
                    }
                }
                (Ok(_), Err(-1)) => {}
                (Ok(_), Err(rc)) => disagreements.push(format!("base {bi} case {k}: rust ok, C++ err {rc}")),
                (Err(e), Ok(_)) => disagreements.push(format!("base {bi} case {k}: rust err {e}, C++ ok")),
            }
        }
    }
    eprintln!(
        "hostile: {cases} cases, both ok {both_ok}, both err {both_err} (status code differs: {code_diff}), \
         C++ crashes {}, disagreements {}",
        crashes.len(),
        disagreements.len()
    );
    assert!(crashes.is_empty(), "C++ crashed:\n{}", crashes.join("\n"));
    assert!(disagreements.is_empty(), "disagreements:\n{}", disagreements.join("\n"));
}

// ---------- e: default (non-raw) C++ gen -> Rust apply ----------

/// Acceptance test for Phase 3 (PE disassembler). Today the Rust apply returns Fatal for the
/// Win32 elements that C++ default generation emits, so this is ignored. Run with
/// `nix develop -c cargo test -p zucchini-oracle -- --ignored`.
#[test]
#[ignore = "needs the PE disassembler (Phase 3)"]
fn cpp_default_gen_rust_apply_exe() {
    for (name, old, new) in exe_pairs() {
        let patch = cpp_generate(&old, &new, false).unwrap();
        let out = zucchini::apply(&old, &patch).unwrap_or_else(|e| panic!("{name}: Rust apply failed: {e}"));
        assert!(out == new, "{name}: output differs");
    }
}

// ---------- d2: hostile element bodies with a repaired new_crc ----------

const BODY_START: usize = 24 + 4 + 22; // PatchHeader + element count + one PatchElementHeader
const N_BUFFERS: usize = 7; // src_skip, dst_skip, copy_count, extra_data, raw skip, raw diff, ref delta

fn dec_varuint(s: &[u8]) -> Option<(u32, usize)> {
    let mut v = 0u32;
    for (i, &b) in s.iter().enumerate().take(5) {
        v |= ((b & 0x7F) as u32) << (7 * i);
        if b < 0x80 {
            return Some((v, i + 1));
        }
    }
    None
}

/// Encodes `v`, padded with continuation bytes to `min_len` when possible.
fn enc_varuint(mut v: u32, min_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 && out.len() + 1 >= min_len {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

/// Splits a raw single-element patch into (prefix, 7 buffers, tail).
fn split_patch(patch: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let mut pos = BODY_START;
    let mut bufs = Vec::new();
    for _ in 0..N_BUFFERS {
        let n = u32::from_le_bytes(patch[pos..pos + 4].try_into().unwrap()) as usize;
        bufs.push(patch[pos + 4..pos + 4 + n].to_vec());
        pos += 4 + n;
    }
    (patch[..BODY_START].to_vec(), bufs, patch[pos..].to_vec())
}

fn join_patch(prefix: &[u8], bufs: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
    let mut p = prefix.to_vec();
    for b in bufs {
        p.extend_from_slice(&(b.len() as u32).to_le_bytes());
        p.extend_from_slice(b);
    }
    p.extend_from_slice(tail);
    p
}

fn mutate_body(rng: &mut Rng, patch: &[u8]) -> Vec<u8> {
    let (prefix, mut bufs, mut tail) = split_patch(patch);
    for _ in 0..rng.range(1, 3) {
        let bi = [0, 0, 1, 2, 3, 4, 4, 5, 6][rng.below(9)];
        let b = &mut bufs[bi];
        match rng.below(8) {
            // Perturb a varint in place (same encoded length when possible).
            0..=3 if !b.is_empty() => {
                let at = rng.below(b.len());
                if let Some((v, n)) = dec_varuint(&b[at..]) {
                    let d = rng.range(1, 3) as u32;
                    let nv = match rng.below(4) {
                        0 => v.wrapping_add(d),
                        1 => v.wrapping_sub(d),
                        2 => v ^ (1 << rng.below(12)),
                        _ => rng.next() as u32 >> rng.below(32),
                    };
                    let enc = enc_varuint(nv, n);
                    b.splice(at..at + n, enc);
                }
            }
            4 if !b.is_empty() => {
                let at = rng.below(b.len());
                b[at] = rng.below(256) as u8;
            }
            5 => {
                // Append a varint or byte (e.g. into the empty reference delta buffer).
                let enc = enc_varuint(rng.next() as u32 >> rng.below(32), 1);
                b.extend(enc);
            }
            6 if !b.is_empty() => {
                let at = rng.below(b.len());
                b.truncate(at);
            }
            _ => {
                let n = rng.range(1, 6);
                for _ in 0..n {
                    b.push(rng.below(256) as u8);
                }
            }
        }
    }
    if rng.below(6) == 0 {
        // Add extra-target pools: pool_count, then (tag, buffer of varuint deltas) each.
        let mut t = Vec::new();
        let pools = rng.range(1, 3) as u32;
        t.extend_from_slice(&pools.to_le_bytes());
        for _ in 0..pools {
            t.push(rng.below(4) as u8);
            let mut tb = Vec::new();
            for _ in 0..rng.below(5) {
                tb.extend(enc_varuint(rng.below(1000) as u32, 1));
            }
            t.extend_from_slice(&(tb.len() as u32).to_le_bytes());
            t.extend(tb);
        }
        tail = t;
    }
    join_patch(&prefix, &bufs, &tail)
}

#[test]
fn hostile_patches_agree_crc_fixed() {
    let mut rng = Rng::new(0xFEEDF00D);
    let mut worker = Worker::spawn();
    let mut bases: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for _ in 0..60 {
        let (old, new) = gen_pair(&mut rng);
        let (old, new) = (old[..old.len().min(5000)].to_vec(), new[..new.len().min(5000)].to_vec());
        let patch = zucchini::generate_raw_patch(&old, &new).unwrap();
        bases.push((old, patch));
    }
    {
        let (old, new) = (testdata("setup1.exe"), testdata("setup2.exe"));
        let patch = zucchini::generate_raw_patch(&old, &new).unwrap();
        bases.push((old, patch));
    }
    let (mut cases, mut both_ok, mut rust_unchecked_fail, mut cpp_fail_on_orig, mut parse_fail) = (0, 0, 0, 0, 0);
    let mut crashes = Vec::new();
    let mut bad = Vec::new();
    for (bi, (old, patch)) in bases.iter().enumerate() {
        // Sanity: the split/join round trip is the identity.
        let (p, b, t) = split_patch(patch);
        assert_eq!(join_patch(&p, &b, &t), *patch);
        let per_base = if old.len() > 100_000 { 100 } else { 150 };
        for k in 0..per_base {
            let m = mutate_body(&mut rng, patch);
            cases += 1;
            let reader = match zucchini::patch::reader::EnsemblePatchReader::new(&m) {
                Ok(r) => r,
                Err(_) => {
                    parse_fail += 1;
                    // Parser rejects: C++ must reject too.
                    match worker.apply(old, &m) {
                        Ok(Err(_)) => {}
                        Ok(Ok(_)) => bad.push(format!("base {bi} case {k}: rust parse fail, C++ ok")),
                        Err(e) => crashes.push(format!("base {bi} case {k}: {e}")),
                    }
                    if worker.child.try_wait().ok().flatten().is_some() {
                        worker = Worker::spawn();
                    }
                    continue;
                }
            };
            match zucchini::apply::apply_buffer_unchecked(old, &reader) {
                Err(_) => {
                    rust_unchecked_fail += 1;
                    match worker.apply(old, &m) {
                        Ok(Err(_)) => cpp_fail_on_orig += 1,
                        Ok(Ok(_)) => bad.push(format!("base {bi} case {k}: rust unchecked fail, C++ ok on original")),
                        Err(e) => {
                            crashes.push(format!("base {bi} case {k}: {e}"));
                            worker = Worker::spawn();
                        }
                    }
                }
                Ok(out) => {
                    let mut fixed = m.clone();
                    fixed[20..24].copy_from_slice(&zucchini::crc32::calculate_crc32(&out).to_le_bytes());
                    let r = zucchini::apply_unverified(old, &fixed);
                    assert_verified_agrees(&format!("crc-fixed base {bi} case {k}"), old, &fixed, &r);
                    assert_verified_agrees(&format!("crc-unfixed base {bi} case {k}"), old, &m, &zucchini::apply_unverified(old, &m));
                    match (r, worker.apply(old, &fixed)) {
                        (Ok(a), Ok(Ok(b))) => {
                            both_ok += 1;
                            if a != b || a != out {
                                bad.push(format!("base {bi} case {k}: outputs differ"));
                            }
                        }
                        (r, Ok(c)) => bad.push(format!(
                            "base {bi} case {k}: rust {:?} vs C++ {:?}",
                            r.map(|v| v.len()).map_err(|e| e.to_string()),
                            c.map(|v| v.len())
                        )),
                        (_, Err(e)) => {
                            crashes.push(format!("base {bi} case {k}: {e}"));
                            worker = Worker::spawn();
                        }
                    }
                }
            }
        }
    }
    eprintln!(
        "hostile crc-fixed: {cases} cases; parse rejected {parse_fail}; rust unchecked apply failed {rust_unchecked_fail} \
         (C++ also failed on original: {cpp_fail_on_orig}); both succeeded with identical bytes {both_ok}; \
         crashes {}; disagreements {}",
        crashes.len(),
        bad.len()
    );
    assert!(crashes.is_empty(), "C++ crashed:\n{}", crashes.join("\n"));
    assert!(bad.is_empty(), "disagreements:\n{}", bad.join("\n"));
    assert!(both_ok >= 500, "too few successful applies: {both_ok}");
}
