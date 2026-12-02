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
    let v = zucchini_verified::apply::apply_verified::<zucchini::disasm::Disassembler>(old, patch);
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
        let v = zucchini_verified::apply::apply_verified::<zucchini::disasm::Disassembler>(&old, &patch);
        assert!(v.as_ref() == Ok(&new), "{name}: verified apply differs from new / C++");
    }
}

#[test]
fn cpp_gen_rust_apply() {
    for (name, old, new) in all_pairs(N_RANDOM) {
        let patch = cpp_generate(&old, &new, true).unwrap_or_else(|rc| panic!("{name}: C++ gen failed {rc}"));
        let out = zucchini::apply(&old, &patch).unwrap_or_else(|e| panic!("{name}: Rust apply failed: {e}"));
        assert!(out == new, "{name}: Rust apply output differs from new");
        let v = zucchini_verified::apply::apply_verified::<zucchini::disasm::Disassembler>(&old, &patch);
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

/// Acceptance test for Phase 3 (PE disassembler): Rust applies C++ default (non-raw) patches.
#[test]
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

/// Same-size mutations of the (mostly code) body of a PE image, to exercise more rel32/abs32 paths.
fn mutate_pe_variants(rng: &mut Rng, new: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let (lo, hi) = (0x400.min(new.len() / 2), new.len() * 7 / 10);
    let mut out = Vec::new();
    // (a) random byte flips.
    let mut a = new.to_vec();
    for _ in 0..300 {
        let at = rng.range(lo, hi - 1);
        a[at] ^= 1 << rng.below(8);
    }
    out.push(("flips", a));
    // (b) injected call/jmp/jcc/rip-relative opcodes with random displacements.
    let mut b = new.to_vec();
    for _ in 0..150 {
        let at = rng.range(lo, hi - 8);
        let disp = (rng.below(0x40000) as u32).wrapping_sub(0x20000).to_le_bytes();
        let (op, n): ([u8; 2], usize) = match rng.below(5) {
            0 => ([0xE8, 0], 1),
            1 => ([0xE9, 0], 1),
            2 => ([0x0F, 0x80 + rng.below(16) as u8], 2),
            3 => ([0xFF, 0x15], 2),
            _ => ([0x8B, 0x05], 2),
        };
        b[at..at + n].copy_from_slice(&op[..n]);
        b[at + n..at + n + 4].copy_from_slice(&disp);
    }
    out.push(("inject-rel32", b));
    // (c) block moves within the body (same size).
    let mut c = new.to_vec();
    for _ in 0..6 {
        let n = rng.range(16, 2048);
        let (s, d) = (rng.range(lo, hi - n), rng.range(lo, hi - n));
        let blk = c[s..s + n].to_vec();
        c[d..d + n].copy_from_slice(&blk);
    }
    out.push(("block-moves", c));
    out
}

/// C++ default (non-raw) patches for mutated PE pairs: Rust apply must reproduce `new` exactly.
#[test]
fn cpp_default_gen_rust_apply_exe_mutants() {
    let mut rng = Rng::new(0xE8E8_E9E9);
    let mut checked = 0;
    for (name, old, new) in exe_pairs() {
        for (kind, mutated) in mutate_pe_variants(&mut rng, &new) {
            for (a, b, label) in [(&old, &mutated, "old->mut"), (&mutated, &new, "mut->new")] {
                let patch = cpp_generate(a, b, false).unwrap();
                let out = zucchini::apply(a, &patch)
                    .unwrap_or_else(|e| panic!("{name}/{kind}/{label}: Rust apply failed: {e}"));
                assert!(out == *b, "{name}/{kind}/{label}: output differs");
                assert_eq!(out, cpp_apply(a, &patch).unwrap(), "{name}/{kind}/{label}: differs from C++ apply");
                checked += 1;
            }
        }
    }
    eprintln!("exe mutants: {checked} patches applied identically");
}

/// Random corruptions of C++ default PE patches (new_crc repaired so the reference code paths run):
/// Rust must never panic and must agree with C++ on success/failure and output bytes.
#[test]
fn hostile_pe_patches_agree() {
    let mut rng = Rng::new(0x0009_EBAD_0001);
    let mut worker = Worker::spawn();
    let mut bases = Vec::new();
    for (name, old, new) in exe_pairs().into_iter().take(3) {
        let patch = cpp_generate(&old, &new, false).unwrap();
        bases.push((name, old, patch));
    }
    let (mut cases, mut both_ok, mut both_err, mut cpp_crash_rust_err) = (0, 0, 0, 0);
    let mut bad = Vec::new();
    for (name, old, patch) in &bases {
        for k in 0..120 {
            let mut m = patch.clone();
            // Favor the tail (reference deltas / extra targets) and the middle (equivalences).
            for _ in 0..rng.range(1, 3) {
                let at = if rng.below(2) == 0 { m.len() - 1 - rng.below(m.len().min(4000)) } else { rng.below(m.len()) };
                match rng.below(3) {
                    0 => m[at] ^= 1 << rng.below(8),
                    1 => m[at] = rng.below(256) as u8,
                    _ => m[at] = m[at].wrapping_add(1),
                }
            }
            cases += 1;
            let Ok(reader) = zucchini::patch::reader::EnsemblePatchReader::new(&m) else { continue };
            let rust = match zucchini::apply::apply_buffer_unchecked(old, &reader) {
                Ok(out) => {
                    m[20..24].copy_from_slice(&zucchini::crc32::calculate_crc32(&out).to_le_bytes());
                    zucchini::apply_unverified(old, &m)
                }
                Err(e) => Err(e),
            };
            let cpp = worker.apply(old, &m);
            let label = format!("{name} case {k}");
            match (&rust, cpp) {
                (Ok(a), Ok(Ok(b))) => {
                    both_ok += 1;
                    if *a != b {
                        bad.push(format!("{label}: outputs differ"));
                    }
                }
                (Err(_), Ok(Err(_))) => both_err += 1,
                (Err(_), Err(_)) => {
                    cpp_crash_rust_err += 1;
                    worker = Worker::spawn();
                }
                (r, c) => {
                    bad.push(format!("{label}: rust ok={} vs C++ {:?}", r.is_ok(), c.map(|x| x.map(|v| v.len()))));
                    worker = Worker::spawn();
                }
            }
        }
    }
    eprintln!("hostile PE: {cases} cases; both ok {both_ok}; both err {both_err}; C++ crashed/Rust err {cpp_crash_rust_err}");
    assert!(bad.is_empty(), "disagreements:\n{}", bad.join("\n"));
}

// ---------- Phase 3c: default (non-raw) generation, Rust vs C++ ----------

/// Outcome of comparing Rust and C++ default gen for one pair.
struct DefaultGenResult {
    identical: bool,
    rust_ms: u128,
    cpp_ms: u128,
}

/// Rust default gen vs C++ default gen: byte identity (reported, not asserted here), C++ applies
/// the Rust patch to exactly `new`, Rust apply of it too, and the safety net never fires.
fn check_default_gen(name: &str, old: &[u8], new: &[u8]) -> DefaultGenResult {
    let t = std::time::Instant::now();
    let rust = zucchini::generate_patch_unchecked(old, new).unwrap_or_else(|e| panic!("{name}: rust gen failed: {e}"));
    let rust_ms = t.elapsed().as_millis();
    let t = std::time::Instant::now();
    let cpp = cpp_generate(old, new, false).unwrap_or_else(|rc| panic!("{name}: C++ gen failed {rc}"));
    let cpp_ms = t.elapsed().as_millis();

    let out = cpp_apply(old, &rust).unwrap_or_else(|rc| panic!("{name}: C++ apply of Rust patch failed {rc}"));
    assert!(out == new, "{name}: C++ apply of Rust patch differs from new");
    let out = zucchini::apply(old, &rust).unwrap_or_else(|e| panic!("{name}: Rust apply of Rust patch failed: {e}"));
    assert!(out == new, "{name}: Rust apply of Rust patch differs from new");
    let checked = zucchini::generate_patch(old, new).unwrap();
    assert!(checked == rust, "{name}: safety net fired (generate_patch != generate_patch_unchecked)");
    DefaultGenResult { identical: rust == cpp, rust_ms, cpp_ms }
}

fn composite_inputs() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut rng = Rng::new(0x000C_0490_517E);
    let s1 = testdata("setup1.exe");
    let s2 = testdata("setup2.exe");
    let c1 = testdata("chrome64_1.exe");
    let c2 = testdata("chrome64_2.exe");
    let rand = |rng: &mut Rng, n: usize| (0..n).map(|_| rng.below(256) as u8).collect::<Vec<u8>>();
    let cat = |parts: &[&[u8]]| parts.concat();
    let mut v = Vec::new();
    for k in 0..3 {
        let (p1, q1) = (rand(&mut rng, 1000 + k * 4000), rand(&mut rng, 3000));
        let (p2, q2) = (rand(&mut rng, 2000 + k * 777), rand(&mut rng, 100 + k * 5000));
        v.push((format!("rand+setup+rand#{k}"), cat(&[&p1, &s1, &q1]), cat(&[&p2, &s2, &q2])));
        v.push((format!("rand+setup+rand#{k} rev"), cat(&[&p2, &s2, &q2]), cat(&[&p1, &s1, &q1])));
    }
    v.push(("setup1+setup1 -> setup2+setup2".into(), cat(&[&s1, &s1]), cat(&[&s2, &s2])));
    v.push(("setup1+setup2 -> setup2+setup1".into(), cat(&[&s1, &s2]), cat(&[&s2, &s1])));
    v.push(("setup1+setup2 -> setup2".into(), cat(&[&s1, &s2]), s2.clone()));
    v.push(("setup1 -> setup1+setup2".into(), s1.clone(), cat(&[&s1, &s2])));
    let pad = rand(&mut rng, 5000);
    v.push(("setup+chrome -> setup'+chrome'".into(), cat(&[&s1, &pad, &c1]), cat(&[&s2, &pad, &c2])));
    v.push(("chrome+setup -> chrome'+setup'".into(), cat(&[&c1, &s1]), cat(&[&c2, &s2])));
    v.push(("exe -> random".into(), s1.clone(), rand(&mut rng, 50_000)));
    v.push(("random -> exe".into(), rand(&mut rng, 50_000), s2.clone()));
    v.push(("exe -> exe+trailing".into(), s1.clone(), cat(&[&s1, &rand(&mut rng, 777)])));
    v.push(("truncated exe -> exe".into(), s1[..s1.len() / 2].to_vec(), s2.clone()));
    v
}

fn run_default_gen_cases(cases: Vec<(String, Vec<u8>, Vec<u8>)>) {
    let (mut n_ident, mut bad) = (0, Vec::new());
    for (name, old, new) in &cases {
        let r = check_default_gen(name, old, new);
        eprintln!("{name}: identical={} rust={}ms cpp={}ms", r.identical, r.rust_ms, r.cpp_ms);
        if r.identical {
            n_ident += 1;
        } else {
            bad.push(name.clone());
        }
    }
    eprintln!("default gen byte-identical: {n_ident}/{}", cases.len());
    assert!(bad.is_empty(), "not byte-identical: {bad:?}");
}

#[test]
fn default_gen_exe_pairs_byte_identical() {
    run_default_gen_cases(exe_pairs().into_iter().map(|(n, a, b)| (n.to_string(), a, b)).collect());
}

#[test]
fn default_gen_exe_mutants_byte_identical() {
    let mut rng = Rng::new(0xE8E8_E9E9);
    let mut cases = Vec::new();
    for (name, old, new) in exe_pairs() {
        for (kind, mutated) in mutate_pe_variants(&mut rng, &new) {
            cases.push((format!("{name}/{kind}/old->mut"), old.clone(), mutated.clone()));
            cases.push((format!("{name}/{kind}/mut->new"), mutated, new.clone()));
        }
    }
    run_default_gen_cases(cases);
}

#[test]
fn default_gen_composites_byte_identical() {
    run_default_gen_cases(composite_inputs());
}

#[test]
fn default_gen_random_pairs() {
    // No PE inside: must equal the C++ default (== raw) patch.
    run_default_gen_cases(all_pairs(40).into_iter().filter(|(n, _, _)| n.starts_with("random")).collect());
}

