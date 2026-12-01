//! Command-line front end (mirrors `main_utils.cc` and `zucchini_commands.cc`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zucchini::crc32::calculate_crc32;
use zucchini::patch::reader::EnsemblePatchReader;
use zucchini::{Error, Status};

struct Command {
    name: &'static str,
    usage: &'static str,
    num_args: usize,
}

const COMMANDS: &[Command] = &[
    Command {
        name: "gen",
        usage: "-gen <old_file> <new_file> <patch_file> [-raw] [-keep]",
        num_args: 3,
    },
    Command {
        name: "apply",
        usage: "-apply <old_file> <patch_file> <new_file> [-keep]",
        num_args: 3,
    },
    Command {
        name: "verify",
        usage: "-verify <patch_file>",
        num_args: 1,
    },
    Command {
        name: "crc32",
        usage: "-crc32 <file>",
        num_args: 1,
    },
];

fn print_usage() {
    eprintln!("Version: 2.0");
    eprintln!("Usage:");
    for c in COMMANDS {
        eprintln!("  zucchini {}", c.usage);
    }
}

fn fail(status: Status, msg: &str) -> ExitCode {
    eprintln!("Error: {:?} ({}): {}", status, status.code(), msg);
    ExitCode::from(status.code())
}

fn fail_err(e: Error) -> ExitCode {
    fail(e.status, e.reason)
}

fn read_file(path: &Path) -> Result<Vec<u8>, ExitCode> {
    fs::read(path).map_err(|e| {
        fail(
            Status::FileReadError,
            &format!("cannot read {}: {}", path.display(), e),
        )
    })
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), ExitCode> {
    fs::write(path, data).map_err(|e| {
        // Do not leave a partial output file behind.
        let _ = fs::remove_file(path);
        fail(
            Status::FileWriteError,
            &format!("cannot write {}: {}", path.display(), e),
        )
    })
}

fn run() -> ExitCode {
    let mut switches: Vec<(String, Option<String>)> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.to_str() {
            Some(s) if s.len() > 1 && s.starts_with('-') => {
                let body = s.strip_prefix("--").unwrap_or(&s[1..]);
                match body.split_once('=') {
                    Some((k, v)) => switches.push((k.to_string(), Some(v.to_string()))),
                    None => switches.push((body.to_string(), None)),
                }
            }
            _ => paths.push(PathBuf::from(arg)),
        }
    }
    let has = |name: &str| switches.iter().any(|(k, _)| k == name);

    let matching: Vec<&Command> = COMMANDS.iter().filter(|c| has(c.name)).collect();
    if matching.len() != 1 {
        let names: Vec<String> = COMMANDS.iter().map(|c| format!("-{}", c.name)).collect();
        eprintln!("Must have exactly one of:");
        eprintln!("  [{}]", names.join(", "));
        print_usage();
        return ExitCode::from(Status::InvalidParam.code());
    }
    let cmd = matching[0];
    if paths.len() != cmd.num_args {
        eprintln!("{}", cmd.usage);
        print_usage();
        return ExitCode::from(Status::InvalidParam.code());
    }
    if has("impose") {
        return fail(Status::InvalidParam, "-impose is not supported yet");
    }
    if has("start-scan-at") {
        return fail(Status::InvalidParam, "-start-scan-at is not supported yet");
    }
    // `-keep` is accepted and ignored: output files are never deleted on success,
    // and on failure no partial output is ever written.

    match cmd.name {
        "gen" => {
            let old = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            let new = match read_file(&paths[1]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            // Without -raw, PE executables are patched with disassembly.
            let result = if has("raw") {
                zucchini::generate_raw_patch(&old, &new)
            } else {
                zucchini::generate_patch(&old, &new)
            };
            let patch = match result {
                Ok(p) => p,
                Err(e) => return fail_err(e),
            };
            if let Err(c) = write_file(&paths[2], &patch) {
                return c;
            }
            ExitCode::SUCCESS
        }
        "apply" => {
            let old = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            let patch = match read_file(&paths[1]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            let new = match zucchini::apply(&old, &patch) {
                Ok(n) => n,
                Err(e) => return fail_err(e),
            };
            if let Err(c) = write_file(&paths[2], &new) {
                return c;
            }
            ExitCode::SUCCESS
        }
        "verify" => {
            let patch = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            match EnsemblePatchReader::new(&patch) {
                Ok(_) => {
                    println!("OK");
                    ExitCode::SUCCESS
                }
                Err(e) => fail_err(e),
            }
        }
        "crc32" => {
            let data = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            println!("CRC32: {:08x}", calculate_crc32(&data));
            ExitCode::SUCCESS
        }
        _ => unreachable!(),
    }
}

fn main() -> ExitCode {
    run()
}
