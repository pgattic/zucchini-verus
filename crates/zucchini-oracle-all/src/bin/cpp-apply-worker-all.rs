//! Isolated C++ apply worker. Reads requests on stdin and answers on stdout so that a C++ abort
//! (which the C API does not turn into an error) only kills this process, not the test.
//!
//! Request:  u32 old_len, old, u32 patch_len, patch  (little endian)
//! Response: i32 result, u32 len, data

use std::io::{Read, Write};

fn read_u32(r: &mut impl Read) -> Option<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_blob(r: &mut impl Read) -> Option<Vec<u8>> {
    let n = read_u32(r)? as usize;
    let mut v = vec![0u8; n];
    r.read_exact(&mut v).ok()?;
    Some(v)
}

fn main() {
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    while let (Some(old), Some(patch)) = (read_blob(&mut stdin), read_blob(&mut stdin)) {
        let (rc, data) = match zucchini_oracle_all::cpp_apply_limited(&old, &patch, 1 << 28) {
            Ok(d) => (0i32, d),
            Err(rc) => (rc, Vec::new()),
        };
        let mut msg = Vec::with_capacity(8 + data.len());
        msg.extend_from_slice(&rc.to_le_bytes());
        msg.extend_from_slice(&(data.len() as u32).to_le_bytes());
        msg.extend_from_slice(&data);
        if stdout.write_all(&msg).and_then(|_| stdout.flush()).is_err() {
            break;
        }
    }
}
