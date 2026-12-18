//! The SD card files the device reads, served from the crate's `data/` directory on the host.

use std::ffi::CStr;
use std::path::Path;

/// Reads `0:/<name>` from `data/<name>`, if it holds at most `max_len` bytes.
pub fn read(path: &CStr, max_len: usize) -> Option<Vec<u8>> {
    let name = path.to_str().ok()?.strip_prefix("0:/")?;
    let bytes = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join(name),
    )
    .ok()?;
    (bytes.len() <= max_len).then_some(bytes)
}
