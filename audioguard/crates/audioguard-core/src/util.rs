// SPDX-License-Identifier: GPL-2.0-or-later
use std::path::Path;

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Read a small text file and trim trailing whitespace.
pub fn read_trim(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim_end().to_string())
}

/// Parse `0x1234` / `1234` (hex) into u32.
pub fn parse_hex(s: &str) -> Option<u32> {
    let s = s.trim().trim_end_matches(':').trim_end_matches(',');
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u32::from_str_radix(s, 16).ok()
}

/// Sorted list of directory entry names (empty on error).
pub fn list_dir(p: &Path) -> Vec<String> {
    let mut v: Vec<String> = match std::fs::read_dir(p) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hex() {
        assert_eq!(parse_hex("0x14"), Some(0x14));
        assert_eq!(parse_hex("0x40:"), Some(0x40));
        assert_eq!(parse_hex("10ec0892"), Some(0x10ec0892));
        assert_eq!(parse_hex("zz"), None);
    }
}
