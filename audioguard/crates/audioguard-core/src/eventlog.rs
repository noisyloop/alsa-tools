// SPDX-License-Identifier: GPL-2.0-or-later
//! Local security event log: JSON Lines in the state directory (mode 0600).
//! Only metadata is stored (what changed, which PID/process, when). Never
//! audio, never anything sent anywhere.
use crate::paths;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Notice,
    Warning,
    Alert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub ts: u64,
    pub severity: Severity,
    pub kind: String,
    pub message: String,
}

pub fn log_path() -> PathBuf {
    paths::state_dir().join("events.jsonl")
}

pub fn append_to(path: &Path, ev: &Event) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    if std::fs::metadata(path).map(|m| m.len() > MAX_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(path, path.with_extension("jsonl.1"));
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let line = serde_json::to_string(ev).map_err(std::io::Error::other)?;
    writeln!(f, "{line}")
}

pub fn record(severity: Severity, kind: &str, message: impl Into<String>) -> std::io::Result<()> {
    let ev = Event { ts: crate::util::now_unix(), severity, kind: kind.into(), message: message.into() };
    append_to(&log_path(), &ev)
}

pub fn read_from(path: &Path) -> Vec<Event> {
    std::fs::read_to_string(path)
        .map(|t| t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect())
        .unwrap_or_default()
}

pub fn read() -> Vec<Event> {
    read_from(&log_path())
}

/// Format a UNIX timestamp as `YYYY-MM-DD HH:MM:SS UTC` without a date library.
pub fn fmt_ts(ts: u64) -> String {
    let days = (ts / 86400) as i64;
    let secs = ts % 86400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", secs / 3600, (secs / 60) % 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let dir = std::env::temp_dir().join(format!("ag-evlog-{}", std::process::id()));
        let p = dir.join("events.jsonl");
        append_to(&p, &Event { ts: 1, severity: Severity::Alert, kind: "x".into(), message: "m".into() }).unwrap();
        append_to(&p, &Event { ts: 2, severity: Severity::Info, kind: "y".into(), message: "n".into() }).unwrap();
        let v = read_from(&p);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].severity, Severity::Alert);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn ts() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(fmt_ts(1_700_000_000), "2023-11-14 22:13:20 UTC");
    }
}
