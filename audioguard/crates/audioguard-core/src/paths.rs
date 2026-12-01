// SPDX-License-Identifier: GPL-2.0-or-later
//! Filesystem roots and local storage locations.
use std::path::{Path, PathBuf};

/// The root of the system being inspected. `/` for the live host; a fixture
/// directory in tests (containing `proc/`, `sys/`, `dev/`).
#[derive(Debug, Clone)]
pub struct SysRoot(PathBuf);

impl SysRoot {
    pub fn host() -> Self {
        SysRoot(PathBuf::from("/"))
    }
    pub fn new(p: impl Into<PathBuf>) -> Self {
        SysRoot(p.into())
    }
    pub fn is_host(&self) -> bool {
        self.0 == Path::new("/")
    }
    /// Resolve an absolute system path (e.g. `/proc/asound/cards`) under this root.
    pub fn path(&self, abs: &str) -> PathBuf {
        self.0.join(abs.trim_start_matches('/'))
    }
    /// Turn a path below this root back into the system path it represents.
    pub fn system_path(&self, p: &Path) -> String {
        match p.strip_prefix(&self.0) {
            Ok(rel) => format!("/{}", rel.display()),
            Err(_) => p.display().to_string(),
        }
    }
    pub fn display(&self) -> String {
        self.0.display().to_string()
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from)
}

/// `$AUDIOGUARD_STATE_DIR`, else `$XDG_STATE_HOME/audioguard`, else
/// `~/.local/state/audioguard`. Holds the event log, baseline and manifest.
pub fn state_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("AUDIOGUARD_STATE_DIR").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::var_os("XDG_STATE_HOME").filter(|p| !p.is_empty()) {
        return PathBuf::from(p).join("audioguard");
    }
    home()
        .map(|h| h.join(".local/state/audioguard"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/audioguard"))
}

/// `$XDG_CONFIG_HOME` or `~/.config` (where WirePlumber reads user config).
pub fn config_home() -> PathBuf {
    if let Some(p) = std::env::var_os("XDG_CONFIG_HOME").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    home().map(|h| h.join(".config")).unwrap_or_else(|| PathBuf::from("/nonexistent"))
}

/// Create the state directory with mode 0700.
pub fn ensure_state_dir() -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let d = state_dir();
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&d)?;
    Ok(d)
}
