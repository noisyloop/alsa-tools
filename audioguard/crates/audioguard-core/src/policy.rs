// SPDX-License-Identifier: GPL-2.0-or-later
//! Enforcement policies and their reversible installation.
//!
//! Two layers, both strictly opt-in:
//!
//! 1. **Playback-only mode (user level, no root).** WirePlumber
//!    configuration that disables every ALSA capture node
//!    (`alsa_input.*`) and restricts Bluetooth to playback-only roles. This
//!    hides microphones from every PipeWire/PulseAudio/JACK-on-PipeWire
//!    application. It does *not* stop a program that opens ALSA devices
//!    directly; layer 2 does.
//! 2. **Capture lockdown (system level, root, via `audioguard-priv`).** A
//!    udev rule that makes `/dev/snd/pcm*c` nodes `root:root 0600` and
//!    removes the `uaccess` tag so logind does not grant the desktop user an
//!    ACL. The kernel's file permission check then refuses every
//!    unprivileged open of a capture node. Optionally the same for HDA
//!    hwdep nodes (`/dev/snd/hwC*D*`), which accept raw codec verbs and can
//!    be used to retask jacks at runtime.
//!
//! The rule texts are compile-time constants: the privileged helper takes
//! no file content or path from its caller.
use crate::paths;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const UDEV_RULES_DIR: &str = "/etc/udev/rules.d";
pub const CAPTURE_RULE_FILE: &str = "71-audioguard-capture-lock.rules";
pub const CODEC_RULE_FILE: &str = "71-audioguard-codec-lock.rules";

pub const CAPTURE_RULE: &str = "\
# AudioGuard capture lockdown (generated; do not edit).
# ALSA capture PCM nodes become root-only, and the uaccess tag that makes
# systemd-logind grant the active desktop user an ACL is removed.
# Playback nodes (pcmC*D*p) are not affected.
# Numbered 71 so it runs after 70-uaccess.rules and before 73-seat-late.rules.
# Undo with: sudo audioguard-priv unlock-capture
SUBSYSTEM==\"sound\", KERNEL==\"pcmC[0-9]*D[0-9]*c\", OWNER=\"root\", GROUP=\"root\", MODE=\"0600\", TAG-=\"uaccess\"
";

pub const CODEC_RULE: &str = "\
# AudioGuard codec-verb lockdown (generated; do not edit).
# ALSA hwdep nodes accept raw hardware commands (e.g. HDA verbs via hda-verb),
# which can reconfigure jacks at runtime. They become root-only. (The HDA
# driver already requires CAP_SYS_RAWIO to open its hwdep node; this adds a
# file-permission layer and covers other drivers' hwdep nodes.)
# Note: this also affects non-HDA hwdep nodes and tools such as hdajackretask
# and hda-verb, which then need root.
# Undo with: sudo audioguard-priv unlock-codec
SUBSYSTEM==\"sound\", KERNEL==\"hwC[0-9]*D[0-9]*\", OWNER=\"root\", GROUP=\"root\", MODE=\"0600\", TAG-=\"uaccess\"
";

/// WirePlumber >= 0.5 (SPA-JSON fragment in wireplumber.conf.d).
pub const WP05_FILE: &str = "wireplumber/wireplumber.conf.d/51-audioguard-playback-only.conf";
pub const WP05_CONF: &str = "\
# AudioGuard playback-only mode (generated; remove with `audioguard restore`).
# Disables every ALSA capture node and limits Bluetooth to roles in which
# this computer only sends audio (no headset microphone profiles).
monitor.alsa.rules = [
  {
    matches = [ { node.name = \"~alsa_input.*\" } ]
    actions = { update-props = { node.disabled = true } }
  }
]
monitor.bluez.properties = {
  bluez5.roles = [ a2dp_source bap_source ]
}
";

/// WirePlumber 0.4 (Lua). Loaded after 50-alsa-config.lua / 50-bluez-config.lua.
pub const WP04_ALSA_FILE: &str = "wireplumber/main.lua.d/51-audioguard-playback-only.lua";
pub const WP04_ALSA_LUA: &str = "\
-- AudioGuard playback-only mode (generated; remove with `audioguard restore`).
table.insert(alsa_monitor.rules, {
  matches = { { { \"node.name\", \"matches\", \"alsa_input.*\" } } },
  apply_properties = { [\"node.disabled\"] = true },
})
";
pub const WP04_BLUEZ_FILE: &str = "wireplumber/bluetooth.lua.d/51-audioguard-playback-only.lua";
pub const WP04_BLUEZ_LUA: &str = "\
-- AudioGuard playback-only mode (generated; remove with `audioguard restore`).
bluez_monitor.properties[\"bluez5.roles\"] = \"[ a2dp_source bap_source ]\"
";

pub fn user_policy_files() -> Vec<(&'static str, &'static str)> {
    vec![(WP05_FILE, WP05_CONF), (WP04_ALSA_FILE, WP04_ALSA_LUA), (WP04_BLUEZ_FILE, WP04_BLUEZ_LUA)]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: PathBuf,
    pub content: String,
    /// A pre-existing file we moved aside, restored on undo.
    pub backup: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub applied_at: u64,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileState {
    Absent,
    /// Installed and unchanged since AudioGuard wrote it.
    Installed,
    /// Present but its content differs from what AudioGuard writes.
    Modified,
}

pub fn file_state(path: &Path, expected: &str) -> FileState {
    match std::fs::read_to_string(path) {
        Ok(c) if c == expected => FileState::Installed,
        Ok(_) => FileState::Modified,
        Err(_) => FileState::Absent,
    }
}

fn manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join("user-policy-manifest.json")
}

pub fn load_manifest(state_dir: &Path) -> Option<Manifest> {
    serde_json::from_str(&std::fs::read_to_string(manifest_path(state_dir)).ok()?).ok()
}

fn write_private(path: &Path, content: &str, mode: u32) -> std::io::Result<()> {
    let tmp = path.with_extension("audioguard-tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Status of the user-level playback-only policy.
pub fn user_policy_status(config_home: &Path) -> Vec<(PathBuf, FileState)> {
    user_policy_files()
        .into_iter()
        .map(|(rel, content)| {
            let p = config_home.join(rel);
            let st = file_state(&p, content);
            (p, st)
        })
        .collect()
}

pub fn user_policy_active(config_home: &Path) -> bool {
    user_policy_status(config_home).iter().any(|(_, s)| *s == FileState::Installed)
}

/// Install the playback-only WirePlumber policy. Returns human-readable actions.
pub fn apply_user_policy(config_home: &Path, state_dir: &Path) -> Result<Vec<String>, String> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(state_dir).map_err(|e| e.to_string())?;
    let mut manifest = load_manifest(state_dir).unwrap_or_default();
    let mut actions = Vec::new();
    for (rel, content) in user_policy_files() {
        let p = config_home.join(rel);
        if file_state(&p, content) == FileState::Installed {
            actions.push(format!("already installed: {}", p.display()));
            continue;
        }
        let dir = p.parent().ok_or("bad path")?;
        std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut backup = None;
        if std::fs::symlink_metadata(&p).is_ok() {
            let b = state_dir.join("backups").join(rel.replace('/', "__"));
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(b.parent().unwrap()).map_err(|e| e.to_string())?;
            std::fs::rename(&p, &b).map_err(|e| format!("backing up {}: {e}", p.display()))?;
            actions.push(format!("backed up existing {} -> {}", p.display(), b.display()));
            backup = Some(b);
        }
        write_private(&p, content, 0o644).map_err(|e| format!("{}: {e}", p.display()))?;
        actions.push(format!("wrote {}", p.display()));
        manifest.entries.retain(|e| e.path != p);
        manifest.entries.push(ManifestEntry { path: p, content: content.to_string(), backup });
    }
    manifest.applied_at = crate::util::now_unix();
    write_private(&manifest_path(state_dir), &serde_json::to_string_pretty(&manifest).unwrap(), 0o600)
        .map_err(|e| e.to_string())?;
    Ok(actions)
}

/// Undo [`apply_user_policy`]. Files changed by someone else since are left
/// alone unless `force` is set.
pub fn restore_user_policy(state_dir: &Path, force: bool) -> Result<Vec<String>, String> {
    let Some(manifest) = load_manifest(state_dir) else {
        return Ok(vec!["no AudioGuard user policy recorded; nothing to restore".into()]);
    };
    let mut actions = Vec::new();
    let mut remaining = Vec::new();
    for e in manifest.entries {
        match file_state(&e.path, &e.content) {
            FileState::Modified if !force => {
                actions.push(format!(
                    "SKIPPED {}: modified since AudioGuard wrote it (use --force to remove)",
                    e.path.display()
                ));
                remaining.push(e);
                continue;
            }
            FileState::Absent => actions.push(format!("already absent: {}", e.path.display())),
            _ => {
                std::fs::remove_file(&e.path).map_err(|err| format!("{}: {err}", e.path.display()))?;
                actions.push(format!("removed {}", e.path.display()));
            }
        }
        if let Some(b) = &e.backup {
            if b.exists() {
                std::fs::rename(b, &e.path).map_err(|err| format!("restoring {}: {err}", e.path.display()))?;
                actions.push(format!("restored original {}", e.path.display()));
            }
        }
    }
    if remaining.is_empty() {
        let _ = std::fs::remove_file(manifest_path(state_dir));
    } else {
        let m = Manifest { applied_at: manifest.applied_at, entries: remaining };
        write_private(&manifest_path(state_dir), &serde_json::to_string_pretty(&m).unwrap(), 0o600)
            .map_err(|e| e.to_string())?;
    }
    Ok(actions)
}

/// State of the system-level udev lockdown, read without privileges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemPolicyStatus {
    pub capture_rule: FileState,
    pub codec_rule: FileState,
}

pub fn system_policy_status() -> SystemPolicyStatus {
    let d = Path::new(UDEV_RULES_DIR);
    SystemPolicyStatus {
        capture_rule: file_state(&d.join(CAPTURE_RULE_FILE), CAPTURE_RULE),
        codec_rule: file_state(&d.join(CODEC_RULE_FILE), CODEC_RULE),
    }
}

/// Restart WirePlumber so a policy change takes effect (user service only).
pub fn restart_wireplumber() -> Result<(), String> {
    let st = std::process::Command::new("systemctl")
        .args(["--user", "restart", "wireplumber.service"])
        .stdin(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("systemctl: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("systemctl --user restart wireplumber exited with {st}"))
    }
}

/// Default locations for the user-level policy.
pub fn default_dirs() -> (PathBuf, PathBuf) {
    (paths::config_home(), paths::state_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ag-policy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn apply_and_restore_roundtrip_with_backup() {
        let base = tmp("rt");
        let cfg = base.join("config");
        let st = base.join("state");
        // Pre-existing user file at one of our paths must be preserved.
        let pre = cfg.join(WP05_FILE);
        std::fs::create_dir_all(pre.parent().unwrap()).unwrap();
        std::fs::write(&pre, "user content").unwrap();

        let a = apply_user_policy(&cfg, &st).unwrap();
        assert!(a.iter().any(|s| s.contains("backed up")));
        assert!(user_policy_active(&cfg));
        for (p, s) in user_policy_status(&cfg) {
            assert_eq!(s, FileState::Installed, "{}", p.display());
        }
        // idempotent
        let again = apply_user_policy(&cfg, &st).unwrap();
        assert!(again.iter().all(|s| s.starts_with("already installed")));

        restore_user_policy(&st, false).unwrap();
        assert_eq!(std::fs::read_to_string(&pre).unwrap(), "user content");
        assert!(!cfg.join(WP04_ALSA_FILE).exists());
        assert!(load_manifest(&st).is_none());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn restore_refuses_modified_files() {
        let base = tmp("mod");
        let cfg = base.join("config");
        let st = base.join("state");
        apply_user_policy(&cfg, &st).unwrap();
        std::fs::write(cfg.join(WP04_BLUEZ_FILE), "changed by user").unwrap();
        let r = restore_user_policy(&st, false).unwrap();
        assert!(r.iter().any(|s| s.starts_with("SKIPPED")));
        assert!(cfg.join(WP04_BLUEZ_FILE).exists());
        assert!(load_manifest(&st).is_some());
        restore_user_policy(&st, true).unwrap();
        assert!(!cfg.join(WP04_BLUEZ_FILE).exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn rules_only_touch_capture_and_hwdep() {
        let rule_lines: Vec<&str> = CAPTURE_RULE.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(rule_lines.len(), 1);
        assert!(rule_lines[0].contains("KERNEL==\"pcmC[0-9]*D[0-9]*c\""));
        assert!(!CAPTURE_RULE.contains("D[0-9]*p"));
        assert!(WP05_CONF.contains("~alsa_input.*"));
        assert!(!WP05_CONF.contains("alsa_output"));
    }
}
