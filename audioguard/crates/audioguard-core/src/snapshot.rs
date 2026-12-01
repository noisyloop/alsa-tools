// SPDX-License-Identifier: GPL-2.0-or-later
//! Configuration baselines and change detection.
//!
//! A baseline is a flat, sorted `key -> value` map of every security-relevant
//! configuration item (codec pin configs and pin controls, user overrides,
//! hints, device-node permissions, USB audio devices, audio kernel modules).
//! Comparing two maps gives an exact, human-readable list of changes.
use crate::Inventory;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub created_at: u64,
    pub items: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

impl Change {
    pub fn describe(&self) -> String {
        match (&self.before, &self.after) {
            (None, Some(a)) => format!("added   {} = {}", self.key, a),
            (Some(b), None) => format!("removed {} (was {})", self.key, b),
            (Some(b), Some(a)) => format!("changed {}: {} -> {}", self.key, b, a),
            (None, None) => self.key.clone(),
        }
    }
    /// Changes that alter what can capture audio deserve higher severity.
    pub fn security_relevant(&self) -> bool {
        let k = &self.key;
        k.contains("/user_cfg")
            || k.contains("/input_enabled")
            || k.contains("/default")
            || k.contains("/hints")
            || k.starts_with("node:")
            || k.starts_with("module:")
            || k.starts_with("usb:")
            || k.starts_with("hda_boot_patch:")
    }
}

pub fn baseline_from(inv: &Inventory) -> Baseline {
    let mut m = BTreeMap::new();
    for c in &inv.cards {
        m.insert(format!("card:{}:{}", c.index, c.id), format!("{} - {}", c.driver, c.name));
    }
    for c in &inv.codecs {
        let k = format!("codec:{}:{}", c.card, c.address);
        m.insert(format!("{k}/name"), c.name.clone());
        if let Some(v) = c.vendor_id {
            m.insert(format!("{k}/vendor_id"), format!("0x{v:08x}"));
        }
        if let Some(h) = &c.hints {
            m.insert(format!("{k}/hints"), h.replace('\n', "; "));
        }
        for p in &c.pins {
            let pk = format!("{k}/pin:0x{:02x}", p.nid);
            m.insert(format!("{pk}/default"), format!("0x{:08x}", p.default_cfg));
            // Only the input-enable bit: output/HP bits legitimately toggle
            // with jack auto-mute and would make the diff noisy.
            if let Some(v) = p.pinctl {
                let on = v & crate::hda::PINCTL_IN_EN != 0;
                m.insert(format!("{pk}/input_enabled"), if on { "yes" } else { "no" }.into());
            }
            if let Some(v) = p.user_cfg {
                m.insert(format!("{pk}/user_cfg"), format!("0x{v:08x}"));
            }
        }
    }
    for n in &inv.device_nodes {
        m.insert(format!("node:{}", n.path), n.perm_string());
    }
    for u in &inv.usb_devices {
        let d = &u.descriptors;
        m.insert(
            format!("usb:{}:{}", u.sysfs_name, u.id_string()),
            format!(
                "fw {} uac{} capture_eps={} playback_eps={} mic_terminals={}",
                u.firmware_string(),
                d.uac_version.unwrap_or(0),
                d.capture_endpoints.len(),
                d.playback_endpoints.len(),
                d.microphone_terminals().len()
            ),
        );
    }
    for b in &inv.hda_boot_patches {
        m.insert(format!("hda_boot_patch:{b}"), "present".into());
    }
    for md in &inv.audio_modules {
        m.insert(format!("module:{md}"), "loaded".into());
    }
    Baseline { created_at: inv.generated_at, items: m }
}

pub fn diff(before: &Baseline, after: &Baseline) -> Vec<Change> {
    let mut out = Vec::new();
    for (k, v) in &before.items {
        match after.items.get(k) {
            None => out.push(Change { key: k.clone(), before: Some(v.clone()), after: None }),
            Some(a) if a != v => out.push(Change { key: k.clone(), before: Some(v.clone()), after: Some(a.clone()) }),
            _ => {}
        }
    }
    for (k, v) in &after.items {
        if !before.items.contains_key(k) {
            out.push(Change { key: k.clone(), before: None, after: Some(v.clone()) });
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

pub fn baseline_path() -> PathBuf {
    crate::paths::state_dir().join("baseline.json")
}

pub fn save(b: &Baseline, path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d)?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    f.write_all(serde_json::to_string_pretty(b).map_err(std::io::Error::other)?.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

pub fn load(path: &Path) -> Option<Baseline> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diff_detects_all_kinds() {
        let mut a = Baseline::default();
        a.items.insert("x".into(), "1".into());
        a.items.insert("y".into(), "2".into());
        let mut b = a.clone();
        b.items.insert("y".into(), "3".into());
        b.items.remove("x");
        b.items.insert("z".into(), "4".into());
        let d = diff(&a, &b);
        assert_eq!(d.len(), 3);
        assert!(d.iter().any(|c| c.key == "x" && c.after.is_none()));
        assert!(d.iter().any(|c| c.key == "y" && c.after.as_deref() == Some("3")));
        assert!(d.iter().any(|c| c.key == "z" && c.before.is_none()));
        assert!(diff(&a, &a).is_empty());
    }
}
