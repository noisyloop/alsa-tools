// SPDX-License-Identifier: GPL-2.0-or-later
//! ALSA kernel layer inspection via procfs and `/dev/snd` metadata.
//!
//! Nothing here opens a device node: card and stream information comes from
//! `/proc/asound`, node permissions from `stat(2)`, ACLs from
//! `getxattr(2)`, and "can I open this?" from `access(2)`, which asks the
//! kernel's permission check without opening the file.
use crate::paths::SysRoot;
use crate::util::{list_dir, read_trim};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub index: u32,
    pub id: String,
    pub driver: String,
    pub name: String,
    pub long_name: String,
    /// `vvvv:pppp` for USB audio cards (from `/proc/asound/cardN/usbid`).
    pub usb_id: Option<String>,
    /// `BBB/DDD` bus/device numbers for USB audio cards.
    pub usb_bus: Option<String>,
}

/// Parse `/proc/asound/cards`.
pub fn parse_cards(text: &str) -> Vec<Card> {
    let mut out: Vec<Card> = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        // " 0 [PCH            ]: HDA-Intel - HDA Intel PCH"
        let Some(bra) = t.find(" [") else {
            if let Some(last) = out.last_mut() {
                if last.long_name.is_empty() && !t.is_empty() {
                    last.long_name = t.trim().to_string();
                }
            }
            continue;
        };
        let Ok(index) = t[..bra].trim().parse::<u32>() else { continue };
        let rest = &t[bra + 2..];
        let Some(ket) = rest.find("]:") else { continue };
        let id = rest[..ket].trim().to_string();
        let tail = rest[ket + 2..].trim();
        let (driver, name) = match tail.split_once(" - ") {
            Some((d, n)) => (d.trim().to_string(), n.trim().to_string()),
            None => (tail.to_string(), String::new()),
        };
        out.push(Card { index, id, driver, name, long_name: String::new(), usb_id: None, usb_bus: None });
    }
    out
}

pub fn read_cards(root: &SysRoot) -> Vec<Card> {
    let Some(text) = read_trim(&root.path("/proc/asound/cards")) else { return Vec::new() };
    let mut cards = parse_cards(&text);
    for c in &mut cards {
        let dir = root.path(&format!("/proc/asound/card{}", c.index));
        c.usb_id = read_trim(&dir.join("usbid"));
        c.usb_bus = read_trim(&dir.join("usbbus"));
    }
    cards
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Playback,
    Capture,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubStatus {
    pub index: u32,
    /// `closed`, `OPEN`, `SETUP`, `PREPARED`, `RUNNING`, `XRUN`, `DRAINING`, `PAUSED`, `SUSPENDED`...
    pub state: String,
    pub owner_pid: Option<u32>,
}

impl SubStatus {
    /// True when the substream is open by some process (any state but closed).
    pub fn is_open(&self) -> bool {
        self.state != "closed"
    }
    pub fn is_running(&self) -> bool {
        self.state == "RUNNING" || self.state == "DRAINING"
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcmStream {
    pub card: u32,
    pub device: u32,
    pub direction: Direction,
    pub id: String,
    pub name: String,
    pub substreams: Vec<SubStatus>,
}

impl PcmStream {
    pub fn node_path(&self) -> String {
        let d = if self.direction == Direction::Capture { 'c' } else { 'p' };
        format!("/dev/snd/pcmC{}D{}{}", self.card, self.device, d)
    }
}

/// Parse a substream `status` file. Closed substreams contain just `closed`.
pub fn parse_sub_status(index: u32, text: &str) -> SubStatus {
    let mut st = SubStatus { index, state: "closed".into(), owner_pid: None };
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            if line.trim() == "closed" {
                st.state = "closed".into();
            }
            continue;
        };
        match k.trim() {
            "state" => st.state = v.trim().to_string(),
            "owner_pid" => st.owner_pid = v.trim().parse().ok(),
            _ => {}
        }
    }
    st
}

pub fn read_pcm_streams(root: &SysRoot, cards: &[Card]) -> Vec<PcmStream> {
    let mut out = Vec::new();
    for c in cards {
        let cdir = root.path(&format!("/proc/asound/card{}", c.index));
        for name in list_dir(&cdir) {
            // pcm0p / pcm3c
            let Some(rest) = name.strip_prefix("pcm") else { continue };
            let (num, dir) = rest.split_at(rest.len().saturating_sub(1));
            let direction = match dir {
                "p" => Direction::Playback,
                "c" => Direction::Capture,
                _ => continue,
            };
            let Ok(device) = num.parse::<u32>() else { continue };
            let pdir = cdir.join(&name);
            let info = read_trim(&pdir.join("info")).unwrap_or_default();
            let mut id = String::new();
            let mut pname = String::new();
            for l in info.lines() {
                if let Some((k, v)) = l.split_once(':') {
                    match k.trim() {
                        "id" => id = v.trim().to_string(),
                        "name" => pname = v.trim().to_string(),
                        _ => {}
                    }
                }
            }
            let mut subs = Vec::new();
            for s in list_dir(&pdir) {
                let Some(n) = s.strip_prefix("sub").and_then(|n| n.parse::<u32>().ok()) else { continue };
                let text = read_trim(&pdir.join(&s).join("status")).unwrap_or_else(|| "closed".into());
                subs.push(parse_sub_status(n, &text));
            }
            out.push(PcmStream { card: c.index, device, direction, id, name: pname, substreams: subs });
        }
    }
    out.sort_by_key(|s| (s.card, s.device, s.direction == Direction::Playback));
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    PcmCapture,
    PcmPlayback,
    Control,
    Hwdep,
    Midi,
    Sequencer,
    Timer,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    /// `user`, `group`, `user_obj`, `group_obj`, `mask`, `other`
    pub tag: String,
    pub id: Option<u32>,
    /// rwx bits (4/2/1)
    pub perm: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceNode {
    pub path: String,
    pub kind: NodeKind,
    pub card: Option<u32>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Extended POSIX ACL entries (only named user/group entries and mask).
    pub acl: Vec<AclEntry>,
    pub readable_by_me: bool,
    pub writable_by_me: bool,
}

impl DeviceNode {
    pub fn perm_string(&self) -> String {
        let acl: Vec<String> = self
            .acl
            .iter()
            .map(|a| format!("{}:{}:{}", a.tag, a.id.map(|i| i.to_string()).unwrap_or_default(), perm_rwx(a.perm)))
            .collect();
        format!("{:04o} {}:{}{}", self.mode & 0o7777, self.uid, self.gid, if acl.is_empty() { String::new() } else { format!(" acl={}", acl.join(",")) })
    }
    /// Only root (uid 0, no group/other/ACL access) can open the node.
    pub fn root_only(&self) -> bool {
        self.uid == 0 && self.mode & 0o077 == 0 && self.acl.iter().all(|a| a.tag == "mask" || a.perm & 6 == 0)
    }
}

pub fn perm_rwx(p: u16) -> String {
    format!(
        "{}{}{}",
        if p & 4 != 0 { 'r' } else { '-' },
        if p & 2 != 0 { 'w' } else { '-' },
        if p & 1 != 0 { 'x' } else { '-' }
    )
}

pub fn classify_node(name: &str) -> (NodeKind, Option<u32>) {
    let card_of = |s: &str| -> Option<u32> {
        let after = s.split_once('C')?.1;
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    };
    if let Some(rest) = name.strip_prefix("pcm") {
        let kind = if rest.ends_with('c') { NodeKind::PcmCapture } else { NodeKind::PcmPlayback };
        return (kind, card_of(name));
    }
    if name.starts_with("controlC") {
        return (NodeKind::Control, card_of(name));
    }
    if name.starts_with("hwC") {
        return (NodeKind::Hwdep, card_of(name));
    }
    if name.starts_with("midiC") {
        return (NodeKind::Midi, card_of(name));
    }
    if name == "seq" {
        return (NodeKind::Sequencer, None);
    }
    if name == "timer" {
        return (NodeKind::Timer, None);
    }
    (NodeKind::Other, None)
}

/// Decode a `system.posix_acl_access` xattr value (Linux on-disk format v2).
pub fn parse_posix_acl(buf: &[u8]) -> Vec<AclEntry> {
    let mut out = Vec::new();
    if buf.len() < 4 || u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != 2 {
        return out;
    }
    for e in buf[4..].chunks_exact(8) {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perm = u16::from_le_bytes([e[2], e[3]]);
        let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        let (name, has_id) = match tag {
            0x01 => ("user_obj", false),
            0x02 => ("user", true),
            0x04 => ("group_obj", false),
            0x08 => ("group", true),
            0x10 => ("mask", false),
            0x20 => ("other", false),
            _ => ("unknown", true),
        };
        // user_obj/group_obj/other duplicate the mode bits; keep the extended entries only.
        if matches!(tag, 0x01 | 0x04 | 0x20) {
            continue;
        }
        out.push(AclEntry { tag: name.into(), id: has_id.then_some(id), perm });
    }
    out
}

pub fn read_acl_raw(p: &Path) -> Option<Vec<u8>> {
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    let name = b"system.posix_acl_access\0";
    let mut buf = vec![0u8; 512];
    // SAFETY: valid NUL-terminated strings and a buffer of the stated size.
    let n = unsafe {
        libc::getxattr(c.as_ptr(), name.as_ptr() as *const libc::c_char, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
    };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

pub(crate) fn access_ok(p: &Path, mode: libc::c_int) -> bool {
    let Ok(c) = CString::new(p.as_os_str().as_bytes()) else { return false };
    // SAFETY: plain syscall on a valid C string. access(2) does not open the file.
    unsafe { libc::access(c.as_ptr(), mode) == 0 }
}

pub fn read_device_nodes(root: &SysRoot) -> Vec<DeviceNode> {
    let dir = root.path("/dev/snd");
    let mut out = Vec::new();
    for name in list_dir(&dir) {
        let p = dir.join(&name);
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if md.is_dir() || md.file_type().is_symlink() {
            continue; // by-id / by-path symlink directories
        }
        let (kind, card) = classify_node(&name);
        let acl = read_acl_raw(&p).map(|b| parse_posix_acl(&b)).unwrap_or_default();
        out.push(DeviceNode {
            path: format!("/dev/snd/{name}"),
            kind,
            card,
            mode: md.mode(),
            uid: md.uid(),
            gid: md.gid(),
            acl,
            readable_by_me: access_ok(&p, libc::R_OK),
            writable_by_me: access_ok(&p, libc::W_OK),
        });
    }
    out
}

/// Audio-relevant kernel modules currently loaded (from `/proc/modules`).
pub fn read_audio_modules(root: &SysRoot) -> Vec<String> {
    let Some(text) = read_trim(&root.path("/proc/modules")) else { return Vec::new() };
    let mut v: Vec<String> = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|m| m.starts_with("snd") || m.starts_with("soundcore") || m.contains("aloop"))
        .map(|s| s.to_string())
        .collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cards() {
        let t = " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n                      HDA Intel PCH at 0xf7f10000 irq 32\n 1 [Loopback       ]: Loopback - Loopback\n                      Loopback 1\n";
        let c = parse_cards(t);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].id, "PCH");
        assert_eq!(c[0].driver, "HDA-Intel");
        assert_eq!(c[0].long_name, "HDA Intel PCH at 0xf7f10000 irq 32");
        assert_eq!(c[1].driver, "Loopback");
    }

    #[test]
    fn sub_status() {
        let s = parse_sub_status(0, "state: RUNNING\nowner_pid   : 1234\ntrigger_time: 1.2\n");
        assert!(s.is_running());
        assert_eq!(s.owner_pid, Some(1234));
        assert!(!parse_sub_status(0, "closed").is_open());
    }

    #[test]
    fn node_classify() {
        assert_eq!(classify_node("pcmC0D0c"), (NodeKind::PcmCapture, Some(0)));
        assert_eq!(classify_node("pcmC12D3p"), (NodeKind::PcmPlayback, Some(12)));
        assert_eq!(classify_node("hwC1D0"), (NodeKind::Hwdep, Some(1)));
        assert_eq!(classify_node("controlC2"), (NodeKind::Control, Some(2)));
        assert_eq!(classify_node("seq").0, NodeKind::Sequencer);
    }

    #[test]
    fn acl() {
        let mut b = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [(1u16, 6u16, 0u32), (2, 6, 1000), (4, 6, 0), (0x10, 6, 0), (0x20, 0, 0)] {
            b.extend(tag.to_le_bytes());
            b.extend(perm.to_le_bytes());
            b.extend(id.to_le_bytes());
        }
        let a = parse_posix_acl(&b);
        assert_eq!(a.len(), 2);
        assert_eq!(a[0], AclEntry { tag: "user".into(), id: Some(1000), perm: 6 });
    }
}
