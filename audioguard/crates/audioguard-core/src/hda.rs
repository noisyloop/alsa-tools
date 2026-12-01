// SPDX-License-Identifier: GPL-2.0-or-later
//! Intel High Definition Audio codec inspection (read-only).
//!
//! Sources:
//! * `/proc/asound/cardN/codec#M` — the driver's dump of every widget,
//!   including `Pincap` (what the silicon can do), `Pin Default` (the
//!   effective configuration default) and `Pin-ctls` (what is enabled now).
//! * `/sys/class/sound/hwCNDM/{init,driver,user}_pin_configs`, `hints` —
//!   the BIOS defaults, driver fixups and user (root) overrides. These are the
//!   files hdajackretask writes to retask a jack.
//!
//! Bit layouts follow the Intel High Definition Audio Specification rev. 1.0a,
//! section 7.3.4.9 (Pin Capabilities), 7.3.3.13 (Pin Widget Control) and
//! 7.3.3.31 (Configuration Default).
use crate::paths::SysRoot;
use crate::util::{list_dir, parse_hex, read_trim};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PINCAP_IMP_SENSE: u32 = 1 << 0;
pub const PINCAP_TRIG_REQ: u32 = 1 << 1;
pub const PINCAP_PRES_DETECT: u32 = 1 << 2;
pub const PINCAP_HP_DRV: u32 = 1 << 3;
pub const PINCAP_OUT: u32 = 1 << 4;
pub const PINCAP_IN: u32 = 1 << 5;
pub const PINCAP_HDMI: u32 = 1 << 7;
pub const PINCAP_VREF_MASK: u32 = 0xff << 8;
pub const PINCAP_EAPD: u32 = 1 << 16;
pub const PINCAP_DP: u32 = 1 << 24;

pub const PINCTL_IN_EN: u32 = 1 << 5;
pub const PINCTL_OUT_EN: u32 = 1 << 6;
pub const PINCTL_HP_EN: u32 = 1 << 7;

const DEVICE_NAMES: [&str; 16] = [
    "Line Out", "Speaker", "HP Out", "CD", "SPDIF Out", "Digital Out", "Modem Line", "Modem Handset",
    "Line In", "Aux", "Mic", "Telephony", "SPDIF In", "Digital In", "Reserved", "Other",
];
const CONNECTIVITY: [&str; 4] = ["Jack", "N/A", "Fixed", "Both"];
const COLORS: [&str; 16] = [
    "Unknown", "Black", "Grey", "Blue", "Green", "Red", "Orange", "Yellow", "Purple", "Pink", "Reserved",
    "Reserved", "Reserved", "Reserved", "White", "Other",
];

/// Decoded Configuration Default register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinDefault(pub u32);

impl PinDefault {
    pub fn connectivity(self) -> u32 {
        (self.0 >> 30) & 0x3
    }
    pub fn location(self) -> u32 {
        (self.0 >> 24) & 0x3f
    }
    pub fn device(self) -> u32 {
        (self.0 >> 20) & 0xf
    }
    pub fn color(self) -> u32 {
        (self.0 >> 12) & 0xf
    }
    pub fn association(self) -> u32 {
        (self.0 >> 4) & 0xf
    }
    pub fn sequence(self) -> u32 {
        self.0 & 0xf
    }
    pub fn device_name(self) -> &'static str {
        DEVICE_NAMES[self.device() as usize]
    }
    pub fn connectivity_name(self) -> &'static str {
        CONNECTIVITY[self.connectivity() as usize]
    }
    pub fn color_name(self) -> &'static str {
        COLORS[self.color() as usize]
    }
    pub fn location_name(self) -> String {
        let geo = match self.location() & 0xf {
            0 => "",
            1 => "Rear",
            2 => "Front",
            3 => "Left",
            4 => "Right",
            5 => "Top",
            6 => "Bottom",
            7 => "Special",
            8 => "Special-8",
            9 => "Special-9",
            _ => "Reserved",
        };
        let base = match self.location() >> 4 {
            0 => "Ext",
            1 => "Int",
            2 => "Sep",
            _ => "Other",
        };
        if geo.is_empty() { base.to_string() } else { format!("{base} {geo}") }
    }
    /// The pin is not physically connected (port connectivity "N/A").
    pub fn unconnected(self) -> bool {
        self.connectivity() == 1
    }
    /// Configured as an output device (line out, speaker, headphone, digital out).
    pub fn is_output_device(self) -> bool {
        matches!(self.device(), 0 | 1 | 2 | 4 | 5)
    }
    /// Configured as an input device (CD, line in, aux, mic, telephony, digital in).
    pub fn is_input_device(self) -> bool {
        matches!(self.device(), 3 | 8 | 9 | 10 | 11 | 12 | 13)
    }
    pub fn describe(self) -> String {
        format!(
            "[{}] {} at {}, {}",
            self.connectivity_name(),
            self.device_name(),
            self.location_name(),
            self.color_name()
        )
    }
}

pub fn pincap_flags(cap: u32) -> Vec<&'static str> {
    let mut v = Vec::new();
    for (bit, n) in [
        (PINCAP_IN, "IN"),
        (PINCAP_OUT, "OUT"),
        (PINCAP_HP_DRV, "HP"),
        (PINCAP_EAPD, "EAPD"),
        (PINCAP_PRES_DETECT, "Detect"),
        (PINCAP_HDMI, "HDMI"),
        (PINCAP_DP, "DP"),
    ] {
        if cap & bit != 0 {
            v.push(n);
        }
    }
    if cap & PINCAP_VREF_MASK != 0 {
        v.push("VREF");
    }
    v
}

pub fn pinctl_flags(ctl: u32) -> String {
    let mut v = Vec::new();
    if ctl & PINCTL_IN_EN != 0 {
        v.push("IN");
    }
    if ctl & PINCTL_OUT_EN != 0 {
        v.push("OUT");
    }
    if ctl & PINCTL_HP_EN != 0 {
        v.push("HP");
    }
    if v.is_empty() { "disabled".into() } else { v.join(" ") }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub nid: u32,
    /// Effective configuration default (from procfs, or the highest-priority sysfs source).
    pub default_cfg: u32,
    pub pincap: Option<u32>,
    pub pinctl: Option<u32>,
    pub init_cfg: Option<u32>,
    pub driver_cfg: Option<u32>,
    pub user_cfg: Option<u32>,
    pub controls: Vec<String>,
}

/// How exposed a pin is to being used as an unintended input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinExposure {
    /// Pin is not connected, or not input-capable.
    None,
    /// A designated input (mic / line in): capture is its intended purpose.
    IntendedInput,
    /// Output-designated, but the silicon reports input capability. Only a
    /// privileged reconfiguration could turn it into an input.
    RetaskableOutput,
    /// Output-designated pin whose input amplifier path is enabled right now.
    OutputWithInputEnabled,
    /// Pincap not available (sysfs only) — cannot judge.
    Unknown,
}

impl Pin {
    pub fn def(&self) -> PinDefault {
        PinDefault(self.default_cfg)
    }
    pub fn input_capable(&self) -> Option<bool> {
        self.pincap.map(|c| c & PINCAP_IN != 0)
    }
    pub fn exposure(&self) -> PinExposure {
        let d = self.def();
        if d.unconnected() {
            return PinExposure::None;
        }
        if d.is_input_device() {
            return PinExposure::IntendedInput;
        }
        let Some(cap) = self.pincap else { return PinExposure::Unknown };
        if cap & PINCAP_IN == 0 || cap & (PINCAP_HDMI | PINCAP_DP) != 0 {
            return PinExposure::None;
        }
        if d.is_output_device() {
            if self.pinctl.map(|c| c & PINCTL_IN_EN != 0).unwrap_or(false) {
                return PinExposure::OutputWithInputEnabled;
            }
            return PinExposure::RetaskableOutput;
        }
        PinExposure::None
    }
    /// The user (root) override differs from what the BIOS/driver set.
    pub fn overridden(&self) -> bool {
        match self.user_cfg {
            Some(u) => Some(u) != self.driver_cfg.or(self.init_cfg),
            None => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Codec {
    pub card: u32,
    pub address: u32,
    pub name: String,
    pub vendor_id: Option<u32>,
    pub subsystem_id: Option<u32>,
    pub revision_id: Option<u32>,
    pub modelname: Option<String>,
    pub hints: Option<String>,
    pub pins: Vec<Pin>,
    /// procfs codec dump was readable.
    pub proc_available: bool,
    /// sysfs reconfiguration interface (CONFIG_SND_HDA_RECONFIG) is present.
    pub reconfig_interface: bool,
    /// Whether a hwdep node exists for this codec (allows raw verbs, e.g. hda-verb).
    pub hwdep_node: Option<String>,
}

#[derive(Debug, Default)]
struct ProcCodec {
    name: String,
    vendor_id: Option<u32>,
    subsystem_id: Option<u32>,
    revision_id: Option<u32>,
    pins: Vec<Pin>,
}

/// Parse `/proc/asound/cardN/codec#M`.
fn parse_proc_codec(text: &str) -> ProcCodec {
    let mut pc = ProcCodec::default();
    let mut cur: Option<Pin> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Node ") {
            if let Some(p) = cur.take() {
                pc.pins.push(p);
            }
            if rest.contains("[Pin Complex]") {
                if let Some(nid) = rest.split_whitespace().next().and_then(parse_hex) {
                    cur = Some(Pin {
                        nid,
                        default_cfg: 0,
                        pincap: None,
                        pinctl: None,
                        init_cfg: None,
                        driver_cfg: None,
                        user_cfg: None,
                        controls: Vec::new(),
                    });
                }
            }
            continue;
        }
        if !line.starts_with(' ') {
            if let Some((k, v)) = line.split_once(':') {
                match k {
                    "Codec" => pc.name = v.trim().to_string(),
                    "Vendor Id" => pc.vendor_id = parse_hex(v),
                    "Subsystem Id" => pc.subsystem_id = parse_hex(v),
                    "Revision Id" => pc.revision_id = parse_hex(v),
                    _ => {}
                }
            }
            continue;
        }
        let Some(pin) = cur.as_mut() else { continue };
        let t = line.trim_start();
        // Only the first-level attributes of the node (2-space indent).
        if line.len() - t.len() != 2 {
            continue;
        }
        let mut w = t.split_whitespace();
        if let Some(r) = t.strip_prefix("Pincap ") {
            pin.pincap = r.split_whitespace().next().and_then(parse_hex);
        } else if let Some(r) = t.strip_prefix("Pin Default ") {
            pin.default_cfg = r.split_whitespace().next().and_then(parse_hex).unwrap_or(0);
        } else if let Some(r) = t.strip_prefix("Pin-ctls: ") {
            pin.pinctl = r.split_whitespace().next().and_then(parse_hex);
        } else if t.starts_with("Control: name=\"") {
            if let Some(n) = t.split('"').nth(1) {
                pin.controls.push(n.to_string());
            }
        } else {
            let _ = w.next();
        }
    }
    if let Some(p) = cur.take() {
        pc.pins.push(p);
    }
    pc
}

/// Parse a sysfs `*_pin_configs` file: lines of `0xNID 0xCONFIG`.
pub fn parse_pin_configs(text: &str) -> BTreeMap<u32, u32> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((parse_hex(it.next()?)?, parse_hex(it.next()?)?))
        })
        .collect()
}

pub fn read_codecs(root: &SysRoot) -> Vec<Codec> {
    let mut out: BTreeMap<(u32, u32), Codec> = BTreeMap::new();

    // procfs
    for card_dir in list_dir(&root.path("/proc/asound")) {
        let Some(card) = card_dir.strip_prefix("card").and_then(|n| n.parse::<u32>().ok()) else { continue };
        let cdir = root.path(&format!("/proc/asound/{card_dir}"));
        for f in list_dir(&cdir) {
            let Some(addr) = f.strip_prefix("codec#").and_then(|n| n.parse::<u32>().ok()) else { continue };
            let Some(text) = read_trim(&cdir.join(&f)) else { continue };
            let pc = parse_proc_codec(&text);
            out.insert(
                (card, addr),
                Codec {
                    card,
                    address: addr,
                    name: pc.name,
                    vendor_id: pc.vendor_id,
                    subsystem_id: pc.subsystem_id,
                    revision_id: pc.revision_id,
                    modelname: None,
                    hints: None,
                    pins: pc.pins,
                    proc_available: true,
                    reconfig_interface: false,
                    hwdep_node: None,
                },
            );
        }
    }

    // sysfs
    for name in list_dir(&root.path("/sys/class/sound")) {
        // hwC0D0
        let Some(rest) = name.strip_prefix("hwC") else { continue };
        let Some((c, d)) = rest.split_once('D') else { continue };
        let (Ok(card), Ok(addr)) = (c.parse::<u32>(), d.parse::<u32>()) else { continue };
        let dir = root.path(&format!("/sys/class/sound/{name}"));
        if !dir.join("init_pin_configs").exists() {
            continue; // not an HDA codec hwdep
        }
        let codec = out.entry((card, addr)).or_insert_with(|| Codec {
            card,
            address: addr,
            name: String::new(),
            vendor_id: None,
            subsystem_id: None,
            revision_id: None,
            modelname: None,
            hints: None,
            pins: Vec::new(),
            proc_available: false,
            reconfig_interface: false,
            hwdep_node: None,
        });
        if codec.name.is_empty() {
            let v = read_trim(&dir.join("vendor_name")).unwrap_or_default();
            let c = read_trim(&dir.join("chip_name")).unwrap_or_default();
            codec.name = format!("{v} {c}").trim().to_string();
        }
        codec.vendor_id = codec.vendor_id.or_else(|| read_trim(&dir.join("vendor_id")).and_then(|s| parse_hex(&s)));
        codec.subsystem_id =
            codec.subsystem_id.or_else(|| read_trim(&dir.join("subsystem_id")).and_then(|s| parse_hex(&s)));
        codec.modelname = read_trim(&dir.join("modelname")).filter(|s| !s.is_empty());
        codec.hints = read_trim(&dir.join("hints")).filter(|s| !s.is_empty());
        codec.reconfig_interface = dir.join("user_pin_configs").exists() && dir.join("reconfig").exists();
        let init = read_trim(&dir.join("init_pin_configs")).map(|t| parse_pin_configs(&t)).unwrap_or_default();
        let drv = read_trim(&dir.join("driver_pin_configs")).map(|t| parse_pin_configs(&t)).unwrap_or_default();
        let usr = read_trim(&dir.join("user_pin_configs")).map(|t| parse_pin_configs(&t)).unwrap_or_default();
        let nids: std::collections::BTreeSet<u32> =
            init.keys().chain(drv.keys()).chain(usr.keys()).copied().chain(codec.pins.iter().map(|p| p.nid)).collect();
        for nid in nids {
            let idx = match codec.pins.iter().position(|p| p.nid == nid) {
                Some(i) => i,
                None => {
                    let eff = usr.get(&nid).or(drv.get(&nid)).or(init.get(&nid)).copied().unwrap_or(0);
                    codec.pins.push(Pin {
                        nid,
                        default_cfg: eff,
                        pincap: None,
                        pinctl: None,
                        init_cfg: None,
                        driver_cfg: None,
                        user_cfg: None,
                        controls: Vec::new(),
                    });
                    codec.pins.len() - 1
                }
            };
            let p = &mut codec.pins[idx];
            p.init_cfg = init.get(&nid).copied();
            p.driver_cfg = drv.get(&nid).copied();
            p.user_cfg = usr.get(&nid).copied();
        }
        codec.pins.sort_by_key(|p| p.nid);
        let node = root.path(&format!("/dev/snd/{name}"));
        if node.exists() {
            codec.hwdep_node = Some(format!("/dev/snd/{name}"));
        }
    }
    out.into_values().collect()
}

/// Evidence of HDA firmware patches applied at boot (persistent retasking),
/// e.g. hdajackretask's "Install boot override": a firmware file plus an
/// `options snd-hda-intel patch=...` modprobe line. Read-only.
pub fn read_boot_patches(root: &SysRoot) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(v) = read_trim(&root.path("/sys/module/snd_hda_intel/parameters/patch")) {
        let vals: Vec<&str> = v.split(',').map(|x| x.trim()).filter(|x| !x.is_empty() && *x != "(null)").collect();
        if !vals.is_empty() {
            out.push(format!("loaded module parameter snd_hda_intel patch={}", vals.join(",")));
        }
    }
    for dir in ["/etc/modprobe.d", "/run/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d", "/usr/local/lib/modprobe.d"] {
        for f in list_dir(&root.path(dir)) {
            if !f.ends_with(".conf") {
                continue;
            }
            let Some(text) = read_trim(&root.path(&format!("{dir}/{f}"))) else { continue };
            for line in text.lines() {
                let l = line.trim();
                if l.starts_with('#') {
                    continue;
                }
                if l.starts_with("options") && (l.contains("snd-hda-intel") || l.contains("snd_hda_intel")) && l.contains("patch=") {
                    out.push(format!("{dir}/{f}: {l}"));
                }
            }
        }
    }
    for fw in ["/lib/firmware/hda-jack-retask.fw", "/usr/lib/firmware/hda-jack-retask.fw"] {
        if root.path(fw).exists() {
            out.push(format!("{fw} present (hdajackretask boot override)"));
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Codec: Realtek ALC892
Address: 0
Vendor Id: 0x10ec0892
Subsystem Id: 0x1458a002
Revision Id: 0x100302
Node 0x02 [Audio Output] wcaps 0x41d: Stereo Amp-Out
  Amp-Out caps: ofs=0x40
Node 0x14 [Pin Complex] wcaps 0x40058d: Stereo Amp-Out
  Control: name=\"Front Playback Switch\", index=0, device=0
  Pincap 0x0001003e: IN OUT HP EAPD Detect
  Pin Default 0x01014010: [Jack] Line Out at Ext Rear
    Conn = 1/8, Color = Green
  Pin-ctls: 0x40: OUT
  Connection: 5
     0x0c* 0x0d
Node 0x18 [Pin Complex] wcaps 0x40058b: Stereo Amp-In Amp-Out
  Pincap 0x0000373e: IN OUT HP EAPD Detect
  Pin Default 0x01a19830: [Jack] Mic at Ext Rear
  Pin-ctls: 0x24: IN VREF_80
Node 0x1b [Pin Complex] wcaps 0x40058d: Stereo Amp-Out
  Pincap 0x0001003e: IN OUT HP EAPD Detect
  Pin Default 0x02214020: [Jack] HP Out at Ext Front
  Pin-ctls: 0xe0: IN OUT HP
Node 0x1e [Pin Complex] wcaps 0x400781: Stereo Digital
  Pincap 0x00000014: OUT Detect
  Pin Default 0x411111f0: [N/A] Speaker at Ext Rear
  Pin-ctls: 0x00:
";

    #[test]
    fn decode_default() {
        let d = PinDefault(0x01014010);
        assert_eq!(d.device_name(), "Line Out");
        assert_eq!(d.connectivity_name(), "Jack");
        assert_eq!(d.color_name(), "Green");
        assert_eq!(d.location_name(), "Ext Rear");
        assert!(d.is_output_device());
        assert!(PinDefault(0x01a19830).is_input_device());
        assert!(PinDefault(0x411111f0).unconnected());
    }

    #[test]
    fn parse_proc() {
        let pc = parse_proc_codec(SAMPLE);
        assert_eq!(pc.name, "Realtek ALC892");
        assert_eq!(pc.vendor_id, Some(0x10ec0892));
        assert_eq!(pc.pins.len(), 4);
        let p14 = &pc.pins[0];
        assert_eq!(p14.nid, 0x14);
        assert_eq!(p14.pincap, Some(0x0001003e));
        assert_eq!(p14.pinctl, Some(0x40));
        assert_eq!(p14.controls, vec!["Front Playback Switch".to_string()]);
        assert_eq!(p14.exposure(), PinExposure::RetaskableOutput);
        assert_eq!(pc.pins[1].exposure(), PinExposure::IntendedInput);
        assert_eq!(pc.pins[2].exposure(), PinExposure::OutputWithInputEnabled);
        assert_eq!(pc.pins[3].exposure(), PinExposure::None);
        assert_eq!(pc.pins[3].pinctl, Some(0));
    }

    #[test]
    fn pin_configs() {
        let m = parse_pin_configs("0x12 0x99a30130\n0x14 0x01014010\n");
        assert_eq!(m.get(&0x14), Some(&0x01014010));
    }

    #[test]
    fn override_detection() {
        let mut p = parse_proc_codec(SAMPLE).pins.remove(0);
        p.init_cfg = Some(0x01014010);
        assert!(!p.overridden());
        p.user_cfg = Some(0x01a19830);
        assert!(p.overridden());
    }

    #[test]
    fn boot_patch_detection() {
        let d = std::env::temp_dir().join(format!("ag-bp-{}", std::process::id()));
        std::fs::create_dir_all(d.join("etc/modprobe.d")).unwrap();
        std::fs::create_dir_all(d.join("sys/module/snd_hda_intel/parameters")).unwrap();
        std::fs::write(d.join("etc/modprobe.d/hda-jack-retask.conf"), "# x\noptions snd-hda-intel patch=hda-jack-retask.fw\n").unwrap();
        std::fs::write(d.join("etc/modprobe.d/other.conf"), "options snd-hda-intel model=auto\n").unwrap();
        std::fs::write(d.join("sys/module/snd_hda_intel/parameters/patch"), "(null),(null)\n").unwrap();
        let r = read_boot_patches(&SysRoot::new(&d));
        assert_eq!(r.len(), 1, "{r:?}");
        assert!(r[0].contains("patch=hda-jack-retask.fw"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn flags() {
        assert_eq!(pinctl_flags(0xe0), "IN OUT HP");
        assert_eq!(pinctl_flags(0), "disabled");
        assert!(pincap_flags(0x0001003e).contains(&"IN"));
    }
}
