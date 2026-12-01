// SPDX-License-Identifier: GPL-2.0-or-later
//! Turn an [`Inventory`] into findings with a strict vocabulary:
//!
//! * **Detected activity** — something is capturing audio *right now*,
//!   observed directly (kernel substream state, open capture fds, running
//!   PipeWire capture streams).
//! * **Detected configuration** — an observed configuration that differs
//!   from the hardware default in a way that matters for capture (e.g. a
//!   jack override, an output pin with input enabled).
//! * **Potential exposure** — a capability that *could* be used to capture
//!   audio. Never evidence that it is being used.
//! * **Verified protection** — a protection whose effect AudioGuard checked
//!   against the kernel (e.g. `access(2)` refuses a capture node).
//! * **Unsupported** — something AudioGuard could not inspect or enforce here.
//! * **Info** — context.
use crate::alsa::{Direction, NodeKind};
use crate::hda::{PinDefault, PinExposure};
use crate::policy::{self, FileState};
use crate::Inventory;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    DetectedActivity,
    DetectedConfiguration,
    PotentialExposure,
    VerifiedProtection,
    Unsupported,
    Info,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::DetectedActivity => "DETECTED ACTIVITY",
            Category::DetectedConfiguration => "DETECTED CONFIGURATION",
            Category::PotentialExposure => "POTENTIAL EXPOSURE",
            Category::VerifiedProtection => "VERIFIED PROTECTION",
            Category::Unsupported => "UNSUPPORTED",
            Category::Info => "INFO",
        }
    }
    pub fn explanation(self) -> &'static str {
        match self {
            Category::DetectedActivity => "Observed directly: audio is being captured or a capture device is open now.",
            Category::DetectedConfiguration => "Observed configuration that deviates from the hardware default in a capture-relevant way.",
            Category::PotentialExposure => "A capability that could be used to capture audio. This is NOT evidence that it is being used.",
            Category::VerifiedProtection => "A protection whose effect was checked against the kernel's own permission decision.",
            Category::Unsupported => "Could not be inspected or enforced on this system.",
            Category::Info => "Context.",
        }
    }
    pub const ALL: [Category; 6] = [
        Category::DetectedActivity,
        Category::DetectedConfiguration,
        Category::PotentialExposure,
        Category::VerifiedProtection,
        Category::Unsupported,
        Category::Info,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub category: Category,
    pub title: String,
    pub detail: String,
    /// What the finding is about (device path, pid, codec...).
    pub subject: String,
}

fn f(category: Category, subject: impl Into<String>, title: impl Into<String>, detail: impl Into<String>) -> Finding {
    Finding { category, subject: subject.into(), title: title.into(), detail: detail.into() }
}

pub fn comm(inv: &Inventory, pid: u32) -> String {
    inv.processes.find(pid).map(|p| p.comm.clone()).unwrap_or_else(|| "unknown process".into())
}

pub fn analyze(inv: &Inventory) -> Vec<Finding> {
    let mut out = Vec::new();
    // SAFETY: getuid never fails.
    let uid = unsafe { libc::getuid() };

    // --- Activity: kernel substream state (sees every process, any user) ---
    let mut active_pids = Vec::new();
    for s in inv.pcm_streams.iter().filter(|s| s.direction == Direction::Capture) {
        for sub in s.substreams.iter().filter(|x| x.is_open()) {
            let who = match sub.owner_pid {
                Some(p) => {
                    active_pids.push(p);
                    format!("pid {p} ({})", comm(inv, p))
                }
                None => "unknown pid".into(),
            };
            let title = if sub.is_running() {
                format!("Capture stream RUNNING on {} ({})", s.node_path(), s.name)
            } else {
                format!("Capture device open ({}) on {} ({})", sub.state, s.node_path(), s.name)
            };
            out.push(f(
                Category::DetectedActivity,
                s.node_path(),
                title,
                format!(
                    "Kernel substream {} of card {} device {} is in state {} owned by {}. Source: /proc/asound/card{}/pcm{}c/sub{}/status.",
                    sub.index, s.card, s.device, sub.state, who, s.card, s.device, sub.index
                ),
            ));
        }
    }
    for p in inv.processes.processes.iter().filter(|p| p.capture) {
        if active_pids.contains(&p.pid) {
            continue;
        }
        let nodes: Vec<&String> = p.nodes.iter().filter(|n| n.ends_with('c') && n.contains("pcm")).collect();
        out.push(f(
            Category::DetectedActivity,
            format!("pid {}", p.pid),
            format!("{} (pid {}) holds a capture device open", p.comm, p.pid),
            format!("Open file descriptors on {:?}. The stream may be idle; an open capture fd means it can record at any time.", nodes),
        ));
    }

    // --- Activity: PipeWire ---
    if let Some(g) = &inv.pipewire {
        for flow in g.capture_flows() {
            let srcs: Vec<String> = flow.sources.iter().map(|n| format!("{} [{}]", n.label(), n.media_class)).collect();
            let running = flow.stream.state == "running";
            let cat = if running { Category::DetectedActivity } else { Category::Info };
            let what = if flow.records_playback_monitor {
                "recording the system's PLAYBACK audio (sink monitor)"
            } else if srcs.is_empty() {
                "has a recording stream (not linked to a source)"
            } else {
                "recording"
            };
            out.push(f(
                cat,
                format!("pipewire node {}", flow.stream.id),
                format!("{} {} [{}]", flow.stream.label(), what, flow.stream.state),
                format!(
                    "PipeWire stream {} (media.class Stream/Input/Audio) linked from: {}. Binary: {}.",
                    flow.stream.id,
                    if srcs.is_empty() { "nothing".into() } else { srcs.join(", ") },
                    flow.stream.app_binary.clone().unwrap_or_else(|| "unknown".into())
                ),
            ));
        }
        for v in g.virtual_sources() {
            out.push(f(
                Category::Info,
                format!("pipewire node {}", v.id),
                format!("Virtual audio source present: {}", v.label()),
                format!(
                    "Not backed by hardware (media.class {}, factory {}). Virtual sources are commonly created by \
                     OBS, noise suppression, echo cancellation or loopback modules. Their content is whatever is \
                     routed into them.",
                    v.media_class,
                    v.factory.clone().unwrap_or_else(|| "unknown".into())
                ),
            ));
        }
    }

    // --- Device node permissions ---
    let capture_nodes: Vec<_> = inv.device_nodes.iter().filter(|n| n.kind == NodeKind::PcmCapture).collect();
    let open_to_me: Vec<_> = capture_nodes.iter().filter(|n| n.readable_by_me || n.writable_by_me).collect();
    if !capture_nodes.is_empty() {
        if open_to_me.is_empty() {
            out.push(f(
                Category::VerifiedProtection,
                "/dev/snd/pcm*c",
                format!("All {} ALSA capture nodes are inaccessible to uid {uid}", capture_nodes.len()),
                "access(2) — the kernel's own permission check — refuses read and write on every capture PCM node \
                 for this user. Unprivileged programs of this user cannot record through ALSA, PipeWire, \
                 PulseAudio or JACK. Root and members of a granted group/ACL are not covered by this check.",
            ));
        } else {
            for n in &open_to_me {
                out.push(f(
                    Category::PotentialExposure,
                    n.path.clone(),
                    format!("{} can be opened by uid {uid}", n.path),
                    format!(
                        "Permissions {}. Any program running as this user can record from this capture device. \
                         This is the normal desktop default; enable capture lockdown to change it.",
                        n.perm_string()
                    ),
                ));
            }
        }
        let root_only = capture_nodes.iter().filter(|n| n.root_only()).count();
        if root_only == capture_nodes.len() {
            out.push(f(
                Category::VerifiedProtection,
                "/dev/snd/pcm*c",
                "Capture nodes are root-only (no group, other or ACL access)",
                "Mode/owner/ACL inspection shows only root can open capture nodes, for every user on the system.",
            ));
        }
    }
    for n in inv.device_nodes.iter().filter(|n| n.kind == NodeKind::Hwdep) {
        // HDA codec hwdep nodes additionally require CAP_SYS_RAWIO at open()
        // (hda_hwdep_open() in sound/hda/common/hwdep.c), so file permissions
        // alone do not let an unprivileged user send verbs to an HDA codec.
        let is_hda = inv.codecs.iter().any(|c| c.hwdep_node.as_deref() == Some(n.path.as_str()));
        if n.readable_by_me || n.writable_by_me {
            if is_hda {
                out.push(f(
                    Category::Info,
                    n.path.clone(),
                    format!("{} (HDA codec command interface): file permissions allow uid {uid}", n.path),
                    format!(
                        "Permissions {}. The HDA driver additionally requires CAP_SYS_RAWIO to open this node \
                         (kernel source: hda_hwdep_open), so unprivileged processes still cannot send raw codec \
                         verbs. Codec-verb lockdown adds a second, file-permission layer.",
                        n.perm_string()
                    ),
                ));
            } else {
                out.push(f(
                    Category::PotentialExposure,
                    n.path.clone(),
                    format!("{} (hardware-dependent command interface) is accessible to uid {uid}", n.path),
                    format!(
                        "Permissions {}. This hwdep node is not an HDA codec; what it accepts depends on the \
                         driver and may include device configuration commands. Codec-verb lockdown makes it root-only.",
                        n.perm_string()
                    ),
                ));
            }
        } else if n.root_only() {
            out.push(f(
                Category::VerifiedProtection,
                n.path.clone(),
                format!("{} is root-only", n.path),
                "Unprivileged processes cannot open this hardware command interface.",
            ));
        }
    }

    // --- HDA codecs ---
    for c in &inv.codecs {
        let subject = format!("card {} codec {} ({})", c.card, c.address, c.name);
        let retaskable: Vec<String> = c
            .pins
            .iter()
            .filter(|p| p.exposure() == PinExposure::RetaskableOutput)
            .map(|p| format!("0x{:02x} {}", p.nid, p.def().describe()))
            .collect();
        if !retaskable.is_empty() {
            out.push(f(
                Category::PotentialExposure,
                subject.clone(),
                format!("{}: {} output jack(s) are input-capable in silicon", c.name, retaskable.len()),
                format!(
                    "Pins: {}. Their Pin Capabilities include input, so a root-level reconfiguration (sysfs \
                     user_pin_configs + reconfig{}, raw verbs via the hwdep node, or a firmware patch at boot) \
                     could turn a connected headphone/speaker into a microphone (the SPEAKE(a)R technique). On Linux \
                     each of these requires root (CAP_SYS_RAWIO for verbs, root-only sysfs files, boot config). \
                     They are currently configured as outputs. This is a hardware capability, not evidence of use.",
                    retaskable.join("; "),
                    if c.reconfig_interface { ", present on this kernel" } else { ", not present on this kernel" }
                ),
            ));
        }
        for p in &c.pins {
            if p.exposure() == PinExposure::OutputWithInputEnabled {
                out.push(f(
                    Category::DetectedConfiguration,
                    subject.clone(),
                    format!("{}: output pin 0x{:02x} ({}) has its input path enabled", c.name, p.nid, p.def().device_name()),
                    format!(
                        "Pin-ctls 0x{:02x} ({}). Some laptops legitimately enable input on a headphone jack for a \
                         combo headset microphone ('hp_mic'/'headset mic' modes). Verify against your hardware: \
                         a combo jack is expected; a pure line-out/speaker pin with input enabled is not.",
                        p.pinctl.unwrap_or(0),
                        crate::hda::pinctl_flags(p.pinctl.unwrap_or(0))
                    ),
                ));
            }
            if p.overridden() {
                let orig = p.driver_cfg.or(p.init_cfg).unwrap_or(0);
                let now = PinDefault(p.user_cfg.unwrap_or(0));
                let title = if PinDefault(orig).is_output_device() && now.is_input_device() {
                    format!("{}: OUTPUT jack 0x{:02x} retasked as INPUT ({}) by a user override", c.name, p.nid, now.device_name())
                } else {
                    format!("{}: pin 0x{:02x} has a user (root) override", c.name, p.nid)
                };
                out.push(f(
                    Category::DetectedConfiguration,
                    subject.clone(),
                    title,
                    format!(
                        "Default 0x{orig:08x} ({}) overridden with 0x{:08x} ({}) via user_pin_configs. Tools such as \
                         hdajackretask do this on request; if you did not make this change, investigate.",
                        PinDefault(orig).describe(),
                        p.user_cfg.unwrap_or(0),
                        PinDefault(p.user_cfg.unwrap_or(0)).describe()
                    ),
                ));
            }
        }
        if let Some(h) = &c.hints {
            out.push(f(Category::Info, subject.clone(), format!("{}: driver hints set", c.name), h.replace('\n', "; ")));
        }
        if !c.proc_available {
            out.push(f(
                Category::Unsupported,
                subject.clone(),
                format!("{}: pin capabilities unavailable", c.name),
                "/proc/asound codec dump not readable; input capability of pins cannot be assessed.",
            ));
        }
    }

    for b in &inv.hda_boot_patches {
        out.push(f(
            Category::DetectedConfiguration,
            "HDA boot configuration",
            "HD Audio firmware patch / boot-time pin override configured",
            format!(
                "{b}. A patch file can change jack (pin) configuration every boot, e.g. hdajackretask's \
                 'Install boot override'. Expected if you set it up; otherwise inspect the file."
            ),
        ));
    }

    // --- USB audio ---
    for u in &inv.usb_devices {
        let d = &u.descriptors;
        let subject = format!("USB {} {}", u.id_string(), u.display_name());
        let mics: Vec<String> = d.microphone_terminals().iter().map(|t| t.description.clone()).collect();
        out.push(f(
            Category::Info,
            subject.clone(),
            format!(
                "{}: UAC{} device, {} capture / {} playback stream endpoint(s)",
                u.display_name(),
                d.uac_version.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                d.capture_endpoints.len(),
                d.playback_endpoints.len()
            ),
            format!(
                "Firmware (bcdDevice) {}. Input terminals: {}. Microphone-type terminals: {}. ALSA card: {}. \
                 Facts from the device's USB descriptors as cached by the kernel.",
                u.firmware_string(),
                d.input_terminals.iter().map(|t| t.description.clone()).collect::<Vec<_>>().join(", "),
                if mics.is_empty() { "none declared".into() } else { mics.join(", ") },
                u.alsa_card.map(|c| c.to_string()).unwrap_or_else(|| "not bound".into())
            ),
        ));
        if !d.capture_endpoints.is_empty() && open_to_me.iter().any(|n| n.card.is_some() && n.card == u.alsa_card) {
            out.push(f(
                Category::PotentialExposure,
                subject.clone(),
                format!("{} can stream audio to this computer", u.display_name()),
                "The device declares isochronous IN (capture) endpoints and its ALSA capture node is accessible. \
                 Capture lockdown blocks the capture node while keeping playback.",
            ));
        }
        if !d.vendor_specific_interfaces.is_empty() {
            out.push(f(
                Category::Info,
                subject.clone(),
                format!("{}: vendor-specific USB interface(s) {:?}", u.display_name(), d.vendor_specific_interfaces),
                "Undocumented vendor protocol. AudioGuard never sends commands to it. Its capabilities cannot be \
                 determined without vendor documentation.",
            ));
        }
        if let Some(k) = &u.known {
            out.push(f(Category::Info, subject.clone(), format!("Device notes: {}", k.name), format!("{} {}", k.verification, k.notes.join(" "))));
        }
        for w in &d.parse_warnings {
            out.push(f(Category::Unsupported, subject.clone(), "USB descriptor parse warning", w.clone()));
        }
    }

    // --- Virtual / loopback kernel devices ---
    for c in &inv.cards {
        if c.driver == "Loopback" || c.driver == "Dummy" {
            out.push(f(
                Category::Info,
                format!("card {}", c.index),
                format!("Virtual ALSA card present: {} ({})", c.name, c.driver),
                "snd-aloop/snd-dummy cards are software devices. A loopback card lets one program capture what \
                 another plays into it.",
            ));
        }
    }

    // --- Software ---
    for p in &inv.processes.processes {
        if let Some(sw) = &p.software {
            if matches!(sw.as_str(), "OBS Studio" | "JACK server" | "Recording-capable tool" | "NDI tool") {
                out.push(f(
                    Category::Info,
                    format!("pid {}", p.pid),
                    format!("{sw} running: {} (pid {})", p.comm, p.pid),
                    "Running is not recording; see Detected activity for actual capture.",
                ));
            }
        }
        if p.ndi_loaded {
            out.push(f(
                Category::Info,
                format!("pid {}", p.pid),
                format!("NDI library loaded in {} (pid {})", p.comm, p.pid),
                "NDI sends audio/video over the local network. Check whether this process also captures audio.",
            ));
        }
    }

    // --- Mixer ---
    for m in &inv.mixers {
        if let Some(e) = &m.error {
            out.push(f(Category::Unsupported, format!("card {}", m.card), "Mixer controls not readable", e.clone()));
            continue;
        }
        for c in m.capture_switches() {
            if c.values.iter().any(|v| *v != 0) {
                out.push(f(
                    Category::Info,
                    format!("card {}", m.card),
                    format!("Hardware mixer: '{}' is ON (card {})", c.name, m.card),
                    "Mixer switches can be flipped by any audio-group/ACL user; they are not a security boundary.",
                ));
            }
        }
    }

    // --- Policies ---
    let (cfg_home, _) = policy::default_dirs();
    if policy::user_policy_active(&cfg_home) {
        match &inv.pipewire {
            Some(g) => {
                let live: Vec<_> = g.nodes.iter().filter(|n| n.name.starts_with("alsa_input.") && !n.disabled).collect();
                if live.is_empty() {
                    out.push(f(
                        Category::VerifiedProtection,
                        "WirePlumber",
                        "Playback-only mode in effect in PipeWire",
                        "The AudioGuard WirePlumber policy is installed and no ALSA capture node is present in the \
                         PipeWire graph. Applications using PipeWire/PulseAudio/JACK-on-PipeWire see no microphones. \
                         Direct ALSA access is not covered; see capture lockdown.",
                    ));
                } else {
                    out.push(f(
                        Category::DetectedConfiguration,
                        "WirePlumber",
                        "Playback-only policy installed but not in effect",
                        format!("{} ALSA capture node(s) still present in PipeWire. Restart WirePlumber.", live.len()),
                    ));
                }
            }
            None => out.push(f(
                Category::Unsupported,
                "WirePlumber",
                "Playback-only policy installed; effect not verifiable",
                "PipeWire graph unavailable, so AudioGuard cannot confirm the policy is active.",
            )),
        }
    }
    let sys = policy::system_policy_status();
    if sys.capture_rule == FileState::Modified || sys.codec_rule == FileState::Modified {
        out.push(f(
            Category::DetectedConfiguration,
            policy::UDEV_RULES_DIR,
            "AudioGuard udev rule modified outside AudioGuard",
            "A file with AudioGuard's rule name exists but its content differs from what AudioGuard installs.",
        ));
    }
    if sys.capture_rule == FileState::Installed && capture_nodes.iter().any(|n| !n.root_only()) {
        out.push(f(
            Category::DetectedConfiguration,
            "/dev/snd/pcm*c",
            "Capture lockdown rule installed but some capture nodes are not root-only",
            "Re-run `sudo audioguard-priv lock-capture` or check for other udev rules/ACL tools overriding it.",
        ));
    }

    // --- Limitations ---
    if inv.cards.is_empty() {
        out.push(f(Category::Unsupported, "ALSA", "No ALSA sound cards visible", inv.notes.join(" ")));
    }
    if let Some(e) = &inv.pipewire_error {
        out.push(f(Category::Unsupported, "PipeWire", "PipeWire graph not inspected", e.clone()));
    }
    if inv.processes.inaccessible_pids > 0 {
        out.push(f(
            Category::Unsupported,
            "processes",
            format!("{} processes not inspectable without root", inv.processes.inaccessible_pids),
            "Their open files cannot be listed. Kernel substream status above still shows capture by any process.",
        ));
    }

    out.sort_by_key(|x| x.category);
    out
}

pub fn counts(findings: &[Finding]) -> Vec<(Category, usize)> {
    Category::ALL.iter().map(|c| (*c, findings.iter().filter(|x| x.category == *c).count())).collect()
}
