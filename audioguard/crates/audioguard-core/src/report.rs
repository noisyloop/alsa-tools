// SPDX-License-Identifier: GPL-2.0-or-later
//! Plain-text rendering shared by the CLI and the GUI's "Hardware report" export.
use crate::findings::{counts, Category, Finding};
use crate::hda::{pincap_flags, pinctl_flags};
use crate::Inventory;
use std::fmt::Write;

pub fn findings_text(findings: &[Finding]) -> String {
    let mut s = String::new();
    for (cat, n) in counts(findings) {
        let _ = writeln!(s, "  {:<24} {n}", cat.label());
    }
    for cat in Category::ALL {
        let items: Vec<_> = findings.iter().filter(|f| f.category == cat).collect();
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(s, "\n== {} ==\n   ({})", cat.label(), cat.explanation());
        for f in items {
            let _ = writeln!(s, "\n * {}\n   [{}]\n   {}", f.title, f.subject, wrap(&f.detail, 90, "   "));
        }
    }
    s
}

pub fn wrap(text: &str, width: usize, indent: &str) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for w in text.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + w.len() > width {
            out.push_str(&line);
            out.push('\n');
            out.push_str(indent);
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(w);
    }
    out.push_str(&line);
    out
}

pub fn codecs_text(inv: &Inventory) -> String {
    let mut s = String::new();
    if inv.codecs.is_empty() {
        s.push_str("No HD Audio codecs found.\n");
    }
    for c in &inv.codecs {
        let _ = writeln!(
            s,
            "Card {} codec {}: {}  vendor {}  subsystem {}  reconfig-interface: {}  hwdep: {}",
            c.card,
            c.address,
            c.name,
            c.vendor_id.map(|v| format!("0x{v:08x}")).unwrap_or_else(|| "?".into()),
            c.subsystem_id.map(|v| format!("0x{v:08x}")).unwrap_or_else(|| "?".into()),
            if c.reconfig_interface { "yes" } else { "no" },
            c.hwdep_node.clone().unwrap_or_else(|| "none".into())
        );
        let _ = writeln!(s, "  {:<5} {:<10} {:<40} {:<26} {:<12} {:<10} {}", "NID", "Default", "Decoded", "Capabilities", "Current", "Override", "Assessment");
        for p in &c.pins {
            let _ = writeln!(
                s,
                "  0x{:02x}  0x{:08x} {:<40} {:<26} {:<12} {:<10} {:?}",
                p.nid,
                p.default_cfg,
                p.def().describe(),
                p.pincap.map(|c| pincap_flags(c).join(" ")).unwrap_or_else(|| "?".into()),
                p.pinctl.map(pinctl_flags).unwrap_or_else(|| "?".into()),
                p.user_cfg.map(|u| format!("0x{u:08x}")).unwrap_or_else(|| "-".into()),
                p.exposure()
            );
        }
        s.push('\n');
    }
    s
}

pub fn usb_text(inv: &Inventory) -> String {
    let mut s = String::new();
    if inv.usb_devices.is_empty() {
        s.push_str("No USB audio devices found.\n");
    }
    for u in &inv.usb_devices {
        let d = &u.descriptors;
        let _ = writeln!(s, "{} [{}] at {}  firmware {}  ALSA card {}", u.display_name(), u.id_string(), u.sysfs_name, u.firmware_string(),
            u.alsa_card.map(|c| c.to_string()).unwrap_or_else(|| "-".into()));
        let _ = writeln!(s, "  USB Audio Class: {}", d.uac_version.map(|v| format!("{v}.0")).unwrap_or_else(|| "unknown".into()));
        let _ = writeln!(s, "  AudioControl interfaces: {:?}  AudioStreaming interfaces: {:?}", d.control_interfaces, d.streaming_interfaces);
        for e in &d.capture_endpoints {
            let _ = writeln!(s, "  CAPTURE  ep 0x{:02x} intf {} alt {} maxpacket {}", e.address, e.interface, e.alt_setting, e.max_packet);
        }
        for e in &d.playback_endpoints {
            let _ = writeln!(s, "  PLAYBACK ep 0x{:02x} intf {} alt {} maxpacket {}", e.address, e.interface, e.alt_setting, e.max_packet);
        }
        for t in &d.input_terminals {
            let _ = writeln!(s, "  Input terminal {}: {}", t.id, t.description);
        }
        for t in &d.output_terminals {
            let _ = writeln!(s, "  Output terminal {}: {}", t.id, t.description);
        }
        let _ = writeln!(s, "  MIDI: {}  HID: {}  vendor-specific interfaces: {:?}", d.midi, d.hid, d.vendor_specific_interfaces);
        if !u.deauthorized_interfaces.is_empty() {
            let _ = writeln!(s, "  Deauthorized interfaces: {:?}", u.deauthorized_interfaces);
        }
        if let Some(k) = &u.known {
            let _ = writeln!(s, "  Notes ({}):\n    {}", k.name, wrap(&k.verification, 88, "    "));
            for n in &k.notes {
                let _ = writeln!(s, "    - {}", wrap(n, 86, "      "));
            }
        }
        s.push('\n');
    }
    s
}

pub fn nodes_text(inv: &Inventory) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{:<24} {:<13} {:<36} {}", "Node", "Kind", "Permissions", "Me (r/w)");
    for n in &inv.device_nodes {
        let _ = writeln!(
            s,
            "{:<24} {:<13} {:<36} {}{}",
            n.path,
            format!("{:?}", n.kind),
            n.perm_string(),
            if n.readable_by_me { 'r' } else { '-' },
            if n.writable_by_me { 'w' } else { '-' }
        );
    }
    s
}

pub fn processes_text(inv: &Inventory) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "Kernel capture substreams:");
    let mut any = false;
    for p in inv.pcm_streams.iter().filter(|p| p.direction == crate::alsa::Direction::Capture) {
        for sub in p.substreams.iter().filter(|x| x.is_open()) {
            any = true;
            let _ = writeln!(s, "  {} sub{} {} owner pid {:?} ({})", p.node_path(), sub.index, sub.state, sub.owner_pid,
                sub.owner_pid.map(|x| crate::findings::comm(inv, x)).unwrap_or_default());
        }
    }
    if !any {
        let _ = writeln!(s, "  none open");
    }
    let _ = writeln!(s, "\nProcesses with audio device nodes open / known audio software:");
    for p in &inv.processes.processes {
        let _ = writeln!(
            s,
            "  {:>7} {:<16} {}{}{}{} {} {}",
            p.pid,
            p.comm,
            if p.capture { "CAPTURE " } else { "" },
            if p.playback { "playback " } else { "" },
            if p.hwdep { "hwdep " } else { "" },
            if p.control { "control " } else { "" },
            p.software.clone().unwrap_or_default(),
            if p.ndi_loaded { "[NDI]" } else { "" }
        );
    }
    let _ = writeln!(s, "  ({} processes scanned, {} not inspectable without root)", inv.processes.total_pids, inv.processes.inaccessible_pids);
    s
}

pub fn routing_text(inv: &Inventory) -> String {
    let mut s = String::new();
    match &inv.pipewire {
        None => {
            let _ = writeln!(s, "PipeWire: not inspected ({})", inv.pipewire_error.clone().unwrap_or_default());
        }
        Some(g) => {
            let _ = writeln!(s, "PipeWire {}: {} nodes, {} links", g.server_version.clone().unwrap_or_default(), g.nodes.len(), g.links.len());
            let _ = writeln!(s, "\nCapture flows (source -> recording application):");
            let flows = g.capture_flows();
            if flows.is_empty() {
                let _ = writeln!(s, "  none");
            }
            for fl in flows {
                let src: Vec<String> = fl.sources.iter().map(|n| n.label()).collect();
                let _ = writeln!(s, "  [{}] {} <- {}{}", fl.stream.state, fl.stream.label(), if src.is_empty() { "(unlinked)".into() } else { src.join(", ") },
                    if fl.records_playback_monitor { "  (PLAYBACK MONITOR)" } else { "" });
            }
            let _ = writeln!(s, "\nSources:");
            for n in g.nodes.iter().filter(|n| n.is_source()) {
                let _ = writeln!(s, "  [{}] {} ({}){}{}", n.state, n.label(), n.media_class, if n.is_virtual_source() { " VIRTUAL" } else { "" }, if n.disabled { " DISABLED" } else { "" });
            }
            let _ = writeln!(s, "\nSinks:");
            for n in g.nodes.iter().filter(|n| n.is_sink()) {
                let _ = writeln!(s, "  [{}] {} ({})", n.state, n.label(), n.media_class);
            }
        }
    }
    let _ = writeln!(s, "\nAudio kernel modules: {}", inv.audio_modules.join(" "));
    s
}

pub fn full_report(inv: &Inventory, findings: &[Finding]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "AudioGuard hardware capability report");
    let _ = writeln!(s, "Generated {} (root {})", crate::eventlog::fmt_ts(inv.generated_at), inv.root);
    let _ = writeln!(s, "This report is produced locally from /proc, /sys and /dev metadata. It contains no audio.\n");
    let _ = writeln!(s, "--- Findings ---\n{}", findings_text(findings));
    let _ = writeln!(s, "\n--- Sound cards ---");
    for c in &inv.cards {
        let _ = writeln!(s, "  {} [{}] {} - {}{}", c.index, c.id, c.driver, c.name, c.usb_id.as_ref().map(|u| format!(" (usb {u})")).unwrap_or_default());
    }
    let _ = writeln!(s, "\n--- PCM streams ---");
    for p in &inv.pcm_streams {
        let _ = writeln!(s, "  {} {:?} {}", p.node_path(), p.direction, p.name);
    }
    let _ = writeln!(s, "\n--- HD Audio codecs ---\n{}", codecs_text(inv));
    let _ = writeln!(s, "Boot-time HDA patches: {}\n", if inv.hda_boot_patches.is_empty() { "none found".into() } else { inv.hda_boot_patches.join("; ") });
    let _ = writeln!(s, "--- USB audio devices ---\n{}", usb_text(inv));
    let _ = writeln!(s, "--- Device nodes ---\n{}", nodes_text(inv));
    let _ = writeln!(s, "\n--- Processes ---\n{}", processes_text(inv));
    let _ = writeln!(s, "\n--- Routing ---\n{}", routing_text(inv));
    if !inv.notes.is_empty() {
        let _ = writeln!(s, "\n--- Inspection limitations ---");
        for n in &inv.notes {
            let _ = writeln!(s, "  - {}", wrap(n, 90, "    "));
        }
    }
    s
}
