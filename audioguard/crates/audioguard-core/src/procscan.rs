// SPDX-License-Identifier: GPL-2.0-or-later
//! Which processes hold audio device nodes open, and which known audio /
//! recording software is running. Reads `/proc/<pid>/{fd,comm,exe,maps}` only.
use crate::alsa::{classify_node, NodeKind};
use crate::paths::SysRoot;
use crate::util::{list_dir, read_trim};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioProcess {
    pub pid: u32,
    pub comm: String,
    pub exe: Option<String>,
    pub nodes: Vec<String>,
    pub capture: bool,
    pub playback: bool,
    pub hwdep: bool,
    pub control: bool,
    /// Category of known audio software (e.g. "PipeWire daemon", "OBS Studio").
    pub software: Option<String>,
    pub ndi_loaded: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessScan {
    /// Processes that hold any `/dev/snd` node open or are known audio software.
    pub processes: Vec<AudioProcess>,
    pub total_pids: usize,
    /// Processes whose fd table could not be read (other users, without root).
    pub inaccessible_pids: usize,
}

impl ProcessScan {
    pub fn find(&self, pid: u32) -> Option<&AudioProcess> {
        self.processes.iter().find(|p| p.pid == pid)
    }
}

/// Classify well-known audio software by `comm` (max 15 chars) / exe basename.
pub fn classify_software(comm: &str, exe: Option<&str>) -> Option<&'static str> {
    let base = exe.and_then(|e| e.rsplit('/').next()).unwrap_or(comm);
    let name = if base.is_empty() { comm } else { base };
    Some(match name {
        "pipewire" => "PipeWire daemon",
        "pipewire-pulse" => "PipeWire PulseAudio server",
        "wireplumber" | "pipewire-media-session" => "PipeWire session manager",
        "pulseaudio" => "PulseAudio daemon",
        "jackd" | "jackdbus" => "JACK server",
        "obs" | "obs-studio" => "OBS Studio",
        "arecord" | "parecord" | "pw-record" | "pw-cat" | "rec" | "sox" | "ffmpeg" | "audacity" | "gst-launch-1.0" => {
            "Recording-capable tool"
        }
        "ndi-record" | "ndi-monitor" | "NDIMonitor" => "NDI tool",
        _ => return None,
    })
}

pub fn scan(root: &SysRoot) -> ProcessScan {
    let mut scan = ProcessScan::default();
    // SAFETY: getpid never fails.
    let me = unsafe { libc::getpid() } as u32;
    for entry in list_dir(&root.path("/proc")) {
        let Ok(pid) = entry.parse::<u32>() else { continue };
        if pid == me && root.is_host() {
            continue;
        }
        scan.total_pids += 1;
        let pdir = root.path(&format!("/proc/{pid}"));
        let comm = read_trim(&pdir.join("comm")).unwrap_or_default();
        let exe = std::fs::read_link(pdir.join("exe")).ok().map(|p| p.display().to_string());
        let mut nodes = Vec::new();
        match std::fs::read_dir(pdir.join("fd")) {
            Ok(rd) => {
                for fd in rd.flatten() {
                    if let Ok(target) = std::fs::read_link(fd.path()) {
                        let t = target.display().to_string();
                        if t.starts_with("/dev/snd/") && !nodes.contains(&t) {
                            nodes.push(t);
                        }
                    }
                }
            }
            Err(_) => {
                scan.inaccessible_pids += 1;
            }
        }
        let software = classify_software(&comm, exe.as_deref()).map(|s| s.to_string());
        let ndi_loaded = std::fs::read_to_string(pdir.join("maps"))
            .map(|m| m.contains("libndi"))
            .unwrap_or(false);
        if nodes.is_empty() && software.is_none() && !ndi_loaded {
            continue;
        }
        nodes.sort();
        let kinds: Vec<NodeKind> = nodes.iter().map(|n| classify_node(n.trim_start_matches("/dev/snd/")).0).collect();
        scan.processes.push(AudioProcess {
            pid,
            comm,
            exe,
            capture: kinds.contains(&NodeKind::PcmCapture),
            playback: kinds.contains(&NodeKind::PcmPlayback),
            hwdep: kinds.contains(&NodeKind::Hwdep),
            control: kinds.contains(&NodeKind::Control),
            nodes,
            software,
            ndi_loaded,
        });
    }
    scan.processes.sort_by_key(|p| p.pid);
    scan
}

/// Name of a process (comm) from procfs, for annotating PIDs found elsewhere.
pub fn comm_of(root: &SysRoot, pid: u32) -> Option<String> {
    read_trim(&root.path(&format!("/proc/{pid}/comm")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn software() {
        assert_eq!(classify_software("obs", Some("/usr/bin/obs")), Some("OBS Studio"));
        assert_eq!(classify_software("jackd", None), Some("JACK server"));
        assert_eq!(classify_software("bash", Some("/usr/bin/bash")), None);
    }
}
