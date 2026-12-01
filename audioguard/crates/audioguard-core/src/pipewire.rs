// SPDX-License-Identifier: GPL-2.0-or-later
//! PipeWire graph inspection via `pw-dump` (read-only JSON snapshot over the
//! local PipeWire UNIX socket). Also covers PulseAudio clients served by
//! `pipewire-pulse` and JACK clients served by `pipewire-jack`, since both
//! appear as PipeWire nodes.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwNode {
    pub id: u64,
    pub name: String,
    pub description: String,
    pub media_class: String,
    pub state: String,
    pub app_name: Option<String>,
    pub app_pid: Option<u32>,
    pub app_binary: Option<String>,
    pub device_api: Option<String>,
    pub factory: Option<String>,
    pub disabled: bool,
}

impl PwNode {
    /// A recording stream created by an application.
    pub fn is_capture_stream(&self) -> bool {
        self.media_class == "Stream/Input/Audio"
    }
    pub fn is_source(&self) -> bool {
        self.media_class.starts_with("Audio/Source") || self.media_class == "Audio/Duplex"
    }
    pub fn is_sink(&self) -> bool {
        self.media_class.starts_with("Audio/Sink") || self.media_class == "Audio/Duplex"
    }
    /// A source that is not backed by real hardware (null sink, loopback,
    /// virtual mic, network or filter-chain source).
    pub fn is_virtual_source(&self) -> bool {
        self.is_source()
            && (self.media_class.contains("Virtual")
                || self.device_api.is_none()
                || self.factory.as_deref().map(|f| f.contains("null") || f.contains("loopback")).unwrap_or(false))
    }
    pub fn label(&self) -> String {
        let base = if !self.description.is_empty() { &self.description } else { &self.name };
        match (&self.app_name, self.app_pid) {
            (Some(a), Some(p)) => format!("{a} (pid {p})"),
            (Some(a), None) => a.clone(),
            _ => base.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwLink {
    pub id: u64,
    pub output_node: u64,
    pub input_node: u64,
    pub state: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwGraph {
    pub nodes: Vec<PwNode>,
    pub links: Vec<PwLink>,
    /// `core` info: server version string if present.
    pub server_version: Option<String>,
}

/// One application recording stream and where its audio comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureFlow {
    pub stream: PwNode,
    pub sources: Vec<PwNode>,
    /// The stream records a sink's monitor, i.e. the system's playback audio.
    pub records_playback_monitor: bool,
}

impl PwGraph {
    pub fn node(&self, id: u64) -> Option<&PwNode> {
        self.nodes.iter().find(|n| n.id == id)
    }
    pub fn capture_flows(&self) -> Vec<CaptureFlow> {
        let mut out = Vec::new();
        for s in self.nodes.iter().filter(|n| n.is_capture_stream()) {
            let mut sources: Vec<PwNode> = Vec::new();
            for l in self.links.iter().filter(|l| l.input_node == s.id) {
                if let Some(n) = self.node(l.output_node) {
                    if !sources.iter().any(|x| x.id == n.id) {
                        sources.push(n.clone());
                    }
                }
            }
            let records_playback_monitor = sources.iter().any(|n| n.is_sink() && !n.is_source());
            out.push(CaptureFlow { stream: s.clone(), sources, records_playback_monitor });
        }
        out
    }
    pub fn virtual_sources(&self) -> Vec<&PwNode> {
        self.nodes.iter().filter(|n| n.is_virtual_source()).collect()
    }
}

fn s(props: &Value, k: &str) -> Option<String> {
    match props.get(k)? {
        Value::String(v) => Some(v.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn parse(json: &str) -> Result<PwGraph, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("pw-dump JSON: {e}"))?;
    let arr = v.as_array().ok_or("pw-dump output is not a JSON array")?;
    let mut g = PwGraph::default();
    for obj in arr {
        let ty = obj.get("type").and_then(Value::as_str).unwrap_or("");
        let id = obj.get("id").and_then(Value::as_u64).unwrap_or(0);
        let info = obj.get("info").cloned().unwrap_or(Value::Null);
        let props = info.get("props").cloned().unwrap_or(Value::Null);
        match ty {
            "PipeWire:Interface:Node" => {
                g.nodes.push(PwNode {
                    id,
                    name: s(&props, "node.name").unwrap_or_default(),
                    description: s(&props, "node.description").or_else(|| s(&props, "media.name")).unwrap_or_default(),
                    media_class: s(&props, "media.class").unwrap_or_default(),
                    state: info.get("state").and_then(Value::as_str).unwrap_or("unknown").to_string(),
                    app_name: s(&props, "application.name"),
                    app_pid: s(&props, "application.process.id").and_then(|p| p.parse().ok()),
                    app_binary: s(&props, "application.process.binary"),
                    device_api: s(&props, "device.api").or_else(|| s(&props, "api.alsa.path").map(|_| "alsa".into())),
                    factory: s(&props, "factory.name"),
                    disabled: s(&props, "node.disabled").as_deref() == Some("true"),
                });
            }
            "PipeWire:Interface:Link" => {
                let on = info.get("output-node-id").and_then(Value::as_u64);
                let inn = info.get("input-node-id").and_then(Value::as_u64);
                if let (Some(o), Some(i)) = (on, inn) {
                    g.links.push(PwLink {
                        id,
                        output_node: o,
                        input_node: i,
                        state: info.get("state").and_then(Value::as_str).unwrap_or("unknown").to_string(),
                    });
                }
            }
            "PipeWire:Interface:Core" => {
                g.server_version = info.get("version").and_then(Value::as_str).map(|s| s.to_string());
            }
            _ => {}
        }
    }
    Ok(g)
}

pub fn from_file(p: &std::path::Path) -> Result<PwGraph, String> {
    let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    parse(&t)
}

/// Run `pw-dump` (no arguments, read-only) with a timeout.
pub fn from_pw_dump() -> Result<PwGraph, String> {
    let mut child = Command::new("pw-dump")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("pw-dump not available: {e}"))?;
    let mut out = child.stdout.take().ok_or("no stdout")?;
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = out.read_to_string(&mut buf);
        buf
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > Duration::from_secs(5) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("pw-dump timed out (is PipeWire running?)".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let buf = reader.join().map_err(|_| "reader thread panicked")?;
    if buf.trim().is_empty() {
        return Err("pw-dump produced no output (PipeWire not running for this user?)".into());
    }
    parse(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    pub const SAMPLE: &str = include_str!("../../../tests/fixtures/pw-dump.json");

    #[test]
    fn parse_sample() {
        let g = parse(SAMPLE).unwrap();
        let flows = g.capture_flows();
        assert_eq!(flows.len(), 2);
        let ff = flows.iter().find(|f| f.stream.app_name.as_deref() == Some("Firefox")).unwrap();
        assert_eq!(ff.stream.app_pid, Some(4242));
        assert_eq!(ff.sources[0].name, "alsa_input.pci-0000_00_1f.3.analog-stereo");
        assert!(!ff.records_playback_monitor);
        let obs = flows.iter().find(|f| f.stream.app_name.as_deref() == Some("OBS")).unwrap();
        assert!(obs.records_playback_monitor);
        let v = g.virtual_sources();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "virtual-mic");
    }

    #[test]
    fn bad_json() {
        assert!(parse("{").is_err());
        assert!(parse("{}").is_err());
    }
}
