// SPDX-License-Identifier: GPL-2.0-or-later
//! USB Audio Class descriptor inspection (read-only).
//!
//! Reads `/sys/bus/usb/devices/*/descriptors`, the raw descriptors the kernel
//! cached at enumeration time. No USB request is sent to the device.
//!
//! References: USB Device Class Definition for Audio Devices 1.0 (1998),
//! 2.0 (2006) and 3.0 (2016); USB Audio Terminal Types 1.0/2.0.
use crate::alsa::Card;
use crate::devices::{self, KnownDevice};
use crate::paths::SysRoot;
use crate::util::{list_dir, read_trim};
use serde::{Deserialize, Serialize};

pub const CLASS_AUDIO: u8 = 0x01;
pub const SUBCLASS_AUDIOCONTROL: u8 = 0x01;
pub const SUBCLASS_AUDIOSTREAMING: u8 = 0x02;
pub const SUBCLASS_MIDISTREAMING: u8 = 0x03;
pub const CLASS_HID: u8 = 0x03;
pub const CLASS_VENDOR: u8 = 0xff;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Terminal {
    pub id: u8,
    pub terminal_type: u16,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEndpoint {
    pub interface: u8,
    pub alt_setting: u8,
    pub address: u8,
    pub max_packet: u16,
    /// 0 = data, 1 = explicit feedback, 2 = implicit feedback data
    pub usage: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorSummary {
    /// 1, 2 or 3 (from the AudioControl interface protocol), if present.
    pub uac_version: Option<u8>,
    pub control_interfaces: Vec<u8>,
    pub streaming_interfaces: Vec<u8>,
    /// Isochronous IN data endpoints (device -> host): audio capture.
    pub capture_endpoints: Vec<StreamEndpoint>,
    /// Isochronous OUT data endpoints (host -> device): audio playback.
    pub playback_endpoints: Vec<StreamEndpoint>,
    pub input_terminals: Vec<Terminal>,
    pub output_terminals: Vec<Terminal>,
    pub midi: bool,
    pub hid: bool,
    pub vendor_specific_interfaces: Vec<u8>,
    pub parse_warnings: Vec<String>,
}

impl DescriptorSummary {
    pub fn is_audio(&self) -> bool {
        !self.control_interfaces.is_empty() || !self.streaming_interfaces.is_empty() || self.midi
    }
    /// Input terminals that are physical acoustic sources (microphones, headsets...).
    pub fn microphone_terminals(&self) -> Vec<&Terminal> {
        self.input_terminals.iter().filter(|t| matches!(t.terminal_type >> 8, 0x02 | 0x04)).collect()
    }
}

pub fn terminal_type_name(t: u16) -> String {
    let s = match t {
        0x0100 => "USB Undefined",
        0x0101 => "USB Streaming",
        0x01ff => "USB Vendor Specific",
        0x0200 => "Input Undefined",
        0x0201 => "Microphone",
        0x0202 => "Desktop Microphone",
        0x0203 => "Personal Microphone",
        0x0204 => "Omni-directional Microphone",
        0x0205 => "Microphone Array",
        0x0206 => "Processing Microphone Array",
        0x0300 => "Output Undefined",
        0x0301 => "Speaker",
        0x0302 => "Headphones",
        0x0303 => "Head Mounted Display Audio",
        0x0304 => "Desktop Speaker",
        0x0305 => "Room Speaker",
        0x0306 => "Communication Speaker",
        0x0307 => "Low Frequency Effects Speaker",
        0x0400 => "Bi-directional Undefined",
        0x0401 => "Handset",
        0x0402 => "Headset",
        0x0403 => "Speakerphone (no echo reduction)",
        0x0404 => "Echo-suppressing Speakerphone",
        0x0405 => "Echo-canceling Speakerphone",
        0x0500..=0x05ff => "Telephony",
        0x0600 => "External Undefined",
        0x0601 => "Analog Connector",
        0x0602 => "Digital Audio Interface",
        0x0603 => "Line Connector",
        0x0604 => "Legacy Audio Connector",
        0x0605 => "S/PDIF Interface",
        0x0606 => "1394 DA Stream",
        0x0607 => "1394 DV Stream Soundtrack",
        0x0700..=0x07ff => "Embedded Function",
        _ => "Unknown",
    };
    format!("{s} (0x{t:04x})")
}

/// Parse a raw descriptor blob (device descriptor followed by configuration
/// descriptors, as found in sysfs `descriptors`).
pub fn parse_descriptors(buf: &[u8]) -> DescriptorSummary {
    let mut s = DescriptorSummary::default();
    let mut i = 0usize;
    // Current interface: (number, alt, class, subclass, protocol)
    let mut cur: Option<(u8, u8, u8, u8, u8)> = None;
    while i + 2 <= buf.len() {
        let len = buf[i] as usize;
        let ty = buf[i + 1];
        if len < 2 || i + len > buf.len() {
            s.parse_warnings.push(format!("truncated or malformed descriptor at offset {i}"));
            break;
        }
        let d = &buf[i..i + len];
        match ty {
            0x04 if len >= 9 => {
                let (num, alt, class, sub, proto) = (d[2], d[3], d[5], d[6], d[7]);
                cur = Some((num, alt, class, sub, proto));
                let push = |v: &mut Vec<u8>, n: u8| {
                    if !v.contains(&n) {
                        v.push(n)
                    }
                };
                match (class, sub) {
                    (CLASS_AUDIO, SUBCLASS_AUDIOCONTROL) => {
                        push(&mut s.control_interfaces, num);
                        s.uac_version = Some(match proto {
                            0x20 => 2,
                            0x30 => 3,
                            _ => 1,
                        });
                    }
                    (CLASS_AUDIO, SUBCLASS_AUDIOSTREAMING) => push(&mut s.streaming_interfaces, num),
                    (CLASS_AUDIO, SUBCLASS_MIDISTREAMING) => s.midi = true,
                    (CLASS_HID, _) => s.hid = true,
                    (CLASS_VENDOR, _) => push(&mut s.vendor_specific_interfaces, num),
                    _ => {}
                }
            }
            0x24 => {
                // Class-specific interface descriptor
                if let Some((_, _, CLASS_AUDIO, SUBCLASS_AUDIOCONTROL, _)) = cur {
                    if len >= 6 {
                        let subtype = d[2];
                        let id = d[3];
                        let tt = u16::from_le_bytes([d[4], d[5]]);
                        let t = Terminal { id, terminal_type: tt, description: terminal_type_name(tt) };
                        match subtype {
                            0x02 => s.input_terminals.push(t),
                            0x03 => s.output_terminals.push(t),
                            _ => {}
                        }
                    }
                }
            }
            0x05 if len >= 7 => {
                if let Some((num, alt, CLASS_AUDIO, SUBCLASS_AUDIOSTREAMING, _)) = cur {
                    let addr = d[2];
                    let attrs = d[3];
                    let transfer = attrs & 0x3;
                    let usage = (attrs >> 4) & 0x3;
                    let max_packet = u16::from_le_bytes([d[4], d[5]]) & 0x7ff;
                    if transfer == 1 && usage != 1 {
                        let ep = StreamEndpoint { interface: num, alt_setting: alt, address: addr, max_packet, usage };
                        if addr & 0x80 != 0 {
                            s.capture_endpoints.push(ep);
                        } else {
                            s.playback_endpoints.push(ep);
                        }
                    }
                }
            }
            _ => {}
        }
        i += len;
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbAudioDevice {
    pub sysfs_name: String,
    pub vendor_id: u16,
    pub product_id: u16,
    /// bcdDevice: device release number, usually the firmware revision.
    pub bcd_device: Option<u16>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub speed_mbps: Option<String>,
    pub alsa_card: Option<u32>,
    pub descriptors: DescriptorSummary,
    pub known: Option<KnownDevice>,
    /// Some USB interfaces are deauthorized (`authorized` = 0).
    pub deauthorized_interfaces: Vec<String>,
}

impl UsbAudioDevice {
    pub fn id_string(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor_id, self.product_id)
    }
    pub fn firmware_string(&self) -> String {
        match self.bcd_device {
            Some(b) => format!("{:x}.{:02x}", b >> 8, b & 0xff),
            None => "unknown".into(),
        }
    }
    pub fn display_name(&self) -> String {
        let n = format!(
            "{} {}",
            self.manufacturer.clone().unwrap_or_default(),
            self.product.clone().unwrap_or_default()
        );
        let n = n.trim();
        if n.is_empty() { self.id_string() } else { n.to_string() }
    }
}

fn hex16(s: Option<String>) -> Option<u16> {
    s.and_then(|v| u16::from_str_radix(v.trim(), 16).ok())
}

pub fn read_usb_audio_devices(root: &SysRoot, cards: &[Card]) -> Vec<UsbAudioDevice> {
    let base = root.path("/sys/bus/usb/devices");
    let mut out = Vec::new();
    for name in list_dir(&base) {
        if name.contains(':') {
            continue; // interface directories
        }
        let dir = base.join(&name);
        let Ok(raw) = std::fs::read(dir.join("descriptors")) else { continue };
        let summary = parse_descriptors(&raw);
        if !summary.is_audio() {
            continue;
        }
        let (Some(vid), Some(pid)) = (hex16(read_trim(&dir.join("idVendor"))), hex16(read_trim(&dir.join("idProduct"))))
        else {
            continue;
        };
        let busnum: Option<u32> = read_trim(&dir.join("busnum")).and_then(|s| s.parse().ok());
        let devnum: Option<u32> = read_trim(&dir.join("devnum")).and_then(|s| s.parse().ok());
        let idstr = format!("{vid:04x}:{pid:04x}");
        let alsa_card = cards
            .iter()
            .find(|c| {
                let bus_ok = match (&c.usb_bus, busnum, devnum) {
                    (Some(b), Some(bn), Some(dn)) => *b == format!("{bn:03}/{dn:03}"),
                    _ => true,
                };
                c.usb_id.as_deref() == Some(idstr.as_str()) && bus_ok
            })
            .map(|c| c.index);
        let mut deauth = Vec::new();
        for intf in list_dir(&base) {
            if intf.starts_with(&format!("{name}:")) && read_trim(&base.join(&intf).join("authorized")).as_deref() == Some("0") {
                deauth.push(intf);
            }
        }
        out.push(UsbAudioDevice {
            sysfs_name: name.clone(),
            vendor_id: vid,
            product_id: pid,
            bcd_device: hex16(read_trim(&dir.join("bcdDevice"))),
            manufacturer: read_trim(&dir.join("manufacturer")),
            product: read_trim(&dir.join("product")),
            speed_mbps: read_trim(&dir.join("speed")),
            alsa_card,
            known: devices::lookup(vid, pid),
            descriptors: summary,
            deauthorized_interfaces: deauth,
        });
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a small synthetic UAC2 descriptor set: one microphone input
    /// terminal, one headphone output terminal, one playback and one capture
    /// streaming interface, plus an explicit feedback endpoint.
    pub fn synthetic_uac2() -> Vec<u8> {
        let mut b = vec![];
        // Device descriptor (18 bytes)
        b.extend([18, 1, 0x00, 0x02, 0xef, 0x02, 0x01, 64, 0x09, 0x12, 0x01, 0x00, 0x00, 0x01, 1, 2, 0, 1]);
        // Config descriptor (9, total length not validated by our parser)
        b.extend([9, 2, 0, 0, 3, 1, 0, 0x80, 50]);
        // Interface 0: AudioControl, UAC2
        b.extend([9, 4, 0, 0, 0, 1, 1, 0x20, 0]);
        // Input terminal id 1: microphone (0x0201)
        b.extend([17, 0x24, 0x02, 1, 0x01, 0x02, 0, 10, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
        // Input terminal id 2: USB streaming
        b.extend([17, 0x24, 0x02, 2, 0x01, 0x01, 0, 10, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
        // Output terminal id 3: headphones (0x0302)
        b.extend([12, 0x24, 0x03, 3, 0x02, 0x03, 0, 2, 10, 0, 0, 0]);
        // Interface 1 alt 0 & alt 1: playback streaming
        b.extend([9, 4, 1, 0, 0, 1, 2, 0x20, 0]);
        b.extend([9, 4, 1, 1, 2, 1, 2, 0x20, 0]);
        b.extend([7, 5, 0x01, 0x05, 0x00, 0x02, 1]); // OUT iso async data
        b.extend([7, 5, 0x81, 0x11, 0x04, 0x00, 4]); // IN iso feedback (not capture)
        // Interface 2 alt 1: capture streaming
        b.extend([9, 4, 2, 0, 0, 1, 2, 0x20, 0]);
        b.extend([9, 4, 2, 1, 1, 1, 2, 0x20, 0]);
        b.extend([7, 5, 0x82, 0x05, 0x00, 0x02, 1]); // IN iso data = capture
        // Interface 3: HID
        b.extend([9, 4, 3, 0, 1, 3, 0, 0, 0]);
        b
    }

    #[test]
    fn parse_uac2() {
        let s = parse_descriptors(&synthetic_uac2());
        assert_eq!(s.uac_version, Some(2));
        assert_eq!(s.control_interfaces, vec![0]);
        assert_eq!(s.streaming_interfaces, vec![1, 2]);
        assert_eq!(s.playback_endpoints.len(), 1);
        assert_eq!(s.capture_endpoints.len(), 1, "feedback endpoint must not count as capture");
        assert_eq!(s.capture_endpoints[0].address, 0x82);
        assert_eq!(s.microphone_terminals().len(), 1);
        assert_eq!(s.output_terminals[0].terminal_type, 0x0302);
        assert!(s.hid);
        assert!(s.parse_warnings.is_empty());
    }

    #[test]
    fn malformed_does_not_panic() {
        let mut d = synthetic_uac2();
        d.truncate(40);
        let _ = parse_descriptors(&d);
        let _ = parse_descriptors(&[0, 0, 0]);
        let _ = parse_descriptors(&[255, 4]);
    }
}
