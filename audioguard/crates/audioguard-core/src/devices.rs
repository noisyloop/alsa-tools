// SPDX-License-Identifier: GPL-2.0-or-later
//! Notes about specific USB audio devices.
//!
//! Every entry states how much of it is verified. AudioGuard never relies on
//! this table for enforcement: enforcement works on the generic ALSA capture
//! nodes. The table only adds context to reports.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownDevice {
    pub vendor_id: u16,
    pub product_id: u16,
    pub name: String,
    /// What has been verified, and how.
    pub verification: String,
    pub notes: Vec<String>,
}

pub fn lookup(vid: u16, pid: u16) -> Option<KnownDevice> {
    match (vid, pid) {
        (0x0a73, 0x001d) => Some(KnownDevice {
            vendor_id: vid,
            product_id: pid,
            name: "Mackie Big Knob Studio (ID as reported by the project requester)".into(),
            verification: "UNVERIFIED: the VID/PID pairing was supplied by the user and has not been \
                           confirmed by AudioGuard maintainers on real hardware. The capture/playback \
                           facts AudioGuard reports for this device come from the device's own USB \
                           descriptors at runtime, not from this table."
                .into(),
            notes: vec![
                "Treated by Linux as a generic USB Audio Class device (snd-usb-audio); there is no \
                 Mackie-specific kernel driver or documented vendor control protocol."
                    .into(),
                "ALSA exposes playback and capture as separate PCM nodes, so capture can be locked \
                 at the device-node level while playback keeps working (AudioGuard capture lockdown)."
                    .into(),
                "Routing of the built-in talkback microphone (to the analog cue/phones outputs and/or \
                 to the USB capture stream) is decided in the unit's hardware/firmware. It cannot be \
                 observed or changed from Linux. Consult the manufacturer documentation and test \
                 with the hardware (see docs/MACKIE_BIG_KNOB_STUDIO.md)."
                    .into(),
                "Locking the ALSA capture node does not mute the talkback microphone on the analog \
                 side; it only prevents Linux processes from reading the USB capture stream."
                    .into(),
            ],
        }),
        _ => None,
    }
}
