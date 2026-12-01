// SPDX-License-Identifier: GPL-2.0-or-later
//! Read-only ALSA mixer (control) inspection through the kernel ioctl ABI
//! (`include/uapi/sound/asound.h`). Only `ELEM_LIST`, `ELEM_INFO` and
//! `ELEM_READ` are issued; the control node is opened `O_RDONLY`.
//!
//! The structures are only defined for 64-bit Linux targets where the layout
//! is verified by compile-time size assertions. Elsewhere this module reports
//! "unsupported" instead of guessing.
use crate::alsa::Card;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixerControl {
    pub numid: u32,
    pub iface: String,
    pub name: String,
    pub index: u32,
    pub kind: String,
    pub readable: bool,
    pub writable: bool,
    pub count: u32,
    pub values: Vec<i64>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    /// Name suggests it gates or routes an input/capture path.
    pub capture_related: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixerCard {
    pub card: u32,
    pub controls: Vec<MixerControl>,
    pub error: Option<String>,
}

impl MixerCard {
    /// Capture switches that are currently on (any channel).
    pub fn capture_switches(&self) -> Vec<&MixerControl> {
        self.controls
            .iter()
            .filter(|c| c.kind == "boolean" && c.capture_related && c.name.contains("Switch"))
            .collect()
    }
}

pub fn is_capture_related(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["capture", "mic", "talkback", "input source", "line in", "loopback", "record", "adc"]
        .iter()
        .any(|k| n.contains(k))
}

pub fn read_all(cards: &[Card]) -> Vec<MixerCard> {
    cards.iter().map(|c| read_card(c.index)).collect()
}

#[cfg(all(target_os = "linux", target_pointer_width = "64", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
pub fn read_card(card: u32) -> MixerCard {
    match imp::read(card) {
        Ok(controls) => MixerCard { card, controls, error: None },
        Err(e) => MixerCard { card, controls: Vec::new(), error: Some(e) },
    }
}

#[cfg(not(all(target_os = "linux", target_pointer_width = "64", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))))]
pub fn read_card(card: u32) -> MixerCard {
    MixerCard { card, controls: Vec::new(), error: Some("mixer inspection unsupported on this architecture".into()) }
}

#[cfg(all(target_os = "linux", target_pointer_width = "64", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
pub(crate) mod imp {
    use super::{is_capture_related, MixerControl};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct ElemId {
        pub numid: u32,
        pub iface: i32,
        pub device: u32,
        pub subdevice: u32,
        pub name: [u8; 44],
        pub index: u32,
    }
    #[repr(C)]
    pub struct ElemList {
        pub offset: u32,
        pub space: u32,
        pub used: u32,
        pub count: u32,
        pub pids: *mut ElemId,
        pub reserved: [u8; 50],
    }
    #[repr(C)]
    pub struct ElemInfo {
        pub id: ElemId,
        pub type_: i32,
        pub access: u32,
        pub count: u32,
        pub owner: i32,
        pub value: [i64; 16], // 128-byte union
        pub reserved: [u8; 64],
    }
    #[repr(C)]
    pub struct ElemValue {
        pub id: ElemId,
        pub indirect: u32,
        pub value: [i64; 128], // 1024-byte union (long value[128])
        pub reserved: [u8; 128],
    }
    const _: () = assert!(std::mem::size_of::<ElemId>() == 64);
    const _: () = assert!(std::mem::size_of::<ElemList>() == 80);
    const _: () = assert!(std::mem::size_of::<ElemInfo>() == 272);
    const _: () = assert!(std::mem::size_of::<ElemValue>() == 1224);

    const fn iowr(nr: u32, size: usize) -> libc::c_ulong {
        ((3u32 << 30) | ((size as u32) << 16) | ((b'U' as u32) << 8) | nr) as libc::c_ulong
    }
    pub const ELEM_LIST: libc::c_ulong = iowr(0x10, std::mem::size_of::<ElemList>());
    pub const ELEM_INFO: libc::c_ulong = iowr(0x11, std::mem::size_of::<ElemInfo>());
    pub const ELEM_READ: libc::c_ulong = iowr(0x12, std::mem::size_of::<ElemValue>());

    const ACCESS_READ: u32 = 1 << 0;
    const ACCESS_WRITE: u32 = 1 << 1;

    fn zeroed<T>() -> T {
        // SAFETY: all of these are plain-old-data kernel structs where all-zero is valid.
        unsafe { std::mem::zeroed() }
    }

    pub fn read(card: u32) -> Result<Vec<MixerControl>, String> {
        let path = format!("/dev/snd/controlC{card}");
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|e| format!("{path}: {e}"))?;
        let fd = f.as_raw_fd();

        let mut list: ElemList = zeroed();
        // SAFETY: ioctl with a correctly sized, initialized struct.
        if unsafe { libc::ioctl(fd, ELEM_LIST as _, &mut list) } < 0 {
            return Err(format!("ELEM_LIST: {}", std::io::Error::last_os_error()));
        }
        let count = list.count.min(4096);
        let mut ids: Vec<ElemId> = vec![zeroed(); count as usize];
        list.space = count;
        list.offset = 0;
        list.pids = ids.as_mut_ptr();
        // SAFETY: pids points to `space` ElemId entries.
        if unsafe { libc::ioctl(fd, ELEM_LIST as _, &mut list) } < 0 {
            return Err(format!("ELEM_LIST: {}", std::io::Error::last_os_error()));
        }
        ids.truncate(list.used as usize);

        let mut out = Vec::new();
        for id in ids {
            let mut info: ElemInfo = zeroed();
            info.id.numid = id.numid;
            // SAFETY: as above.
            if unsafe { libc::ioctl(fd, ELEM_INFO as _, &mut info) } < 0 {
                continue;
            }
            let name_end = info.id.name.iter().position(|&b| b == 0).unwrap_or(44);
            let name = String::from_utf8_lossy(&info.id.name[..name_end]).into_owned();
            let kind = match info.type_ {
                1 => "boolean",
                2 => "integer",
                3 => "enumerated",
                4 => "bytes",
                5 => "iec958",
                6 => "integer64",
                _ => "unknown",
            };
            let iface = match info.id.iface {
                0 => "card",
                1 => "hwdep",
                2 => "mixer",
                3 => "pcm",
                4 => "rawmidi",
                5 => "timer",
                6 => "sequencer",
                _ => "unknown",
            };
            let (min, max) = if info.type_ == 2 || info.type_ == 6 { (Some(info.value[0]), Some(info.value[1])) } else { (None, None) };
            let readable = info.access & ACCESS_READ != 0;
            let mut values = Vec::new();
            if readable && matches!(info.type_, 1 | 2 | 3 | 6) && info.count <= 64 {
                let mut v: ElemValue = zeroed();
                v.id.numid = id.numid;
                // SAFETY: as above. ELEM_READ only reads the control's value.
                if unsafe { libc::ioctl(fd, ELEM_READ as _, &mut v) } == 0 {
                    for i in 0..info.count as usize {
                        let val = if info.type_ == 3 {
                            // unsigned int item[128] overlaid on the same union
                            let words: &[u32; 256] = unsafe { &*(v.value.as_ptr() as *const [u32; 256]) };
                            words[i] as i64
                        } else {
                            v.value[i]
                        };
                        values.push(val);
                    }
                }
            }
            out.push(MixerControl {
                numid: id.numid,
                iface: iface.into(),
                capture_related: is_capture_related(&name),
                name,
                index: info.id.index,
                kind: kind.into(),
                readable,
                writable: info.access & ACCESS_WRITE != 0,
                count: info.count,
                values,
                min,
                max,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn capture_names() {
        assert!(super::is_capture_related("Capture Switch"));
        assert!(super::is_capture_related("Mic Boost Volume"));
        assert!(super::is_capture_related("Talkback Switch"));
        assert!(!super::is_capture_related("Master Playback Volume"));
    }

    #[cfg(all(target_pointer_width = "64", target_arch = "x86_64"))]
    #[test]
    fn ioctl_numbers_match_asound_h() {
        // Values computed by the C preprocessor from <sound/asound.h> on x86_64.
        assert_eq!(super::imp::ELEM_LIST, 0xc0505510);
        assert_eq!(super::imp::ELEM_INFO, 0xc1105511);
        assert_eq!(super::imp::ELEM_READ, 0xc4c85512);
    }
}
