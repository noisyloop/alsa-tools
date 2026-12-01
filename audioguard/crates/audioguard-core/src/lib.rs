// SPDX-License-Identifier: GPL-2.0-or-later
//! AudioGuard core library.
//!
//! Everything in this crate is **read-only** with respect to audio hardware,
//! except the clearly separated [`policy`] module, which only writes
//! user-level configuration files after an explicit call and records every
//! change in a manifest so it can be reverted.
//!
//! Design rules enforced by review and by `tests/` in the CLI crate:
//! * no networking APIs (the standard library network module, raw `socket()` other than in the sandbox
//!   self-test) anywhere in the workspace;
//! * PCM device nodes (`/dev/snd/pcm*`) are never opened, so no audio sample
//!   can ever be read by this code;
//! * ALSA control nodes are opened read-only and only the LIST/INFO/READ
//!   ioctls are issued (and the seccomp filter in [`sandbox`] forbids the
//!   write ioctls at the kernel level).

pub mod alsa;
pub mod devices;
pub mod eventlog;
pub mod findings;
pub mod hda;
pub mod mixer;
pub mod netcheck;
pub mod paths;
pub mod pipewire;
pub mod policy;
pub mod procscan;
pub mod report;
pub mod sandbox;
pub mod snapshot;
pub mod usb;
mod util;

use serde::{Deserialize, Serialize};

pub use paths::SysRoot;

/// Everything AudioGuard knows about the audio stack at one point in time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub generated_at: u64,
    pub root: String,
    pub cards: Vec<alsa::Card>,
    pub pcm_streams: Vec<alsa::PcmStream>,
    pub device_nodes: Vec<alsa::DeviceNode>,
    pub codecs: Vec<hda::Codec>,
    pub usb_devices: Vec<usb::UsbAudioDevice>,
    pub mixers: Vec<mixer::MixerCard>,
    pub processes: procscan::ProcessScan,
    pub pipewire: Option<pipewire::PwGraph>,
    pub pipewire_error: Option<String>,
    pub audio_modules: Vec<String>,
    /// Persistent HDA firmware patches / boot-time pin overrides.
    #[serde(default)]
    pub hda_boot_patches: Vec<String>,
    /// Limitations of this particular inspection run (missing privileges,
    /// unavailable interfaces...). Shown to the user verbatim.
    pub notes: Vec<String>,
}

/// Options for [`inspect`].
#[derive(Debug, Clone, Default)]
pub struct InspectOptions {
    /// Read the PipeWire graph from this JSON file instead of running `pw-dump`.
    pub pw_dump_file: Option<std::path::PathBuf>,
    /// Do not query PipeWire at all.
    pub skip_pipewire: bool,
    /// Do not open ALSA control nodes (mixer inspection).
    pub skip_mixer: bool,
}

/// Run a complete read-only inspection.
pub fn inspect(root: &SysRoot, opts: &InspectOptions) -> Inventory {
    let mut inv = Inventory {
        generated_at: util::now_unix(),
        root: root.display(),
        ..Default::default()
    };

    if !root.path("proc/asound").exists() {
        inv.notes.push(
            "/proc/asound is not present: the ALSA kernel layer is not loaded or not visible \
             from this namespace. Kernel-level audio inspection is unavailable."
                .into(),
        );
    }

    inv.cards = alsa::read_cards(root);
    inv.pcm_streams = alsa::read_pcm_streams(root, &inv.cards);
    inv.device_nodes = alsa::read_device_nodes(root);
    inv.codecs = hda::read_codecs(root);
    inv.usb_devices = usb::read_usb_audio_devices(root, &inv.cards);
    inv.audio_modules = alsa::read_audio_modules(root);
    inv.hda_boot_patches = hda::read_boot_patches(root);

    if !opts.skip_mixer && root.is_host() {
        inv.mixers = mixer::read_all(&inv.cards);
    }

    inv.processes = procscan::scan(root);
    if inv.processes.inaccessible_pids > 0 {
        inv.notes.push(format!(
            "{} processes belong to other users and could not be inspected. Run as root for \
             a complete process view; capture activity of those processes is still visible \
             through /proc/asound substream status.",
            inv.processes.inaccessible_pids
        ));
    }

    if !opts.skip_pipewire {
        let res = match &opts.pw_dump_file {
            Some(p) => pipewire::from_file(p),
            None if root.is_host() => pipewire::from_pw_dump(),
            None => Err("PipeWire not queried for a non-host root".into()),
        };
        match res {
            Ok(g) => inv.pipewire = Some(g),
            Err(e) => inv.pipewire_error = Some(e),
        }
    }
    inv
}
