# AudioGuard

AudioGuard is an offline Linux tool that shows which of your audio hardware can
listen, and lets you stop it from listening while playback keeps working.

![Overview](docs/screenshots/overview.png)

It is read-only by default. It inspects:

- ALSA sound cards and kernel capture-stream state (which PID is recording, for
  every user)
- `/dev/snd` permissions and ACLs, checked with the kernel's own `access(2)`
- HD Audio codec jacks (pins): what each jack is configured as, compared with
  what the silicon can do, including outputs that could be retasked as inputs
  (the SPEAKE(a)R technique)
- user (root) pin overrides and boot-time HDA firmware patches
- USB Audio Class descriptors: capture/playback endpoints, microphone
  terminals and firmware revision
- hardware mixer controls (read-only)
- processes holding audio devices open, and known recording software (OBS,
  JACK, NDI, arecord…)
- the PipeWire graph: which application records from which source, including
  recordings of the system's own playback (sink monitors), and virtual
  microphones
- configuration drift against a saved baseline, written to a local event log

It can enforce two things. Both are opt-in, shown in full before anything
changes, and reversible:

| Layer | Mechanism | Needs root | Stops |
|---|---|---|---|
| Playback-only mode | WirePlumber policy: ALSA capture nodes disabled, Bluetooth limited to playback roles | no | every PipeWire / PulseAudio / JACK-on-PipeWire app |
| Capture lockdown | udev rule + immediate chmod/ACL removal: `/dev/snd/pcm*c` becomes `root:root 0600` | yes (`audioguard-priv`) | every non-root process, including ones that bypass PipeWire |
| Codec-verb lockdown | same, for `/dev/snd/hwC*D*` | yes | a second layer on hardware command nodes (the HDA driver already requires `CAP_SYS_RAWIO`; other hwdep drivers may not) |

**Root can always undo these protections.** See [the threat model](docs/THREAT_MODEL.md).

## What AudioGuard itself never does

AudioGuard enforces these limits on itself through the kernel, not just as
promises. `audioguard selftest` checks them on your machine:

- **No network.** seccomp refuses every non-UNIX `socket()`, all
  `bind`/`listen`/`accept`, and `io_uring`. The launcher also runs it in an
  empty network namespace. There is no server, telemetry, account or update
  check.
- **No audio capture.** PCM device nodes are never opened. Landlock makes
  them unopenable for the process, and seccomp refuses PCM, hwdep, rawmidi and
  mixer-write ioctls.
- **No privilege gain.** `no_new_privs` is set. The one root component,
  `audioguard-priv`, takes a single fixed operation name and no file content
  or paths.

The process stores only metadata (event log, baseline, the record of its own
changes), under `~/.local/state/audioguard`, with mode 0600.

## Quick start

```sh
cargo build --release --locked                 # CLI + root helper (libc + serde only)
cargo build --release --locked -p audioguard-gui

./target/release/audioguard selftest           # prove the sandbox on this kernel
./target/release/audioguard status             # findings
./target/release/audioguard inspect            # full capability report
./target/release/audioguard-gui                # desktop interface

./target/release/audioguard lockdown plan      # shows exactly what would change
./target/release/audioguard lockdown apply     # asks for confirmation; uses sudo for the system part
./target/release/audioguard restore            # undo everything
```

To install system-wide, run `sudo ./packaging/install.sh` (add `--apparmor`
for the AppArmor profile). To remove it, run `sudo ./packaging/uninstall.sh`.
Neither script enables any lockdown.

## How findings are labelled

| Label | Meaning |
|---|---|
| **Detected activity** | Seen directly: a capture stream is running or a capture device is open now. |
| **Detected configuration** | An observed setting that matters for capture, e.g. an output jack retasked as an input. |
| **Potential exposure** | A capability that *could* be used to capture. **Not evidence of use.** |
| **Verified protection** | A protection whose effect was checked against the kernel's permission decision. |
| **Unsupported** | Could not be inspected or enforced here. |

## Documentation

- [Research findings and primary sources](docs/RESEARCH.md)
- [Threat model and limitations](docs/THREAT_MODEL.md)
- [Architecture and repository layout](docs/ARCHITECTURE.md)
- [Hardware compatibility](docs/HARDWARE_COMPATIBILITY.md)
- [Mackie Big Knob Studio notes](docs/MACKIE_BIG_KNOB_STUDIO.md)
- [Verification procedure (no capture, no network)](docs/VERIFICATION.md)
- [Reuse and licences](docs/LICENSES_AND_REUSE.md)

## Status

This is a prototype. The inspection and enforcement code is tested on
synthetic fixtures and, for the root helper, on real character-device nodes
in a container. **It has not yet been tested against physical sound hardware.**
[Hardware compatibility](docs/HARDWARE_COMPATIBILITY.md) lists what is
verified and what is not.

Licence: GPL-2.0-or-later (same as hdajackretask in this repository). Distributed GUI binaries fall under GPL-3.0-or-later because of Apache-2.0-only dependencies; see [licences](docs/LICENSES_AND_REUSE.md).
