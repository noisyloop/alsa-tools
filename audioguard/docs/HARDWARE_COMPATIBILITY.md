# Hardware and distribution compatibility

## Verification status

| Area | Status | How |
|---|---|---|
| HDA codec dump parsing (`/proc/asound/card*/codec#*`) | Tested on a synthetic dump modelled on the kernel's documented format (Realtek ALC892-style) | unit + fixture tests |
| HDA sysfs pin configs / overrides / boot patches | Tested on synthetic files | unit + fixture tests |
| USB Audio Class 1/2/3 descriptor parsing | Tested on a synthetic UAC2 descriptor set (pid.codes test ID `1209:0001`) and malformed input | unit + fixture tests |
| PipeWire graph (`pw-dump`) | Tested on a synthetic JSON graph | unit + fixture tests |
| ALSA control ioctls (mixer) | ABI checked against `<sound/asound.h>` (x86_64); **not run against a real sound card** | unit test of ioctl numbers |
| Capture lockdown (`audioguard-priv`) | **Tested on real character-device nodes** (major 116) in a container: lock, kernel refusal for uid 1000, exact restore including ACL. udevadm was absent, so the rule *reload* path was not exercised | manual run, `scripts/priv-roundtrip-disposable.sh` |
| WirePlumber playback-only policy | File install/restore tested. **Effect on a live WirePlumber not tested** | integration test (files) |
| seccomp + Landlock sandbox | Tested on Linux 6.18 (Landlock ABI 7), x86_64 | `audioguard selftest`, integration tests |
| GUI | Rendered under Xvfb with Mesa llvmpipe, including inside an empty network namespace | screenshots in `docs/screenshots/` |
| Physical sound hardware of any kind | **Not tested** | — |

## Devices

| Device | ID | Status | Notes |
|---|---|---|---|
| Intel HDA codecs (Realtek, Conexant, IDT, Cirrus…) | PCI HDA | Format support only | Retaskability is read from Pincap on your machine |
| HDMI/DP codecs | PCI HDA | Format support only | HDMI/DP pins are excluded from retask exposure |
| Generic USB Audio Class devices | any | Format support only | Endpoints and terminals come from your device's descriptors |
| Mackie Big Knob Studio | `0a73:001d` (user-supplied, unverified) | Not tested | See MACKIE_BIG_KNOB_STUDIO.md |

## Distributions

AudioGuard needs Linux, with optional Landlock (≥ 5.13), udev, and, for
playback-only mode, PipeWire with WirePlumber 0.4 or 0.5.

| Distribution | Expected to work | Notes |
|---|---|---|
| Debian 12+, Ubuntu 22.04+, Kali (rolling) | yes | Ubuntu 24.04 restricts unprivileged user namespaces via AppArmor. `audioguard-isolated` then falls back to the built-in sandbox (with a warning) unless an AppArmor profile grants `userns`. Landlock is enabled by default on Ubuntu kernels. |
| Fedora 38+ | yes | SELinux: no policy module is shipped. AudioGuard's file access is ordinary user access. |
| Arch Linux | yes | Landlock is in the default `lsm=` list on recent kernels. |
| Distributions using eudev / no logind | partially | Without logind there is no `uaccess` ACL to remove. The capture rule still sets `root:root 0600`. |
| Built on Ubuntu 24.04 in this project | yes | `cargo build --locked`, all tests pass |

To contribute a hardware report, run `audioguard inspect > report.txt` and
remove anything you consider identifying. AudioGuard does not record USB serial
numbers.
