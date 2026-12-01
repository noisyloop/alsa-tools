# Architecture

## Components

| Binary / crate | Runs as | Dependencies | Role |
|---|---|---|---|
| `audioguard-core` (library) | — | `libc`, `serde`, `serde_json` | Inspection, findings, baselines, event log, sandbox, policy text |
| `audioguard` (CLI) | user | core | Sandboxed read-only commands; confirmed lockdown/restore |
| `audioguard-gui` | user | core, `eframe`/`egui` (glow, x11, wayland) | Native desktop UI, sandboxed before the window opens |
| `audioguard-priv` | root (via sudo) | core | Five fixed operations: `status`, `lock-capture`, `unlock-capture`, `lock-codec`, `unlock-codec` |
| `audioguard-isolated` (sh) | user | util-linux `unshare` | Starts a program in an empty network namespace |

There is no daemon. The GUI and `audioguard watch` monitor only while they are
open.

## Data flow

```
/proc/asound/*  /sys/class/sound/*  /sys/bus/usb/devices/*/descriptors
/dev/snd/* (stat, xattr, access)  /proc/<pid>/{fd,comm,maps}  pw-dump JSON
                    │
                    ▼
        audioguard_core::inspect()  ──► Inventory (serde)
                    │
       ┌────────────┼─────────────────────┐
       ▼            ▼                     ▼
 findings::analyze  snapshot::baseline   report::*
 (6 categories)     + diff → eventlog    (text)
       │
       ▼
  CLI output / GUI pages
```

## Self-sandbox order (CLI read-only commands and GUI)

1. Create the state directory (and, for the GUI only, `~/.config/wireplumber`).
2. **Landlock.** Read files anywhere except `/dev` (allowed in `/dev`: null,
   zero, urandom, tty, pts, shm, dri, nvidia*, `snd/controlC*`). Write only
   the state directory (GUI: also `~/.config/wireplumber`, `~/.cache`,
   `/dev/dri`, `/dev/shm`).
3. **seccomp.** The BPF program is in `sandbox::seccomp_program`; see the
   module documentation for the exact rules.
4. Only then: inspection, window creation, GPU initialisation.

The configuration-changing CLI commands (`lockdown apply`, `restore`) do not
sandbox themselves, because `no_new_privs` would stop `sudo` from working.
They contain no networking code (enforced by the source-scan test), and
`docs/VERIFICATION.md` shows how to trace them.

## Repository structure

```
audioguard/
├── Cargo.toml / Cargo.lock        workspace, locked dependency versions
├── README.md
├── crates/
│   ├── audioguard-core/src/
│   │   ├── lib.rs                 Inventory, inspect()
│   │   ├── alsa.rs                cards, PCM substreams, /dev/snd nodes, ACLs, modules
│   │   ├── hda.rs                 codec dump + sysfs pin configs, pin decoding, boot patches
│   │   ├── usb.rs                 USB Audio Class descriptor parser
│   │   ├── devices.rs             per-device notes (with verification status)
│   │   ├── mixer.rs               read-only ALSA control ioctls
│   │   ├── procscan.rs            processes holding /dev/snd, known audio software
│   │   ├── pipewire.rs            pw-dump parser, capture flows, virtual sources
│   │   ├── findings.rs            classification into the six categories
│   │   ├── snapshot.rs            baseline + diff
│   │   ├── eventlog.rs            local JSONL log
│   │   ├── netcheck.rs            socket inventory / namespace check
│   │   ├── sandbox.rs             seccomp-bpf, Landlock, self-test probes
│   │   ├── policy.rs              udev/WirePlumber texts, reversible user policy
│   │   └── report.rs              text rendering
│   ├── audioguard-cli/            `audioguard` + tests/security.rs
│   ├── audioguard-gui/            `audioguard-gui` (main.rs pages, draw.rs diagrams)
│   └── audioguard-priv/           `audioguard-priv`
├── packaging/                     install.sh, uninstall.sh, audioguard-isolated,
│                                  audioguard.desktop, apparmor/audioguard
├── scripts/                       verify-no-network.sh, verify-no-capture.sh,
│                                  priv-roundtrip-disposable.sh, reproducible-build.sh
├── tests/fixtures/                synthetic system root + pw-dump JSON (see README there)
└── docs/                          this documentation, screenshots
```

## Reversibility

| Change | Recorded in | Undone by |
|---|---|---|
| WirePlumber fragments (3 files) | `~/.local/state/audioguard/user-policy-manifest.json` (content + backups of replaced files) | `audioguard restore`. Files edited by someone else afterwards are skipped unless `--force` is given. |
| udev rule | constant content, compared byte-for-byte | `audioguard-priv unlock-*`. A rule modified by someone else is refused. |
| Node mode/owner/ACL | `/var/lib/audioguard/{capture,codec}-nodes.json` (recorded once, before the first lock; includes the device number) | `unlock-*` restores each node whose device number still matches |
| Installed files | `/var/lib/audioguard/install-manifest` | `packaging/uninstall.sh` |

## Reproducible builds

`Cargo.lock` is committed, and every build uses `--locked`. The release
profile sets `codegen-units = 1`, `lto = true`, `strip = "symbols"`,
`debug = false` and `incremental = false`. `scripts/reproducible-build.sh`
builds twice in different directories, with path remapping and a fixed
`SOURCE_DATE_EPOCH`, and compares SHA-256 hashes. See VERIFICATION.md for the
result.
