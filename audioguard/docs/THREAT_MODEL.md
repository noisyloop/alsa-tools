# Threat model

## Assets

1. Acoustic privacy: sound in the room must not be recorded without the
   owner's consent.
2. Playback must keep working while capture is blocked.
3. Integrity of AudioGuard's own reports: it must not claim a protection it has
   not verified.

## Adversaries and what AudioGuard does about each

| # | Adversary | Example | Covered? | Mechanism |
|---|---|---|---|---|
| A1 | Unprivileged application using PipeWire/PulseAudio | browser tab, chat app, malware running as you | **Yes** | Playback-only mode hides capture nodes; capture lockdown makes the kernel refuse the device |
| A2 | Unprivileged process opening ALSA directly | `arecord -D hw:0` | **Yes** (capture lockdown) | VFS permission check on `/dev/snd/pcm*c` |
| A3 | Unprivileged process recording system playback | screen recorder using a sink monitor | **Detected** (PipeWire graph); blocked only if the app needs a capture device | Monitors are PipeWire-internal; disabling ALSA inputs does not remove them. See L4 |
| A4 | Unprivileged process trying to retask an output jack | SPEAKE(a)R-style | **Already prevented by the kernel** (retasking needs root or CAP_SYS_RAWIO); capture lockdown also blocks the recording step | see RESEARCH §2 |
| A5 | Process running as root | root malware, compromised daemon | **No** | Root can undo every protection. AudioGuard can still detect activity and changes while its own view is intact |
| A6 | Malicious firmware in the audio device | USB interface streaming the mic over its own channel | **No** | Outside the host OS. AudioGuard reports declared endpoints only |
| A7 | Physical analog paths | talkback mic routed to headphones in hardware | **No** | Not visible to software |
| A8 | Another user on the same machine | second login session | **Yes** with capture lockdown (root-only nodes); otherwise depends on logind ACLs | |
| A9 | Supply-chain attack on AudioGuard | malicious dependency | **Reduced** | CLI and root helper depend only on libc + serde. Locked builds. Kernel sandbox limits what compromised code could do |
| A10 | AudioGuard itself (bug or misuse) leaking data | | **Prevented by the kernel** | seccomp: no network sockets, bind, listen, accept or io_uring; Landlock: no PCM/hwdep open; no_new_privs; optional empty netns |

## Trust boundaries

```
 user session (unprivileged)                         root
 ┌──────────────────────────────────────────┐   ┌───────────────────────┐
 │ audioguard / audioguard-gui              │   │ audioguard-priv       │
 │  seccomp + Landlock + no_new_privs       │   │  seccomp (no network) │
 │  optional: empty network namespace       │   │  fixed ops, no input  │
 │  reads /proc /sys /dev metadata          │   │  writes 1 udev rule,  │
 │  writes ~/.local/state, ~/.config/wp     │   │  chmod/ACL /dev/snd/  │
 └──────────────┬───────────────────────────┘   └───────────▲───────────┘
                │ CLI only: `sudo audioguard-priv <op>`       │
                └─────────────────────────────────────────────┘
          (the GUI cannot escalate: no_new_privs blocks sudo/pkexec)
```

## Bypasses considered

| Bypass | Result |
|---|---|
| Direct ALSA access, avoiding PipeWire | Blocked by capture lockdown (kernel DAC). Not blocked by playback-only mode alone. AudioGuard says so in the UI and docs. |
| Process opened the capture node **before** lockdown | It keeps its file descriptor. The permission check happens only at `open()`. AudioGuard reports open capture fds and running substreams, and tells you to restart audio applications and PipeWire after locking. |
| Member of a group granted on the node | The lockdown sets the group to `root` and mode `0600`, so group membership no longer helps. |
| logind re-adds an ACL on seat change | The rule removes the `uaccess` tag ([UNVERIFIED] on your udev; see RESEARCH §3). AudioGuard's verified-protection finding is recomputed with `access(2)` on every refresh, so a regression shows up as exposure. |
| Another udev rule with a higher number overrides ours | Possible. Detected as "lockdown rule installed but some capture nodes are not root-only". |
| Root re-chmods the node / unloads the rule | Possible (A5). Visible as a configuration change in the baseline diff and event log, if AudioGuard runs afterwards and is itself uncompromised. |
| USB device re-enumerated with a new node | The udev rule applies on `add`, so new capture nodes are root-only from creation. |
| io_uring to create sockets past the seccomp `socket` filter | `io_uring_setup` is refused. |
| 32-bit / x32 syscall ABI to dodge the filter | Foreign-arch and x32 syscalls are refused. |
| Inherited socket fd from the parent process | Possible in principle (seccomp does not filter `sendmsg` on inherited fds). `netcheck` lists every socket fd the process holds. The `audioguard-isolated` launcher removes all network interfaces. |
| AF_UNIX connection to a local proxy that forwards to the network | Not blocked by seccomp (UNIX sockets are needed for X11/Wayland/PipeWire). Mitigated by AudioGuard's code containing no networking logic (enforced by the source-scan test) and by the AppArmor profile. |
| `ptrace` of AudioGuard by a same-user process to inject code | AudioGuard refuses `ptrace` itself, but cannot stop *others* from tracing it. Use `kernel.yama.ptrace_scope ≥ 1` (the default on many distros). |
| Bluetooth headset microphone | Playback-only mode restricts Bluetooth roles to `a2dp_source bap_source`. **[UNVERIFIED]** against a live WirePlumber; check with `audioguard routing` after enabling. |

## Limitations (stated plainly)

- **L1.** Root can bypass everything. AudioGuard is not a rootkit detector.
- **L2.** Analog and firmware-internal audio paths (talkback mics, hardware
  monitoring, DSP inside USB interfaces) cannot be seen or controlled.
- **L3.** Jack retasking detection depends on the codec dump in `/proc`. Without
  `/proc/asound`, pin capabilities are unknown and AudioGuard reports
  *Unsupported*.
- **L4.** Recording of *playback* (sink monitors) cannot be blocked by device
  permissions, because no capture device is involved. It is detected and shown
  in red in the signal-flow view.
- **L5.** `owner_pid` in substream status depends on `CONFIG_SND_VERBOSE_PROCFS`.
- **L6.** Process inspection of other users needs root. The kernel substream
  status still reveals capture by any user.
- **L7.** Landlock requires Linux 5.13+ with Landlock enabled at boot. Without
  it, AudioGuard falls back to seccomp only and says so.
- **L8.** The seccomp filter is implemented for x86_64, aarch64 and riscv64.
  Other architectures run without it, with a warning.
- **L9.** Mixer inspection is implemented for 64-bit Linux only (the struct
  layout is verified against the kernel header for those targets).
- **L10.** AudioGuard has not been tested against physical sound hardware. See
  HARDWARE_COMPATIBILITY.md.
