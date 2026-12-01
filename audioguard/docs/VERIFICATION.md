# Verification procedure

How to check, without trusting AudioGuard's own claims, that it:

1. never captures audio, and
2. never communicates over a network.

It also shows that the protections it installs do what they say. Every command
below can be run by you. The "Result in this project" column records the
outcome on the development machine: Ubuntu 24.04 container, Linux 6.18,
x86_64, Landlock ABI 7, **no sound hardware**.

## A. No network

| # | Check | Command | Result in this project |
|---|---|---|---|
| A1 | Kernel refuses network sockets, `listen`, `io_uring` inside AudioGuard | `audioguard selftest` | PASS (10/10 probes blocked) |
| A2 | Negative control: without the sandbox the same probes succeed, so the test is real | `audioguard selftest --no-sandbox` (expected to FAIL) | fails as expected (integration test `selftest_negative_control_without_sandbox`) |
| A3 | No network socket held at runtime | `audioguard netcheck` (also on the GUI's *Network isolation* page) | PASS |
| A4 | Syscall trace: no `AF_INET*`/`AF_PACKET` socket, no `bind`/`listen`, sandbox on **and off** | `scripts/verify-no-network.sh` step 3, or `strace -f -e trace=%network audioguard inspect` | PASS |
| A5 | Runs with **no network interface at all** | `audioguard-isolated audioguard netcheck` → interfaces: `lo` | PASS (CLI and GUI) |
| A6 | No networking or TLS library linked; no resolver/connect imports | `ldd`, `nm -D` (script step 5) | PASS |
| A7 | No networking API in the source | integration test `source_contains_no_network_apis` | PASS |
| A8 | No HTTP/TLS/async-network crate in the Linux dependency graph | integration tests `dependency_tree_has_no_network_crates`, `core_dependencies_are_minimal` | PASS |
| A9 | Nothing listening while the GUI is open | `ss -lpn \| grep audioguard` (should print nothing) | PASS |
| A10 | Independent of AudioGuard: block it in your firewall or MAC | e.g. AppArmor profile `packaging/apparmor/audioguard` (complain mode first); or `systemd-run --user -p PrivateNetwork=yes audioguard-gui` | not run here (no AppArmor in the container) |

Expected imports that look like networking (step A6):

- `socket` and `listen` are the self-test probes.
- `getsockopt` is used by netcheck.
- `sendmsg`/`socketpair` come from Rust's `std::process::Command`, which uses
  them to receive a pidfd when spawning `pw-dump` or `sudo`.

All of these are local, and step A4 shows what actually happens at runtime.

## B. No audio capture

| # | Check | Command | Result in this project |
|---|---|---|---|
| B1 | No `/dev/snd/pcm*`, `hwC*` or `midi*` open; no PCM, hwdep or mixer-write ioctl, sandbox on and off | `scripts/verify-no-capture.sh` (strace `open*`/`ioctl`) | PASS (on the container, which has no `/dev/snd`; integration test `strace_no_network_no_pcm_open` also runs it on a fixture tree) |
| B2 | Kernel refuses PCM ioctls and mixer writes inside AudioGuard | `audioguard selftest` | PASS |
| B3 | Landlock makes `/dev` nodes outside the allow-list unopenable (a capture node if one exists, else `/dev/kmsg`) | `audioguard selftest` | PASS |
| B4 | No audio library linked (alsa-lib, PipeWire, Pulse, JACK) | `ldd` (script step 3) | PASS |
| B5 | State directory holds only metadata (JSON, JSONL, text reports) | script step 4; `ls ~/.local/state/audioguard` | PASS |

AudioGuard opens `/dev/snd/controlC*` read-only, for mixer *names and values*.
Control nodes carry no audio samples.

## C. Protections do what they claim

| # | Check | Command | Result in this project |
|---|---|---|---|
| C1 | Capture lockdown makes the kernel refuse capture for a normal user, leaves playback alone, and restores exactly | `AUDIOGUARD_DISPOSABLE=1 scripts/priv-roundtrip-disposable.sh` (**disposable VM/container only**) | PASS on real char devices (major 116) |
| C2 | On real hardware: recording as your user fails after lockdown | `arecord -D hw:0,0 -d 1 -f S16_LE /dev/null` → "Permission denied" | **not run** (no hardware) |
| C3 | Playback-only mode removes PipeWire capture sources | `audioguard lockdown apply --user --restart-wireplumber`, then `audioguard routing` shows no `alsa_input.*` source (or shows it DISABLED), and the *Verified protection* finding "Playback-only mode in effect" appears | **not run** (no PipeWire); file install/restore tested by `user_lockdown_is_reversible` |
| C4 | Changes need confirmation; nothing is written without it | integration test `changes_require_explicit_confirmation` | PASS |
| C5 | All changes reversible | `user_lockdown_is_reversible`, unit test `apply_and_restore_roundtrip_with_backup`, C1 | PASS |
| C6 | Jack retasking is detected as a change | integration test `baseline_detects_codec_override_change` | PASS |

## D. Reproducible build

```sh
scripts/reproducible-build.sh
```

This builds `audioguard` and `audioguard-priv` twice in different directories
and compares SHA-256 hashes. **Result in this project: identical**, with
rustc 1.97.0. Reproducibility across different toolchain versions is not
claimed. Pin the toolchain if you compare with someone else's build.

## E. Running the whole automated suite

```sh
cargo test --locked                                  # 39 unit + integration tests
cargo build --locked -p audioguard-gui               # GUI builds
scripts/verify-no-network.sh && scripts/verify-no-capture.sh
```

## What cannot be independently verified from software

- That audio hardware or firmware does not capture or transmit on its own
  (analog talkback, DSP, a malicious USB device).
- That a root-level adversary has not tampered with the kernel, AudioGuard's
  binaries or its state.
- The routing of the Mackie Big Knob Studio talkback microphone (see
  MACKIE_BIG_KNOB_STUDIO.md).
