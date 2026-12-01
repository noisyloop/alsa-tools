# Research findings

Each claim has a verification label:

- **[V-SRC]**: verified by reading primary source code or a specification
  (reference given).
- **[V-TEST]**: verified by running code in this project (test or command
  given).
- **[DOC]**: stated by the primary documentation cited. Not independently
  tested here.
- **[UNVERIFIED]**: plausible, but not confirmed by this project. Never
  presented to users as fact.

No physical audio hardware was available while writing AudioGuard. Nothing
below is labelled as verified on real hardware.

## 1. Existing code examined and what was reused

| Project | What it does | Reuse decision |
|---|---|---|
| `hdajackretask/` (this repository, GPL-2.0+, D. Henningsson 2011) | GTK tool that overrides HDA pin configuration through sysfs (`user_pin_configs`, `hints`, `reconfig`), or installs a boot-time override (`/lib/firmware/hda-jack-retask.fw` plus `/etc/modprobe.d/hda-jack-retask.conf`) via `pkexec`. [V-SRC: `hdajackretask/apply-changes.c` lines 45–90, 268–330] | **Not copied.** AudioGuard reimplements *read-only* parsing of the same sysfs files in Rust (`hda.rs`). It detects hdajackretask's boot-override files and `patch=` options as *detected configuration*. |
| `hda-verb/` (this repository, GPL-2.0+, T. Iwai) | Sends raw HDA verbs through `HDA_IOCTL_VERB_WRITE` on `/dev/snd/hwC*D*`. [V-SRC: `hda-verb/hda-verb.c`] | Not reused. AudioGuard **never** sends verbs, and its seccomp filter refuses all hwdep ioctls ('H'). [V-TEST: `audioguard selftest`] |
| ALSA kernel ABI `include/uapi/sound/asound.h` | ioctl numbers and struct layouts | Read-only control ioctls were reimplemented. The numbers and sizes were checked against the C header with a compiled program: `ELEM_LIST 0xc0505510`, `ELEM_INFO 0xc1105511`, `ELEM_READ 0xc4c85512`; struct sizes 64/80/272/1224. [V-TEST: unit test `ioctl_numbers_match_asound_h`] |
| alsa-lib, PipeWire, WirePlumber | User-space audio stacks | Not linked. PipeWire state is read through `pw-dump` (read-only JSON). WirePlumber is configured only through its documented config-fragment mechanism. |
| SPEAKE(a)R paper | Attack technique | Used for the threat model only. No attack code. |

Reasons for not linking alsa-lib or PipeWire libraries:

- It keeps the trusted code small.
- The ALSA *control* reads AudioGuard needs are three ioctls.
- Linking alsa-lib would also pull in PCM capture code AudioGuard must never call.

## 2. How speakers and headphones can become microphones

1. **Physics [DOC].** A moving-coil speaker or headphone driver is a
   reversible transducer. Sound moving the membrane induces a voltage in the
   coil, so it works as a low-quality dynamic microphone. Guri, Solewicz,
   Daidakulov and Elovici showed this in practice with commodity headphones.
   They recovered intelligible speech from several metres away (*SPEAKE(a)R:
   Turn Speakers to Microphones for Fun and Profit*, USENIX WOOT 2017;
   arXiv:1611.07350).
2. **Codec capability [V-SRC: Intel HDA spec].** An HDA codec jack is driven
   by a *pin widget*. Its Pin Capabilities parameter (spec §7.3.4.9) has
   independent *Input Capable* (bit 5) and *Output Capable* (bit 4) bits. Many
   codecs report both bits on jacks that the BIOS configures as outputs
   (Configuration Default, §7.3.3.31). That is what makes jack retasking
   possible. It is also what SPEAKE(a)R exploits.
3. **Activation [V-SRC: Pin Widget Control, §7.3.3.13].** For the jack to act
   as an input, the pin's *In Enable* bit (0x20) must be set. The pin must also
   be routed to an ADC (connection-select verbs), and a capture PCM must be
   opened and read.
4. **Ways to do this on Linux:**
   - sysfs `user_pin_configs` + `reconfig` (requires
     `CONFIG_SND_HDA_RECONFIG`; files are writable by root only). [DOC:
     kernel `Documentation/sound/hd-audio/notes.rst`, "HD-Audio
     Reconfiguration"]
   - raw verbs through the hwdep node. The HDA driver's
     `hda_hwdep_open()` returns `-EACCES` unless the caller has
     `CAP_SYS_RAWIO`, whatever the file permissions are. After the node is
     open, `HDA_IOCTL_VERB_WRITE` has no further check. [V-SRC:
     `sound/hda/common/hwdep.c`, Linux master]
   - a boot-time firmware patch (`patch=` module option,
     `CONFIG_SND_HDA_PATCH_LOADER`), configured by root. [DOC: notes.rst,
     "Early Patching"]

   **Conclusion:** on a standard Linux kernel, retasking an HDA output as an
   input requires root or `CAP_SYS_RAWIO`. An unprivileged attacker cannot do
   step 2–3 alone. Step 4 (reading the capture PCM) needs only ordinary access
   to the capture node, which desktop users normally have. AudioGuard's
   capture lockdown removes that access, so even a retasked jack cannot be
   *recorded* by non-root processes.
5. **Does this apply to USB audio? No [V-SRC: USB Audio Class 1.0/2.0].** USB
   audio devices expose fixed *terminals* and *streaming endpoints*, described
   by descriptors. The host has no "pin widget" to retask. Whether a USB
   interface can reroute an output transducer to its ADC is decided by the
   device's firmware/hardware. Linux cannot observe or control it unless the
   vendor documents a protocol. Intel-HDA jack retasking does **not** apply to
   USB interfaces.

## 3. Recording capability by layer

| Layer | Recording capability | How AudioGuard observes it | Enforcement available |
|---|---|---|---|
| Hardware (codec silicon, USB device) | Input-capable pins; USB input terminals and IN endpoints; hardware mic and talkback circuits | `/proc/asound/card*/codec#*` Pincap [V-TEST fixture]; sysfs USB `descriptors` [V-TEST fixture] | None from Linux for analog paths. AudioGuard never sends vendor commands. |
| Firmware / boot | HDA patch files, BIOS pin defaults | modprobe.d `patch=` lines, `/sys/module/snd_hda_intel/parameters/patch`, hdajackretask fw file [V-TEST unit] | Detection only |
| Kernel driver | Capture PCM substreams; hwdep verb interface; mixer capture switches | `/proc/asound/.../sub*/status` `state` and `owner_pid` (printed only with `CONFIG_SND_VERBOSE_PROCFS`, default on mainstream distros [UNVERIFIED for every distro]) [V-SRC: `sound/core/pcm.c`] | **Device-node permissions** (VFS, kernel-enforced) [V-TEST: helper round trip] |
| Device nodes / udev / logind | Who may open `/dev/snd/*` | `stat`, POSIX ACL xattr, `access(2)` [V-TEST] | udev rule + chmod/ACL removal (`audioguard-priv`) [V-TEST on real char devices in a container] |
| Sound server (PipeWire/WirePlumber, PulseAudio, JACK) | Which apps get which source | `pw-dump` graph: `Stream/Input/Audio` nodes and links, monitor capture, virtual sources [V-TEST fixture] | WirePlumber `node.disabled` rules [DOC: WirePlumber ALSA configuration docs]; not tested against a live WirePlumber here |
| Application | OBS, NDI senders, recorders | process names, `/proc/<pid>/maps` (libndi) [V-TEST fixture] | none (out of scope; use AppArmor per app) |

### Unconfirmed points about the enforcement mechanism

- **[UNVERIFIED]** Whether systemd's `70-uaccess.rules` applies the `uaccess`
  tag to every `sound` subsystem node on current systemd releases. The upstream
  file could not be fetched while writing this document. AudioGuard does not
  rely on it: `audioguard-priv` removes ACLs directly and re-checks the result
  with `access(2)`.
- **[UNVERIFIED]** That the udev `TAG-="uaccess"` operator is supported by your
  udev implementation (eudev and older systemd versions may differ). Check
  with:
  `udevadm test $(udevadm info -q path -n /dev/snd/pcmC0D0c) 2>&1 | grep -i tag`.
  If it is not supported, a logind ACL can return after a seat change.
  `audioguard status` then reports the capture nodes as accessible again,
  rather than silently showing them as protected.
- **[V-TEST]** In a container with real character-device nodes:
  - locking set `root:root 0600` and removed a `user:1000:rw` ACL;
  - uid 1000 was refused by the kernel (`Permission denied`), and AudioGuard
    reported "All 1 ALSA capture nodes are inaccessible to uid 1000";
  - restore brought back the exact original mode, group and ACL;
  - the playback node was untouched throughout.

## 4. Detection techniques used

- **Active capture:** a capture substream state other than `closed` in
  procfs, plus `owner_pid`. This is visible for every process, including root,
  without privileges.
- **Open capture fds:** `/proc/<pid>/fd` → `/dev/snd/pcmC*D*c`. This covers
  the same user, or all users when run as root.
- **PipeWire:** `Stream/Input/Audio` nodes and their links. A link from a node
  that is a sink (and not a source) means the app is recording the system
  output (a monitor).
- **Virtual microphones:** sources with no `device.api`, a `Virtual` media
  class, or a null/loopback factory; ALSA `Loopback`/`Dummy` cards.
- **Retasking:** Pincap IN on output-configured pins (*potential*);
  `user_pin_configs` differing from the driver/BIOS value (*detected*);
  In-Enable set on an output pin (*detected*, with a combo-jack caveat);
  boot patches (*detected*).
- **Drift:** a flat key/value baseline of pins, overrides, hints, node
  permissions, USB descriptors and modules, diffed on every refresh.

## 5. Primary references

1. M. Guri, Y. Solewicz, A. Daidakulov, Y. Elovici. *SPEAKE(a)R: Turn
   Speakers to Microphones for Fun and Profit.* 11th USENIX Workshop on
   Offensive Technologies (WOOT '17), 2017. arXiv:1611.07350.
2. Intel Corporation. *High Definition Audio Specification*, Revision 1.0a,
   2010. §7.3.3.13 Pin Widget Control, §7.3.3.31 Configuration Default,
   §7.3.4.9 Pin Capabilities.
3. Linux kernel, `Documentation/sound/hd-audio/notes.rst` (HD-Audio
   reconfiguration, hints, early patching, hdajackretask).
4. Linux kernel source: `sound/hda/common/hwdep.c` (`hda_hwdep_open`,
   `verb_write_ioctl`); `sound/core/pcm.c`
   (`snd_pcm_substream_proc_status_read`); `include/uapi/sound/asound.h`.
5. USB Implementers Forum. *Universal Serial Bus Device Class Definition for
   Audio Devices*, Release 1.0 (1998), 2.0 (2006), 3.0 (2016); *USB Device
   Class Definition for Terminal Types*.
6. Linux kernel, `Documentation/userspace-api/landlock.rst` and
   `Documentation/userspace-api/seccomp_filter.rst`.
7. WirePlumber documentation: ALSA monitor rules (`monitor.alsa.rules`,
   `node.disabled`) and Bluetooth roles (`bluez5.roles`).
8. systemd: `udev(7)`, `systemd-logind(8)`, `70-uaccess.rules`,
   `73-seat-late.rules` (see the unverified points above).
9. This repository: `hdajackretask/`, `hda-verb/`.
