# Licences and reuse review

AudioGuard is licensed **GPL-2.0-or-later**, matching `hdajackretask` and
`hda-verb` in this repository. That leaves the option of sharing code with
them later.

## Upstream code examined

| Source | Licence | Used how |
|---|---|---|
| `hdajackretask/` (this repo) | GPL-2.0-or-later | Read for behaviour (which sysfs files and boot files it writes). **No code copied.** The hint-name list was not reused. |
| `hda-verb/` (this repo) | GPL-2.0-or-later | Read for the hwdep ioctl interface. No code copied. |
| Linux `include/uapi/sound/asound.h` | GPL-2.0 WITH Linux-syscall-note | Struct layouts and ioctl numbers reimplemented as Rust definitions. Uapi headers are explicitly intended for use by user-space programs. |
| Linux `include/uapi/linux/landlock.h`, `seccomp.h`, `audit.h` | GPL-2.0 WITH Linux-syscall-note | Constants reimplemented |
| Intel HDA specification, USB Audio Class specifications | Specifications | Bit-field definitions implemented from the documents |

## Rust dependencies (Linux build)

| Crate | Licence | Used by |
|---|---|---|
| libc | MIT OR Apache-2.0 | all |
| serde, serde_derive, serde_json (+ itoa, memchr, zmij, proc-macro2, quote, syn, unicode-ident) | MIT OR Apache-2.0 | all |
| eframe / egui / epaint / emath / ecolor and their windowing/GL stack | mostly MIT OR Apache-2.0; some Zlib, ISC, Unicode-3.0. **Apache-2.0 only:** winit, glutin, glutin_egl_sys, glutin_glx_sys, gethostname, unicode-general-category | GUI only |
| egui default fonts | MIT, OFL-1.1, Ubuntu Font Licence | GUI only |

**Licence consequence.** Apache-2.0 is compatible with GPL-3.0 but, according
to the FSF, not with GPL-2.0-only.

- The CLI (`audioguard`) and root helper (`audioguard-priv`) contain only
  MIT/Apache dual-licensed dependencies. They can be distributed under
  GPL-2.0-or-later.
- A distributed **GUI binary** (`audioguard-gui`) links Apache-2.0-only
  crates. Distribute it under **GPL-3.0-or-later**, which the "or later" grant
  permits.
- `self_cell` is "Apache-2.0 OR GPL-2.0-only". Either option works.

This is an engineering reading, not legal advice.

(`gethostname` is used by winit to set the X11 `_NET_WM_PID`/client-machine
property. It calls libc `gethostname(2)`, which reads the local kernel
hostname. No network access is involved.)

Regenerate the list with:

```sh
cargo tree --workspace -e normal --prefix none --format '{p} | {l}' | sort -u
```

## Not reused, on purpose

- alsa-lib, libpipewire, libpulse and libjack are not linked. This keeps the
  trusted code small and excludes the capture code paths.
- No code was taken from the SPEAKE(a)R paper. It is cited for the threat model
  only.
