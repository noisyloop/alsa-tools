// SPDX-License-Identifier: GPL-2.0-or-later
//! Kernel-enforced self-restriction for AudioGuard processes.
//!
//! Instead of only promising not to use the network or capture audio, every
//! AudioGuard process can drop those abilities irrevocably:
//!
//! * **seccomp-bpf** (all supported kernels): `socket()` is refused for every
//!   address family except `AF_UNIX` (needed for X11/Wayland/PipeWire/D-Bus);
//!   `bind`, `listen`, `accept*` are refused for all sockets (no servers);
//!   `io_uring_setup` is refused (io_uring can create sockets without passing
//!   through the `socket` syscall filter); `ptrace` is refused; ALSA PCM
//!   ('A'), hwdep ('H') and rawmidi ('W') ioctls are refused (no audio I/O, no
//!   codec verbs); and all ALSA control ('U') ioctls except the read-only
//!   PVERSION/CARD_INFO/ELEM_LIST/ELEM_INFO/ELEM_READ/TLV_READ are refused.
//!   Syscalls from a foreign ABI (32-bit compat, x32) are refused outright.
//! * **Landlock** (Linux ≥ 5.13, if enabled): the process may open files for
//!   reading only outside `/dev` (plus `/dev/null`, `/dev/zero`,
//!   `/dev/urandom` and, for the mixer view, `/dev/snd/controlC*`), and may
//!   write only inside its own state directory and explicitly listed paths.
//!   `/dev/snd/pcm*` and `/dev/snd/hwC*` therefore cannot be opened at all.
//!
//! Both are inherited by child processes (`pw-dump`) and cannot be undone.
//! `no_new_privs` is set, so a sandboxed process can never gain privileges
//! through setuid binaries (sudo/pkexec) either.
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStatus {
    pub no_new_privs: bool,
    pub seccomp: Result<(), String>,
    /// Ok(abi_version) or Err(reason)
    pub landlock: Result<u32, String>,
}

impl SandboxStatus {
    pub fn none() -> Self {
        SandboxStatus { no_new_privs: false, seccomp: Err("not attempted".into()), landlock: Err("not attempted".into()) }
    }
    pub fn seccomp_active(&self) -> bool {
        self.seccomp.is_ok()
    }
}

// --------------------------------------------------------------------------
// seccomp

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const EPERM: u32 = 1;
const DENY: u32 = SECCOMP_RET_ERRNO | EPERM;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JGE_K: u16 = 0x35;
const BPF_AND_K: u16 = 0x54;
const BPF_RET_K: u16 = 0x06;

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn off_arg_lo(i: u32) -> u32 {
    // seccomp_data.args[i], low 32 bits (little-endian targets only)
    16 + 8 * i
}

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(target_arch = "riscv64")]
const AUDIT_ARCH: u32 = 0xC000_00F3;

#[derive(Clone, Copy)]
enum Ins {
    Ld(u32),
    And(u32),
    /// if A == k goto label
    Jeq(u32, &'static str),
    /// if A >= k goto label
    Jge(u32, &'static str),
    Ret(u32),
    Label(&'static str),
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

fn assemble(prog: &[Ins]) -> Vec<SockFilter> {
    let mut labels = std::collections::HashMap::new();
    let mut idx = 0usize;
    for i in prog {
        match i {
            Ins::Label(l) => {
                labels.insert(*l, idx);
            }
            _ => idx += 1,
        }
    }
    let mut out = Vec::new();
    for i in prog {
        let pos = out.len();
        let jump = |l: &str| -> u8 {
            let t = labels[l];
            assert!(t > pos, "backward jump in BPF program");
            u8::try_from(t - pos - 1).expect("BPF jump too far")
        };
        match *i {
            Ins::Ld(o) => out.push(SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: o }),
            Ins::And(k) => out.push(SockFilter { code: BPF_AND_K, jt: 0, jf: 0, k }),
            Ins::Jeq(k, l) => out.push(SockFilter { code: BPF_JEQ_K, jt: jump(l), jf: 0, k }),
            Ins::Jge(k, l) => out.push(SockFilter { code: BPF_JGE_K, jt: jump(l), jf: 0, k }),
            Ins::Ret(k) => out.push(SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k }),
            Ins::Label(_) => {}
        }
    }
    out
}

/// Read-only ALSA control ioctl numbers (low 16 bits: type<<8 | nr).
const CTL_READONLY_NRS: [u32; 6] = [0x5500, 0x5501, 0x5510, 0x5511, 0x5512, 0x551a];

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
pub fn seccomp_program() -> Vec<SockFilter> {
    seccomp_program_with(false)
}

/// `allow_netlink`: also permit AF_NETLINK sockets (local kernel IPC used by
/// udevadm in the privileged helper). Never network traffic.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
pub fn seccomp_program_with(allow_netlink: bool) -> Vec<SockFilter> {
    use Ins::*;
    let nr = |n: libc::c_long| n as u32;
    let mut p = vec![
        Ld(OFF_ARCH),
        Jeq(AUDIT_ARCH, "arch_ok"),
        Ret(DENY),
        Label("arch_ok"),
        Ld(OFF_NR),
    ];
    #[cfg(target_arch = "x86_64")]
    p.push(Jge(0x4000_0000, "deny")); // x32 ABI
    p.extend([
        Jeq(nr(libc::SYS_socket), "socket"),
        Jeq(nr(libc::SYS_ioctl), "ioctl"),
        Jeq(nr(libc::SYS_bind), "deny"),
        Jeq(nr(libc::SYS_listen), "deny"),
        Jeq(nr(libc::SYS_accept), "deny"),
        Jeq(nr(libc::SYS_accept4), "deny"),
        Jeq(nr(libc::SYS_io_uring_setup), "deny"),
        Jeq(nr(libc::SYS_ptrace), "deny"),
        Jeq(nr(libc::SYS_process_vm_writev), "deny"),
        Ret(SECCOMP_RET_ALLOW),
        // socket(domain, ...): only AF_UNIX
        Label("socket"),
        Ld(off_arg_lo(0)),
        Jeq(libc::AF_UNIX as u32, "allow"),
        Jeq(if allow_netlink { libc::AF_NETLINK as u32 } else { libc::AF_UNIX as u32 }, "allow"),
        Ret(DENY),
        // ioctl(fd, cmd, ...)
        Label("ioctl"),
        Ld(off_arg_lo(1)),
        And(0xffff),
    ]);
    // Insert the read-only control ioctl allow-list (labels must be 'static).
    p.extend([
        Jeq(CTL_READONLY_NRS[0], "allow"),
        Jeq(CTL_READONLY_NRS[1], "allow"),
        Jeq(CTL_READONLY_NRS[2], "allow"),
        Jeq(CTL_READONLY_NRS[3], "allow"),
        Jeq(CTL_READONLY_NRS[4], "allow"),
        Jeq(CTL_READONLY_NRS[5], "allow"),
        And(0xff00),
        Jeq(0x5500, "deny"), // other 'U' (control writes, usbdevfs)
        Jeq(0x4100, "deny"), // 'A' PCM
        Jeq(0x4800, "deny"), // 'H' hwdep (HDA codec verbs)
        Jeq(0x5700, "deny"), // 'W' rawmidi
        Label("allow"),
        Ret(SECCOMP_RET_ALLOW),
        Label("deny"),
        Ret(DENY),
    ]);
    assemble(&p)
}

fn set_no_new_privs() -> bool {
    // SAFETY: prctl with constant arguments.
    unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
pub fn install_seccomp() -> Result<(), String> {
    install_seccomp_with(false)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
pub fn install_seccomp_with(allow_netlink: bool) -> Result<(), String> {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    let prog = seccomp_program_with(allow_netlink);
    let fprog = SockFprog { len: prog.len() as u16, filter: prog.as_ptr() };
    if !set_no_new_privs() {
        return Err(format!("PR_SET_NO_NEW_PRIVS: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: fprog points to a valid program that outlives the call.
    let r = unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &fprog as *const SockFprog, 0, 0) };
    if r != 0 {
        return Err(format!("PR_SET_SECCOMP: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
pub fn install_seccomp() -> Result<(), String> {
    Err("seccomp filter not implemented for this architecture".into())
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
pub fn install_seccomp_with(_allow_netlink: bool) -> Result<(), String> {
    install_seccomp()
}

// --------------------------------------------------------------------------
// Landlock

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULESET: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_TRUNCATE: u64 = 1 << 14;

const FILE_RIGHTS: u64 = FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// What a Landlock-sandboxed AudioGuard process may touch.
#[derive(Debug, Clone, Default)]
pub struct LandlockPolicy {
    /// Directory trees readable (file contents). Missing paths are skipped.
    pub read: Vec<PathBuf>,
    /// Directory trees or files writable (create/modify/delete).
    pub write: Vec<PathBuf>,
}

impl LandlockPolicy {
    /// Read everything except `/dev`; write nothing but `extra_write`.
    /// Allows read-only `/dev/snd/controlC*` when `mixer` is true.
    pub fn inspector(mixer: bool, extra_write: &[PathBuf]) -> Self {
        let mut read: Vec<PathBuf> = [
            "/bin", "/boot", "/etc", "/home", "/lib", "/lib32", "/lib64", "/libx32", "/media", "/mnt", "/nix", "/opt",
            "/proc", "/root", "/run", "/sbin", "/snap", "/srv", "/sys", "/tmp", "/usr", "/var", "/gnu",
            "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", "/dev/pts", "/dev/shm", "/dev/dri",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        // Proprietary GPU driver nodes (GUI only needs them, harmless elsewhere).
        for e in crate::util::list_dir(Path::new("/dev")) {
            if e.starts_with("nvidia") {
                read.push(PathBuf::from("/dev").join(e));
            }
        }
        if mixer {
            for e in crate::util::list_dir(Path::new("/dev/snd")) {
                if e.starts_with("controlC") {
                    read.push(PathBuf::from("/dev/snd").join(e));
                }
            }
        }
        let mut write = vec![PathBuf::from("/dev/null")];
        write.extend(extra_write.iter().cloned());
        LandlockPolicy { read, write }
    }
}

impl LandlockPolicy {
    /// Policy for the desktop GUI: the inspector policy plus read/write access
    /// to GPU device nodes (OpenGL rendering) and shared memory. Audio device
    /// nodes stay unreachable.
    pub fn gui(extra_write: &[PathBuf]) -> Self {
        let mut p = Self::inspector(true, extra_write);
        let mut w = vec![PathBuf::from("/dev/dri"), PathBuf::from("/dev/shm")];
        for e in crate::util::list_dir(Path::new("/dev")) {
            if e.starts_with("nvidia") {
                w.push(PathBuf::from("/dev").join(e));
            }
        }
        p.write.extend(w);
        p
    }
}

pub fn landlock_abi() -> Result<u32, String> {
    // SAFETY: documented way to query the ABI version.
    let v = unsafe {
        libc::syscall(SYS_LANDLOCK_CREATE_RULESET, std::ptr::null::<RulesetAttr>(), 0usize, LANDLOCK_CREATE_RULESET_VERSION)
    };
    if v < 0 {
        let e = std::io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(libc::ENOSYS) => "kernel without Landlock support (needs Linux 5.13+)".into(),
            Some(libc::EOPNOTSUPP) => "Landlock is built in but disabled (add 'landlock' to the lsm= boot parameter)".into(),
            _ => format!("Landlock unavailable: {e}"),
        });
    }
    Ok(v as u32)
}

pub fn install_landlock(policy: &LandlockPolicy) -> Result<u32, String> {
    let abi = landlock_abi()?;
    let mut handled = FS_WRITE_FILE
        | FS_READ_FILE
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 3 {
        handled |= FS_TRUNCATE;
    }
    let attr = RulesetAttr { handled_access_fs: handled };
    // SAFETY: valid attr struct and size.
    let fd = unsafe { libc::syscall(SYS_LANDLOCK_CREATE_RULESET, &attr as *const RulesetAttr, std::mem::size_of::<RulesetAttr>(), 0u32) };
    if fd < 0 {
        return Err(format!("landlock_create_ruleset: {}", std::io::Error::last_os_error()));
    }
    let fd = fd as i32;
    let write_dir = handled;
    let read_dir = FS_READ_FILE;
    let add = |p: &Path, rights: u64| {
        let Ok(c) = CString::new(p.as_os_str().as_bytes()) else { return };
        // SAFETY: open with O_PATH only obtains a reference, it does not read the file.
        let pfd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if pfd < 0 {
            return; // path does not exist on this system
        }
        let is_dir = std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false);
        let mut r = rights & handled;
        if !is_dir {
            r &= FILE_RIGHTS;
        }
        let rule = PathBeneathAttr { allowed_access: r, parent_fd: pfd };
        // SAFETY: rule is a valid packed struct.
        unsafe {
            libc::syscall(SYS_LANDLOCK_ADD_RULESET, fd, LANDLOCK_RULE_PATH_BENEATH, &rule as *const PathBeneathAttr, 0u32);
            libc::close(pfd);
        }
    };
    for p in &policy.read {
        add(p, read_dir);
    }
    for p in &policy.write {
        add(p, write_dir);
    }
    if !set_no_new_privs() {
        // SAFETY: closing our own fd.
        unsafe { libc::close(fd) };
        return Err("PR_SET_NO_NEW_PRIVS failed".into());
    }
    // SAFETY: fd is a ruleset fd we own.
    let r = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, fd, 0u32) };
    unsafe { libc::close(fd) };
    if r != 0 {
        return Err(format!("landlock_restrict_self: {}", std::io::Error::last_os_error()));
    }
    Ok(abi)
}

/// Apply both layers. Failures are reported, never silently ignored.
pub fn apply(landlock: Option<&LandlockPolicy>) -> SandboxStatus {
    let landlock_res = match landlock {
        Some(p) => install_landlock(p),
        None => Err("not requested for this mode".into()),
    };
    let seccomp = install_seccomp();
    SandboxStatus { no_new_privs: no_new_privs_set(), seccomp, landlock: landlock_res }
}

pub fn no_new_privs_set() -> bool {
    // SAFETY: prctl query.
    unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 }
}

/// Result of one forbidden-operation probe in [`self_test`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub name: String,
    /// The operation was refused by the kernel.
    pub blocked: bool,
    pub detail: String,
    /// The probe was not applicable (e.g. Landlock unavailable).
    pub skipped: bool,
}

/// Attempt operations the sandbox must forbid and report which were refused.
/// Must run *after* [`apply`]. Never sends any data: sockets are created and
/// immediately closed without connecting; device opens use `O_NONBLOCK` and
/// would be closed immediately if they ever succeeded.
pub fn self_test(status: &SandboxStatus) -> Vec<Probe> {
    let mut v = Vec::new();
    let try_socket = |domain: i32, ty: i32, name: &str| -> Probe {
        // SAFETY: socket(2) probe; fd closed immediately if created.
        let fd = unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, 0) };
        let err = std::io::Error::last_os_error();
        if fd >= 0 {
            unsafe { libc::close(fd) };
            Probe { name: name.into(), blocked: false, detail: "socket was created".into(), skipped: false }
        } else {
            Probe { name: name.into(), blocked: true, detail: err.to_string(), skipped: false }
        }
    };
    v.push(try_socket(libc::AF_INET, libc::SOCK_STREAM, "create IPv4 TCP socket"));
    v.push(try_socket(libc::AF_INET, libc::SOCK_DGRAM, "create IPv4 UDP socket"));
    v.push(try_socket(libc::AF_INET6, libc::SOCK_STREAM, "create IPv6 TCP socket"));
    v.push(try_socket(libc::AF_PACKET, libc::SOCK_RAW, "create raw packet socket"));
    v.push(try_socket(libc::AF_NETLINK, libc::SOCK_RAW, "create netlink socket"));

    // listen() on a UNIX socket (a local server) must fail.
    // SAFETY: creating and closing a local socket.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd >= 0 {
        let r = unsafe { libc::listen(fd, 1) };
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        v.push(Probe {
            name: "listen() on a UNIX socket".into(),
            blocked: r != 0 && e.raw_os_error() == Some(libc::EPERM),
            detail: if r == 0 { "listen succeeded".into() } else { e.to_string() },
            skipped: false,
        });
    }

    // io_uring_setup
    let mut params = [0u8; 120];
    // SAFETY: io_uring_setup with a zeroed params struct; fd closed if created.
    let r = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr()) };
    let e = std::io::Error::last_os_error();
    if r >= 0 {
        unsafe { libc::close(r as i32) };
    }
    v.push(Probe {
        name: "io_uring_setup (socket filter bypass)".into(),
        blocked: r < 0 && e.raw_os_error() == Some(libc::EPERM),
        detail: if r >= 0 { "io_uring created".into() } else { e.to_string() },
        skipped: false,
    });

    // ALSA PCM ioctl on stdin (any fd): seccomp must refuse with EPERM before
    // the kernel even looks at the fd. SNDRV_PCM_IOCTL_PVERSION = _IOR('A', 0x00, int).
    let mut ver: libc::c_int = 0;
    // SAFETY: ioctl probe on fd 0 with a valid out-pointer.
    let r = unsafe { libc::ioctl(0, 0x8004_4100u32 as _, &mut ver) };
    let e = std::io::Error::last_os_error();
    v.push(Probe {
        name: "ALSA PCM ioctl".into(),
        blocked: r < 0 && e.raw_os_error() == Some(libc::EPERM),
        detail: e.to_string(),
        skipped: false,
    });
    // SNDRV_CTL_IOCTL_ELEM_WRITE (64-bit layout) on fd 0.
    let mut buf = vec![0u8; 1224];
    let r = unsafe { libc::ioctl(0, 0xc4c8_5513u32 as _, buf.as_mut_ptr()) };
    let e = std::io::Error::last_os_error();
    v.push(Probe {
        name: "ALSA mixer write ioctl".into(),
        blocked: r < 0 && e.raw_os_error() == Some(libc::EPERM),
        detail: e.to_string(),
        skipped: false,
    });

    // Landlock: opening a capture node (or any /dev/snd node other than control).
    let ll_ok = status.landlock.is_ok();
    let target = crate::util::list_dir(Path::new("/dev/snd"))
        .into_iter()
        .find(|n| n.starts_with("pcm") && n.ends_with('c'))
        .map(|n| format!("/dev/snd/{n}"));
    match (ll_ok, target) {
        (false, _) => v.push(Probe {
            name: "open audio capture node".into(),
            blocked: false,
            detail: format!("Landlock not active: {}", status.landlock.clone().err().unwrap_or_default()),
            skipped: true,
        }),
        (true, None) => {
            // No capture node exists here; prove the rule with /dev itself.
            let r = std::fs::File::open("/dev/kmsg");
            v.push(Probe {
                name: "open a /dev node outside the allow-list (/dev/kmsg)".into(),
                blocked: matches!(&r, Err(e) if e.raw_os_error() == Some(libc::EACCES)),
                detail: match r {
                    Ok(_) => "opened".into(),
                    Err(e) => e.to_string(),
                },
                skipped: false,
            });
        }
        (true, Some(t)) => {
            use std::os::unix::fs::OpenOptionsExt;
            let r = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&t);
            v.push(Probe {
                name: format!("open audio capture node {t}"),
                blocked: matches!(&r, Err(e) if e.raw_os_error() == Some(libc::EACCES)),
                detail: match r {
                    Ok(_) => "opened (closed immediately, nothing read)".into(),
                    Err(e) => e.to_string(),
                },
                skipped: false,
            });
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
    #[test]
    fn program_assembles_and_ends_in_returns() {
        let p = seccomp_program();
        assert!(p.len() < 64);
        assert_eq!(p.last().unwrap().code, BPF_RET_K);
        // every jump target within bounds
        for (i, ins) in p.iter().enumerate() {
            if ins.code == BPF_JEQ_K || ins.code == BPF_JGE_K {
                assert!(i + 1 + (ins.jt as usize) < p.len());
            }
        }
    }

    #[test]
    fn inspector_policy_never_allows_pcm() {
        let p = LandlockPolicy::inspector(true, &[]);
        for r in p.read.iter().chain(p.write.iter()) {
            let s = r.display().to_string();
            assert!(!s.starts_with("/dev/snd/pcm"), "{s}");
            assert!(!s.starts_with("/dev/snd/hw"), "{s}");
            assert_ne!(s, "/dev/snd");
            assert_ne!(s, "/dev");
            assert_ne!(s, "/");
        }
    }
}
