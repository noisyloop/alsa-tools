// SPDX-License-Identifier: GPL-2.0-or-later
//! `audioguard-priv` — the only AudioGuard component that runs as root.
//!
//! It accepts exactly one argument, an operation name, and performs a fixed
//! action. It reads no file content, path or rule text from its caller; the
//! udev rules are compile-time constants in `audioguard_core::policy`.
//! Every change is recorded in `/var/lib/audioguard` and is reversible.
//!
//! Operations:
//!   status            show installed rules and node permissions
//!   lock-capture      make /dev/snd/pcm*c root-only (udev rule + current nodes)
//!   unlock-capture    remove the rule and restore recorded node permissions
//!   lock-codec        make /dev/snd/hwC*D* root-only
//!   unlock-codec      undo lock-codec
use audioguard_core::alsa::{self, NodeKind};
use audioguard_core::policy::{self, FileState};
use audioguard_core::sandbox;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const STATE_DIR: &str = "/var/lib/audioguard";

#[derive(Debug, Serialize, Deserialize)]
struct NodeRecord {
    path: String,
    rdev: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    /// Hex-encoded `system.posix_acl_access` value, if any.
    acl_hex: Option<String>,
}

#[derive(Clone, Copy)]
struct Target {
    name: &'static str,
    kind: NodeKind,
    rule_file: &'static str,
    rule: &'static str,
    record: &'static str,
}

const CAPTURE: Target = Target {
    name: "capture",
    kind: NodeKind::PcmCapture,
    rule_file: policy::CAPTURE_RULE_FILE,
    rule: policy::CAPTURE_RULE,
    record: "capture-nodes.json",
};
const CODEC: Target = Target {
    name: "codec",
    kind: NodeKind::Hwdep,
    rule_file: policy::CODEC_RULE_FILE,
    rule: policy::CODEC_RULE,
    record: "codec-nodes.json",
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        eprintln!("usage: audioguard-priv <status|lock-capture|unlock-capture|lock-codec|unlock-codec>");
        return ExitCode::from(2);
    }
    // No network for this process or its children (udevadm needs netlink,
    // which is local kernel IPC, so AF_NETLINK stays allowed).
    if let Err(e) = sandbox::install_seccomp_with(true) {
        eprintln!("audioguard-priv: refusing to run without seccomp sandbox: {e}");
        return ExitCode::FAILURE;
    }
    let r = match args[0].as_str() {
        "status" => status(),
        op => {
            // SAFETY: geteuid never fails.
            if unsafe { libc::geteuid() } != 0 {
                eprintln!("audioguard-priv: {op} requires root (run via sudo)");
                return ExitCode::FAILURE;
            }
            match op {
                "lock-capture" => lock(CAPTURE),
                "unlock-capture" => unlock(CAPTURE),
                "lock-codec" => lock(CODEC),
                "unlock-codec" => unlock(CODEC),
                _ => Err(format!("unknown operation {op}")),
            }
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("audioguard-priv: {e}");
            ExitCode::FAILURE
        }
    }
}

fn rule_path(t: Target) -> PathBuf {
    Path::new(policy::UDEV_RULES_DIR).join(t.rule_file)
}

fn nodes(kind: NodeKind) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/dev/snd") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(md) = std::fs::symlink_metadata(e.path()) else { continue };
            if !md.file_type().is_char_device() {
                continue;
            }
            if alsa::classify_node(&name).0 == kind {
                v.push(e.path());
            }
        }
    }
    v.sort();
    v
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn cstr(p: &Path) -> Result<CString, String> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| "path contains NUL".to_string())
}

const ACL_XATTR: &[u8] = b"system.posix_acl_access\0";

fn write_atomic(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let tmp = path.with_extension("audioguard-tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn run(args: &[&str]) {
    let st = Command::new(args[0])
        .args(&args[1..])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .status();
    match st {
        Ok(s) if s.success() => println!("  ran: {}", args.join(" ")),
        Ok(s) => println!("  WARNING: {} exited with {s}", args.join(" ")),
        Err(e) => println!("  WARNING: could not run {}: {e}", args[0]),
    }
}

fn udev_reload() {
    run(&["udevadm", "control", "--reload-rules"]);
    run(&["udevadm", "trigger", "--action=change", "--subsystem-match=sound"]);
    run(&["udevadm", "settle", "--timeout=10"]);
}

fn lock(t: Target) -> Result<(), String> {
    let rp = rule_path(t);
    match policy::file_state(&rp, t.rule) {
        FileState::Modified => {
            return Err(format!("{} exists with different content; refusing to overwrite. Inspect and remove it manually.", rp.display()))
        }
        FileState::Installed => println!("  rule already installed: {}", rp.display()),
        FileState::Absent => {
            if !Path::new(policy::UDEV_RULES_DIR).is_dir() {
                return Err(format!("{} does not exist (is udev installed?)", policy::UDEV_RULES_DIR));
            }
            write_atomic(&rp, t.rule, 0o644)?;
            println!("  wrote {}", rp.display());
        }
    }

    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(STATE_DIR).map_err(|e| e.to_string())?;
    let rec_path = Path::new(STATE_DIR).join(t.record);
    // Record original permissions only once, so a repeated lock never
    // replaces the originals with already-locked values.
    if !rec_path.exists() {
        let mut recs = Vec::new();
        for p in nodes(t.kind) {
            let md = std::fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
            recs.push(NodeRecord {
                path: p.display().to_string(),
                rdev: md.rdev(),
                mode: md.mode() & 0o7777,
                uid: md.uid(),
                gid: md.gid(),
                acl_hex: alsa::read_acl_raw(&p).map(|b| hex(&b)),
            });
        }
        write_atomic(&rec_path, &serde_json::to_string_pretty(&recs).unwrap(), 0o600)?;
        println!("  recorded original permissions of {} {} node(s) in {}", recs.len(), t.name, rec_path.display());
    }

    udev_reload();

    // Apply to existing nodes immediately (udev may not re-apply permissions
    // on "change" events, and logind ACLs persist until removed).
    for p in nodes(t.kind) {
        let c = cstr(&p)?;
        // SAFETY: plain syscalls on a validated character-device path.
        unsafe {
            if libc::chown(c.as_ptr(), 0, 0) != 0 {
                println!("  WARNING: chown {}: {}", p.display(), std::io::Error::last_os_error());
            }
            if libc::chmod(c.as_ptr(), 0o600) != 0 {
                println!("  WARNING: chmod {}: {}", p.display(), std::io::Error::last_os_error());
            }
            libc::removexattr(c.as_ptr(), ACL_XATTR.as_ptr() as *const libc::c_char);
        }
        println!("  locked {}", p.display());
    }
    println!(
        "{} lockdown active. Processes that already had a node open keep their open file until they close it;\n\
         restart audio applications and PipeWire (systemctl --user restart pipewire wireplumber) to be sure.",
        t.name
    );
    Ok(())
}

fn unlock(t: Target) -> Result<(), String> {
    let rp = rule_path(t);
    match policy::file_state(&rp, t.rule) {
        FileState::Modified => {
            return Err(format!("{} was modified outside AudioGuard; refusing to delete it. Remove it manually.", rp.display()))
        }
        FileState::Absent => println!("  rule not installed: {}", rp.display()),
        FileState::Installed => {
            std::fs::remove_file(&rp).map_err(|e| format!("{}: {e}", rp.display()))?;
            println!("  removed {}", rp.display());
        }
    }
    udev_reload();

    let rec_path = Path::new(STATE_DIR).join(t.record);
    let recs: Vec<NodeRecord> = match std::fs::read_to_string(&rec_path) {
        Ok(s) => serde_json::from_str(&s).map_err(|e| format!("{}: {e}", rec_path.display()))?,
        Err(_) => {
            println!("  no recorded node permissions; udev defaults apply after the next device event / reboot");
            return Ok(());
        }
    };
    for r in &recs {
        let p = Path::new(&r.path);
        if !r.path.starts_with("/dev/snd/") || r.path.contains("..") {
            println!("  skipping suspicious record {}", r.path);
            continue;
        }
        let Ok(md) = std::fs::symlink_metadata(p) else {
            println!("  {} no longer exists (device removed); skipped", r.path);
            continue;
        };
        if !md.file_type().is_char_device() || md.rdev() != r.rdev {
            println!("  {} now refers to a different device; left to udev defaults", r.path);
            continue;
        }
        let c = cstr(p)?;
        // SAFETY: plain syscalls on a validated character-device path.
        unsafe {
            libc::chown(c.as_ptr(), r.uid, r.gid);
            libc::chmod(c.as_ptr(), r.mode as libc::mode_t);
            if let Some(acl) = r.acl_hex.as_deref().and_then(unhex) {
                if libc::setxattr(c.as_ptr(), ACL_XATTR.as_ptr() as *const libc::c_char, acl.as_ptr() as *const libc::c_void, acl.len(), 0) != 0 {
                    println!("  WARNING: restoring ACL on {}: {}", r.path, std::io::Error::last_os_error());
                }
            }
        }
        println!("  restored {} to {:04o} {}:{}{}", r.path, r.mode, r.uid, r.gid, if r.acl_hex.is_some() { " + ACL" } else { "" });
    }
    std::fs::remove_file(&rec_path).map_err(|e| e.to_string())?;
    println!("{} lockdown removed.", t.name);
    Ok(())
}

fn status() -> Result<(), String> {
    for t in [CAPTURE, CODEC] {
        println!("{} rule {}: {:?}", t.name, rule_path(t).display(), policy::file_state(&rule_path(t), t.rule));
        println!("  recorded originals: {}", Path::new(STATE_DIR).join(t.record).exists());
        for p in nodes(t.kind) {
            if let Ok(md) = std::fs::symlink_metadata(&p) {
                println!(
                    "  {:<22} {:04o} {}:{} acl={}",
                    p.display(),
                    md.mode() & 0o7777,
                    md.uid(),
                    md.gid(),
                    alsa::read_acl_raw(&p).map(|b| alsa::parse_posix_acl(&b).len()).unwrap_or(0)
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn hex_roundtrip() {
        let b = vec![0u8, 1, 0xab, 0xff];
        assert_eq!(super::unhex(&super::hex(&b)).unwrap(), b);
        assert!(super::unhex("zz").is_none());
    }
}
