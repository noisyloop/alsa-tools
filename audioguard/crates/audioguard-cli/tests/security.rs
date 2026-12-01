// SPDX-License-Identifier: GPL-2.0-or-later
//! Automated security tests for the AudioGuard binaries.
//!
//! These test the properties promised in docs/THREAT_MODEL.md:
//! no network, no audio capture, explicit approval for changes, reversibility.
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_audioguard"))
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn fixture_root() -> PathBuf {
    workspace().join("tests/fixtures/root-hda-usb")
}

fn pw_fixture() -> PathBuf {
    workspace().join("tests/fixtures/pw-dump.json")
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ag-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str], state: &Path) -> Output {
    Command::new(bin())
        .args(args)
        .env("AUDIOGUARD_STATE_DIR", state)
        .env("XDG_CONFIG_HOME", state.join("config"))
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn sandbox_selftest_blocks_network_and_audio() {
    let st = tmpdir("selftest");
    let o = run(&["selftest", "--json"], &st);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    assert_eq!(v["failed"], 0, "{}", String::from_utf8_lossy(&o.stdout));
    assert!(o.status.success());
    let probes = v["probes"].as_array().unwrap();
    for name in ["IPv4 TCP", "IPv4 UDP", "IPv6 TCP", "listen()", "io_uring", "ALSA PCM ioctl", "mixer write"] {
        let p = probes.iter().find(|p| p["name"].as_str().unwrap().contains(name)).unwrap_or_else(|| panic!("probe {name}"));
        assert_eq!(p["blocked"], true, "{name} must be blocked: {p}");
    }
}

#[test]
fn selftest_negative_control_without_sandbox() {
    // Proves the probes are real: without the sandbox they must succeed.
    let st = tmpdir("negctl");
    let o = run(&["selftest", "--json", "--no-sandbox"], &st);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    assert!(v["failed"].as_u64().unwrap() >= 3, "{v}");
    assert!(!o.status.success());
}

#[test]
fn netcheck_passes() {
    let st = tmpdir("net");
    let o = run(&["netcheck", "--json"], &st);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["netcheck"]["network_sockets"], 0);
    assert_eq!(v["netcheck"]["listening_sockets"], 0);
}

#[test]
fn fixture_findings_are_classified_correctly() {
    let st = tmpdir("fx");
    let r = fixture_root();
    let p = pw_fixture();
    let o = run(&["--root", r.to_str().unwrap(), "--pw-dump", p.to_str().unwrap(), "status", "--json"], &st);
    assert!(o.status.success());
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let items = v.as_array().unwrap();
    let has = |cat: &str, needle: &str| items.iter().any(|f| f["category"] == cat && f["title"].as_str().unwrap().contains(needle));
    assert!(has("detected_activity", "Capture stream RUNNING on /dev/snd/pcmC0D0c"));
    assert!(has("detected_activity", "Firefox (pid 4242) recording"));
    assert!(has("detected_activity", "PLAYBACK audio"));
    assert!(has("detected_configuration", "retasked as INPUT"));
    assert!(has("potential_exposure", "input-capable in silicon"));
    assert!(has("info", "Virtual audio source"));
    assert!(has("info", "NDI library loaded"));
    // A hardware capability must never be reported as activity.
    for f in items.iter().filter(|f| f["category"] == "detected_activity") {
        assert!(!f["title"].as_str().unwrap().contains("capable"), "{f}");
    }
    // The non-audio USB device must be ignored.
    let o = run(&["--root", r.to_str().unwrap(), "usb", "--json"], &st);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
}

#[test]
fn baseline_detects_codec_override_change() {
    let st = tmpdir("baseline");
    // Copy the fixture so it can be modified.
    let src = fixture_root();
    let dst = st.join("root");
    copy_tree(&src, &dst);
    let r = dst.to_str().unwrap();
    assert!(run(&["--root", r, "--no-pipewire", "baseline", "save"], &st).status.success());
    let o = run(&["--root", r, "--no-pipewire", "baseline", "diff", "--json"], &st);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 0);
    // Simulate an attacker retasking the headphone pin 0x1b as a mic input.
    std::fs::write(dst.join("sys/class/sound/hwC0D0/user_pin_configs"), "0x15 0x01a19020\n0x1b 0x02a19040\n").unwrap();
    let o = run(&["--root", r, "--no-pipewire", "baseline", "diff", "--json"], &st);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v.as_array().unwrap().iter().any(|c| c["key"].as_str().unwrap().contains("pin:0x1b/user_cfg")), "{v}");
    // ...and the change is in the local event log.
    let log = std::fs::read_to_string(st.join("events.jsonl")).unwrap();
    assert!(log.contains("pin:0x1b/user_cfg"));
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(src).unwrap().flatten() {
        let t = dst.join(e.file_name());
        let md = std::fs::symlink_metadata(e.path()).unwrap();
        if md.file_type().is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(e.path()).unwrap(), &t).unwrap();
        } else if md.is_dir() {
            copy_tree(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), &t).unwrap();
        }
    }
}

#[test]
fn changes_require_explicit_confirmation() {
    let st = tmpdir("confirm");
    let o = run(&["lockdown", "apply", "--user"], &st);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("--yes"));
    assert!(!st.join("config/wireplumber").exists(), "nothing may be written without confirmation");
}

#[test]
fn user_lockdown_is_reversible() {
    let st = tmpdir("reversible");
    let o = run(&["lockdown", "apply", "--user", "--yes"], &st);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let conf = st.join("config/wireplumber/wireplumber.conf.d/51-audioguard-playback-only.conf");
    assert!(conf.exists());
    let o = run(&["restore", "--yes"], &st);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!conf.exists());
    assert!(!st.join("config/wireplumber/main.lua.d/51-audioguard-playback-only.lua").exists());
}

/// Trace the real binary and check, at the syscall level, that inspection
/// creates no network socket and never opens a PCM or hwdep node.
#[test]
fn strace_no_network_no_pcm_open() {
    if Command::new("strace").arg("-V").output().is_err() {
        eprintln!("SKIP: strace not installed");
        return;
    }
    let st = tmpdir("strace");
    let log = st.join("trace.log");
    let r = fixture_root();
    for args in [
        vec!["--no-sandbox", "--no-pipewire", "inspect"],
        vec!["--no-pipewire", "inspect"],
        vec!["--root", r.to_str().unwrap(), "--no-pipewire", "inspect"],
    ] {
        let o = Command::new("strace")
            .args(["-f", "-qq", "-e", "trace=socket,connect,bind,listen,sendto,sendmsg,open,openat,openat2", "-o"])
            .arg(&log)
            .arg(bin())
            .args(&args)
            .env("AUDIOGUARD_STATE_DIR", &st)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        if !o.status.success() && !log.exists() {
            eprintln!("SKIP: strace could not trace ({})", String::from_utf8_lossy(&o.stderr));
            return;
        }
        let t = std::fs::read_to_string(&log).unwrap();
        for line in t.lines() {
            assert!(!line.contains("AF_INET"), "network socket: {line}");
            assert!(!line.contains("AF_PACKET"), "packet socket: {line}");
            assert!(!line.contains("connect(") || line.contains("AF_UNIX"), "non-local connect: {line}");
            assert!(!line.contains("listen("), "listen: {line}");
            assert!(!line.contains("\"/dev/snd/pcm"), "PCM node opened: {line}");
            assert!(!line.contains("\"/dev/snd/hwC"), "hwdep node opened: {line}");
        }
    }
}

/// No networking API may appear anywhere in the workspace sources.
#[test]
fn source_contains_no_network_apis() {
    let forbidden = [
        "std::net", "TcpStream", "TcpListener", "UdpSocket", "reqwest", "hyper::", "ureq", "tokio::net", "AF_INET",
        "sockaddr_in",
    ];
    let mut checked = 0;
    let mut stack = vec![workspace().join("crates")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
                let text = std::fs::read_to_string(&p).unwrap();
                checked += 1;
                for (i, line) in text.lines().enumerate() {
                    for f in forbidden {
                        if line.contains(f) {
                            // The sandbox self-test deliberately *tries* to create
                            // AF_INET sockets to prove they are blocked; this
                            // test file names the strings it looks for.
                            // netcheck.rs only *names* families to classify fds it already holds.
                            let allowed = ((p.ends_with("sandbox.rs") || p.ends_with("netcheck.rs")) && f == "AF_INET")
                                || p.ends_with("security.rs");
                            assert!(allowed, "{}:{}: forbidden network API `{f}`", p.display(), i + 1);
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 10);
}

/// The resolved dependency graph for the platform being built (normal and
/// build dependencies, all workspace members including the GUI) must not
/// contain HTTP, TLS, DNS or async networking crates.
///
/// Note: Cargo.lock lists `tokio` because winit depends on
/// `wasm-bindgen-futures` on the wasm32 web target only; it is never compiled
/// for Linux, which is what this test checks.
#[test]
fn dependency_tree_has_no_network_crates() {
    let out = Command::new(env!("CARGO"))
        .args(["tree", "--offline", "--workspace", "-e", "normal,build", "--prefix", "none", "--format", "{p}"])
        .current_dir(workspace())
        .output()
        .unwrap();
    if !out.status.success() {
        eprintln!("SKIP: cargo tree failed: {}", String::from_utf8_lossy(&out.stderr));
        return;
    }
    let tree = String::from_utf8_lossy(&out.stdout);
    let denied = [
        "reqwest", "hyper", "ureq", "curl", "isahc", "rustls", "openssl", "native-tls", "h2", "tokio", "async-std",
        "surf", "attohttpc", "socket2", "trust-dns-resolver", "hickory-resolver", "mio",
    ];
    let mut n = 0;
    for line in tree.lines() {
        let Some(name) = line.split_whitespace().next() else { continue };
        n += 1;
        assert!(!denied.contains(&name), "network crate `{name}` in dependency graph");
    }
    assert!(n > 3);
}

/// The security-critical binaries (core, CLI, root helper) depend only on
/// libc and serde/serde_json.
#[test]
fn core_dependencies_are_minimal() {
    let out = Command::new(env!("CARGO"))
        .args(["tree", "--offline", "-p", "audioguard-cli", "-p", "audioguard-priv", "--target", "all", "-e", "normal", "--prefix", "none", "--format", "{p}"])
        .current_dir(workspace())
        .output()
        .unwrap();
    if !out.status.success() {
        eprintln!("SKIP: cargo tree failed");
        return;
    }
    let allowed = ["audioguard-cli", "audioguard-priv", "audioguard-core", "libc", "serde", "serde_core", "serde_derive", "serde_json", "itoa", "ryu", "memchr", "zmij", "proc-macro2", "quote", "syn", "unicode-ident"];
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(name) = line.split_whitespace().next() else { continue };
        assert!(allowed.contains(&name), "unexpected dependency `{name}` in security-critical binaries");
    }
}
