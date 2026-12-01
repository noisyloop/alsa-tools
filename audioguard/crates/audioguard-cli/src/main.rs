// SPDX-License-Identifier: GPL-2.0-or-later
//! `audioguard` — command-line front end.
//!
//! Read-only commands sandbox themselves (seccomp + Landlock) before touching
//! anything. Commands that change configuration never run implicitly, print
//! exactly what they will do, and ask for confirmation.
use audioguard_core::{
    eventlog::{self, Severity},
    findings, inspect, netcheck, paths, policy, report, sandbox, snapshot, InspectOptions, Inventory, SysRoot,
};
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "\
AudioGuard — Linux audio privacy and hardware control (offline, read-only by default)

USAGE: audioguard [OPTIONS] <COMMAND> [ARGS]

Read-only commands (run sandboxed: no network sockets, no audio device access):
  status                 Findings summary (default command)
  inspect                Full hardware capability report
  codecs                 HD Audio codecs and jack (pin) configuration
  usb                    USB audio devices and descriptors
  nodes                  /dev/snd device nodes and permissions
  processes              Processes using audio devices; active capture
  routing                PipeWire / PulseAudio / JACK routing, virtual devices
  mixer                  Hardware mixer controls (read-only)
  baseline save          Record the current configuration as the baseline
  baseline diff          Compare the current configuration with the baseline
  log [--tail N]         Show the local security event log
  netcheck               Verify this process has no network sockets
  selftest               Prove the sandbox blocks network and audio access
  watch [--interval S]   Foreground monitor: report capture activity and
                         configuration changes until Ctrl-C

Commands that change configuration (always ask first, always reversible):
  lockdown plan          Show what lockdown would change
  lockdown status        Show which protections are installed / in effect
  lockdown apply [--user] [--system] [--codec] [--restart-wireplumber]
                         --user    playback-only mode in PipeWire (no root)
                         --system  capture nodes root-only via udev (sudo)
                         --codec   hwdep (codec verb) nodes root-only (sudo)
                         (no flag = --user --system)
  restore [--force]      Undo everything AudioGuard installed

OPTIONS:
  --json                 Machine-readable output where supported
  --root DIR             Inspect a fixture tree instead of the live system
  --pw-dump FILE         Read the PipeWire graph from a pw-dump JSON file
  --no-pipewire          Do not query PipeWire
  --no-mixer             Do not open ALSA control nodes
  --no-sandbox           Do not apply the seccomp/Landlock self-sandbox
  --yes                  Do not ask for confirmation (for scripted use)
";

#[derive(Default)]
struct Opts {
    json: bool,
    root: Option<PathBuf>,
    pw_dump: Option<PathBuf>,
    no_pipewire: bool,
    no_mixer: bool,
    no_sandbox: bool,
    yes: bool,
    force: bool,
    tail: Option<usize>,
    interval: Option<u64>,
    user: bool,
    system: bool,
    codec: bool,
    restart_wp: bool,
    args: Vec<String>,
}

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => o.json = true,
            "--root" => o.root = Some(it.next().ok_or("--root needs a value")?.into()),
            "--pw-dump" => o.pw_dump = Some(it.next().ok_or("--pw-dump needs a value")?.into()),
            "--no-pipewire" => o.no_pipewire = true,
            "--no-mixer" => o.no_mixer = true,
            "--no-sandbox" => o.no_sandbox = true,
            "--yes" | "-y" => o.yes = true,
            "--force" => o.force = true,
            "--tail" => o.tail = Some(it.next().ok_or("--tail needs a value")?.parse().map_err(|_| "bad --tail")?),
            "--interval" => o.interval = Some(it.next().ok_or("--interval needs a value")?.parse().map_err(|_| "bad --interval")?),
            "--user" => o.user = true,
            "--system" => o.system = true,
            "--codec" => o.codec = true,
            "--restart-wireplumber" => o.restart_wp = true,
            "-h" | "--help" => o.args.insert(0, "help".into()),
            "-V" | "--version" => o.args.insert(0, "version".into()),
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            _ => o.args.push(a),
        }
    }
    Ok(o)
}

fn main() -> ExitCode {
    // Exit quietly when the output pipe closes (e.g. `audioguard inspect | head`).
    // SAFETY: setting a signal disposition at startup, before any threads.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let o = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("audioguard: {e}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    let cmd: Vec<&str> = o.args.iter().map(|s| s.as_str()).collect();
    let r = match cmd.as_slice() {
        [] | ["status"] => sandboxed(&o, cmd_status),
        ["inspect"] => sandboxed(&o, |o, inv, _| {
            if o.json {
                println!("{}", serde_json::to_string_pretty(inv).unwrap());
            } else {
                print!("{}", report::full_report(inv, &findings::analyze(inv)));
            }
            Ok(())
        }),
        ["codecs"] => sandboxed(&o, |o, inv, _| out(o, &inv.codecs, report::codecs_text(inv))),
        ["usb"] => sandboxed(&o, |o, inv, _| out(o, &inv.usb_devices, report::usb_text(inv))),
        ["nodes"] => sandboxed(&o, |o, inv, _| out(o, &inv.device_nodes, report::nodes_text(inv))),
        ["processes"] => sandboxed(&o, |o, inv, _| out(o, &inv.processes, report::processes_text(inv))),
        ["routing"] => sandboxed(&o, |o, inv, _| out(o, &inv.pipewire, report::routing_text(inv))),
        ["mixer"] => sandboxed(&o, |o, inv, _| out(o, &inv.mixers, mixer_text(inv))),
        ["baseline", "save"] => sandboxed(&o, cmd_baseline_save),
        ["baseline", "diff"] => sandboxed(&o, cmd_baseline_diff),
        ["log"] => cmd_log(&o),
        ["netcheck"] => cmd_netcheck(&o),
        ["selftest"] => cmd_selftest(&o),
        ["watch"] => sandboxed(&o, cmd_watch),
        ["lockdown", "plan"] => cmd_lockdown_plan(&o),
        ["lockdown", "status"] => cmd_lockdown_status(&o),
        ["lockdown", "apply"] => cmd_lockdown_apply(&o),
        ["restore"] => cmd_restore(&o),
        ["help"] => {
            print!("{HELP}");
            Ok(())
        }
        ["version"] => {
            println!("audioguard {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err(format!("unknown command: {}\n\n{HELP}", cmd.join(" "))),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("audioguard: {e}");
            ExitCode::FAILURE
        }
    }
}

fn out<T: serde::Serialize>(o: &Opts, v: &T, text: String) -> Result<(), String> {
    if o.json {
        println!("{}", serde_json::to_string_pretty(v).map_err(|e| e.to_string())?);
    } else {
        print!("{text}");
    }
    Ok(())
}

fn sysroot(o: &Opts) -> SysRoot {
    o.root.clone().map(SysRoot::new).unwrap_or_else(SysRoot::host)
}

fn inspect_opts(o: &Opts) -> InspectOptions {
    InspectOptions { pw_dump_file: o.pw_dump.clone(), skip_pipewire: o.no_pipewire, skip_mixer: o.no_mixer }
}

/// Apply the self-sandbox appropriate for read-only commands.
fn apply_sandbox(o: &Opts) -> sandbox::SandboxStatus {
    if o.no_sandbox {
        return sandbox::SandboxStatus::none();
    }
    let state = paths::ensure_state_dir().ok();
    let mut write: Vec<PathBuf> = state.into_iter().collect();
    write.retain(|p| p.exists());
    let st = sandbox::apply(Some(&sandbox::LandlockPolicy::inspector(!o.no_mixer, &write)));
    if let Err(e) = &st.seccomp {
        eprintln!("audioguard: WARNING: seccomp sandbox not active: {e}");
    }
    st
}

fn sandboxed(
    o: &Opts,
    f: impl FnOnce(&Opts, &Inventory, &sandbox::SandboxStatus) -> Result<(), String>,
) -> Result<(), String> {
    let st = apply_sandbox(o);
    let inv = inspect(&sysroot(o), &inspect_opts(o));
    f(o, &inv, &st)
}

fn cmd_status(o: &Opts, inv: &Inventory, st: &sandbox::SandboxStatus) -> Result<(), String> {
    let fs = findings::analyze(inv);
    if o.json {
        println!("{}", serde_json::to_string_pretty(&fs).unwrap());
        return Ok(());
    }
    println!("AudioGuard status — {} sound card(s), {} codec(s), {} USB audio device(s)", inv.cards.len(), inv.codecs.len(), inv.usb_devices.len());
    println!(
        "Self-sandbox: seccomp {}, Landlock {}",
        if st.seccomp.is_ok() { "active".to_string() } else { format!("OFF ({})", st.seccomp.clone().unwrap_err()) },
        match &st.landlock {
            Ok(v) => format!("active (ABI {v})"),
            Err(e) => format!("off ({e})"),
        }
    );
    println!();
    print!("{}", report::findings_text(&fs));
    Ok(())
}

fn mixer_text(inv: &Inventory) -> String {
    let mut s = String::new();
    if inv.mixers.is_empty() {
        s.push_str("No mixer data (no cards, --no-mixer, or fixture root).\n");
    }
    for m in &inv.mixers {
        s.push_str(&format!("Card {}:\n", m.card));
        if let Some(e) = &m.error {
            s.push_str(&format!("  error: {e}\n"));
        }
        for c in &m.controls {
            s.push_str(&format!(
                "  {:>4} {:<44} {:<10} {}{} {:?}{}\n",
                c.numid,
                format!("'{}',{}", c.name, c.index),
                c.kind,
                if c.readable { 'r' } else { '-' },
                if c.writable { 'w' } else { '-' },
                c.values,
                if c.capture_related { "  [capture]" } else { "" }
            ));
        }
    }
    s
}

fn cmd_baseline_save(o: &Opts, inv: &Inventory, _: &sandbox::SandboxStatus) -> Result<(), String> {
    let b = snapshot::baseline_from(inv);
    let p = snapshot::baseline_path();
    snapshot::save(&b, &p).map_err(|e| format!("{}: {e}", p.display()))?;
    let _ = eventlog::record(Severity::Info, "baseline_saved", format!("{} items", b.items.len()));
    if !o.json {
        println!("Baseline with {} items saved to {}", b.items.len(), p.display());
    }
    Ok(())
}

fn cmd_baseline_diff(o: &Opts, inv: &Inventory, _: &sandbox::SandboxStatus) -> Result<(), String> {
    let p = snapshot::baseline_path();
    let base = snapshot::load(&p).ok_or_else(|| format!("no baseline at {} — run `audioguard baseline save` first", p.display()))?;
    let changes = snapshot::diff(&base, &snapshot::baseline_from(inv));
    for c in &changes {
        let sev = if c.security_relevant() { Severity::Warning } else { Severity::Notice };
        let _ = eventlog::record(sev, "config_change", c.describe());
    }
    if o.json {
        println!("{}", serde_json::to_string_pretty(&changes).unwrap());
    } else if changes.is_empty() {
        println!("No changes since baseline of {}.", eventlog::fmt_ts(base.created_at));
    } else {
        println!("{} change(s) since baseline of {}:", changes.len(), eventlog::fmt_ts(base.created_at));
        for c in &changes {
            println!("  {}{}", if c.security_relevant() { "! " } else { "  " }, c.describe());
        }
    }
    Ok(())
}

fn cmd_log(o: &Opts) -> Result<(), String> {
    apply_sandbox(o);
    let ev = eventlog::read();
    let start = o.tail.map(|n| ev.len().saturating_sub(n)).unwrap_or(0);
    if o.json {
        println!("{}", serde_json::to_string_pretty(&ev[start..]).unwrap());
        return Ok(());
    }
    if ev.is_empty() {
        println!("Event log is empty ({}).", eventlog::log_path().display());
    }
    for e in &ev[start..] {
        println!("{}  {:<8} {:<18} {}", eventlog::fmt_ts(e.ts), format!("{:?}", e.severity), e.kind, e.message);
    }
    Ok(())
}

fn netcheck_text(c: &netcheck::NetCheck, st: &sandbox::SandboxStatus) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "Network sockets held by this process: {}\nListening sockets: {}\nAll sockets: {}\n",
        c.network_sockets,
        c.listening_sockets,
        if c.sockets.is_empty() { "none".into() } else { c.sockets.iter().map(|x| format!("fd {} {}", x.fd, x.family)).collect::<Vec<_>>().join(", ") }
    ));
    s.push_str(&format!(
        "Network namespace interfaces: {} ({})\n",
        c.interfaces.join(", "),
        if c.isolated_namespace { "isolated: loopback only" } else { "shared with the host" }
    ));
    s.push_str(&format!(
        "seccomp mode: {:?}  no_new_privs: {:?}  socket filter installed: {}\n",
        c.seccomp_mode,
        c.no_new_privs,
        st.seccomp.is_ok()
    ));
    s.push_str(&format!("\nVERDICT: {}\n", if c.passes() { "PASS — no network sockets, nothing listening" } else { "FAIL" }));
    s
}

fn cmd_netcheck(o: &Opts) -> Result<(), String> {
    let st = apply_sandbox(o);
    let c = netcheck::check();
    if o.json {
        println!("{}", serde_json::json!({ "netcheck": c, "sandbox": st }));
    } else {
        print!("{}", netcheck_text(&c, &st));
    }
    if c.passes() { Ok(()) } else { Err("network check failed".into()) }
}

fn cmd_selftest(o: &Opts) -> Result<(), String> {
    let st = if o.no_sandbox { sandbox::SandboxStatus::none() } else { apply_sandbox(o) };
    let probes = sandbox::self_test(&st);
    let failed = probes.iter().filter(|p| !p.blocked && !p.skipped).count();
    if o.json {
        println!("{}", serde_json::json!({ "sandbox": st, "probes": probes, "failed": failed }));
    } else {
        println!("seccomp: {:?}\nLandlock: {:?}\n", st.seccomp, st.landlock);
        for p in &probes {
            let mark = if p.skipped { "SKIP   " } else if p.blocked { "BLOCKED" } else { "ALLOWED" };
            println!("  [{mark}] {:<52} {}", p.name, p.detail);
        }
        println!("\n{}", if failed == 0 { "PASS: every applicable forbidden operation was refused by the kernel." } else { "FAIL: some forbidden operations were allowed." });
    }
    if failed == 0 { Ok(()) } else { Err(format!("{failed} probe(s) not blocked")) }
}

fn cmd_watch(o: &Opts, first: &Inventory, _: &sandbox::SandboxStatus) -> Result<(), String> {
    let interval = std::time::Duration::from_secs(o.interval.unwrap_or(3).max(1));
    let root = sysroot(o);
    let iopts = inspect_opts(o);
    let mut prev_base = snapshot::baseline_from(first);
    let key = |f: &findings::Finding| format!("{}|{}", f.subject, f.title);
    let mut prev_act: std::collections::BTreeSet<String> =
        findings::analyze(first).iter().filter(|f| f.category == findings::Category::DetectedActivity).map(key).collect();
    println!("Watching (interval {}s). Ctrl-C to stop. Current activity:", interval.as_secs());
    for a in &prev_act {
        println!("  {a}");
    }
    loop {
        std::thread::sleep(interval);
        let inv = inspect(&root, &iopts);
        let act: std::collections::BTreeSet<String> =
            findings::analyze(&inv).iter().filter(|f| f.category == findings::Category::DetectedActivity).map(key).collect();
        for a in act.difference(&prev_act) {
            println!("{}  CAPTURE STARTED  {a}", eventlog::fmt_ts(inv.generated_at));
            let _ = eventlog::record(Severity::Alert, "capture_started", a.clone());
        }
        for a in prev_act.difference(&act) {
            println!("{}  capture stopped  {a}", eventlog::fmt_ts(inv.generated_at));
            let _ = eventlog::record(Severity::Info, "capture_stopped", a.clone());
        }
        let base = snapshot::baseline_from(&inv);
        for c in snapshot::diff(&prev_base, &base) {
            println!("{}  CONFIG  {}", eventlog::fmt_ts(inv.generated_at), c.describe());
            let sev = if c.security_relevant() { Severity::Warning } else { Severity::Notice };
            let _ = eventlog::record(sev, "config_change", c.describe());
        }
        prev_act = act;
        prev_base = base;
        let _ = std::io::stdout().flush();
    }
}

// ---------------------------------------------------------------------------
// Configuration-changing commands (not sandboxed: they may need sudo, which
// no_new_privs would block). They never touch the network either; see
// docs/VERIFICATION.md for how to confirm with strace.

fn levels(o: &Opts) -> (bool, bool, bool) {
    if !o.user && !o.system && !o.codec {
        (true, true, false)
    } else {
        (o.user, o.system, o.codec)
    }
}

fn plan_text(user: bool, system: bool, codec: bool) -> String {
    let (cfg, st) = policy::default_dirs();
    let mut s = String::new();
    if user {
        s.push_str("[user] Playback-only mode in PipeWire/WirePlumber (no root needed):\n");
        for (rel, content) in policy::user_policy_files() {
            s.push_str(&format!("  write {}\n", cfg.join(rel).display()));
            for l in content.lines() {
                s.push_str(&format!("    | {l}\n"));
            }
        }
        s.push_str(&format!("  record changes in {}\n", st.join("user-policy-manifest.json").display()));
        s.push_str("  effect: after restarting WirePlumber, PipeWire exposes no ALSA capture nodes and\n          Bluetooth headsets connect in playback-only profiles.\n  limit:  programs that open ALSA devices directly are not affected.\n\n");
    }
    if system {
        s.push_str(&format!("[system] Capture lockdown (runs `sudo audioguard-priv lock-capture`):\n  write {}/{}\n", policy::UDEV_RULES_DIR, policy::CAPTURE_RULE_FILE));
        for l in policy::CAPTURE_RULE.lines() {
            s.push_str(&format!("    | {l}\n"));
        }
        s.push_str("  reload udev rules; set existing /dev/snd/pcm*c to root:root 0600; remove their ACLs\n  record original owner/mode/ACL of each node in /var/lib/audioguard/ for restore\n  effect: the kernel refuses capture-node opens by every non-root process. Playback unaffected.\n  limit:  root processes can still capture.\n\n");
    }
    if codec {
        s.push_str(&format!("[codec] Codec-verb lockdown (runs `sudo audioguard-priv lock-codec`):\n  write {}/{}\n", policy::UDEV_RULES_DIR, policy::CODEC_RULE_FILE));
        for l in policy::CODEC_RULE.lines() {
            s.push_str(&format!("    | {l}\n"));
        }
        s.push_str("  effect: unprivileged processes can no longer send raw codec verbs (jack retasking at runtime).\n  limit:  hdajackretask / hda-verb then require root.\n\n");
    }
    s
}

fn confirm(o: &Opts, what: &str) -> Result<(), String> {
    if o.yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err("refusing to change configuration without a terminal; pass --yes to confirm".into());
    }
    print!("{what}\nType 'yes' to continue: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    if line.trim() == "yes" { Ok(()) } else { Err("cancelled; nothing was changed".into()) }
}

fn priv_helper() -> String {
    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            let p = dir.join("audioguard-priv");
            if p.exists() {
                return p.display().to_string();
            }
        }
    }
    "audioguard-priv".into()
}

fn run_priv(op: &str) -> Result<(), String> {
    let helper = priv_helper();
    // SAFETY: geteuid never fails.
    let is_root = unsafe { libc::geteuid() } == 0;
    let mut cmd = if is_root {
        std::process::Command::new(&helper)
    } else {
        let mut c = std::process::Command::new("sudo");
        c.arg("--").arg(&helper);
        c
    };
    cmd.arg(op);
    println!("Running: {}{} {op}", if is_root { "" } else { "sudo -- " }, helper);
    let st = cmd.status().map_err(|e| format!("could not run {helper}: {e}"))?;
    if st.success() { Ok(()) } else { Err(format!("{helper} {op} failed ({st})")) }
}

fn cmd_lockdown_plan(o: &Opts) -> Result<(), String> {
    let (u, s, c) = levels(o);
    print!("{}", plan_text(u, s, c));
    println!("Nothing has been changed. Apply with: audioguard lockdown apply{}{}{}", if o.user { " --user" } else { "" }, if o.system { " --system" } else { "" }, if o.codec { " --codec" } else { "" });
    Ok(())
}

fn cmd_lockdown_status(o: &Opts) -> Result<(), String> {
    let (cfg, _) = policy::default_dirs();
    let user = policy::user_policy_status(&cfg);
    let sys = policy::system_policy_status();
    if o.json {
        println!("{}", serde_json::json!({ "user": user, "system": sys }));
        return Ok(());
    }
    println!("User-level playback-only policy:");
    for (p, s) in user {
        println!("  {:?}  {}", s, p.display());
    }
    println!("System-level udev rules:");
    println!("  {:?}  {}/{}", sys.capture_rule, policy::UDEV_RULES_DIR, policy::CAPTURE_RULE_FILE);
    println!("  {:?}  {}/{}", sys.codec_rule, policy::UDEV_RULES_DIR, policy::CODEC_RULE_FILE);
    println!("\nRun `audioguard status` to see whether the protections are verified in effect.");
    Ok(())
}

fn cmd_lockdown_apply(o: &Opts) -> Result<(), String> {
    let (u, s, c) = levels(o);
    confirm(o, &format!("The following changes will be made:\n\n{}", plan_text(u, s, c)))?;
    if u {
        let (cfg, st) = policy::default_dirs();
        for a in policy::apply_user_policy(&cfg, &st)? {
            println!("  {a}");
        }
        let _ = eventlog::record(Severity::Notice, "lockdown_user_applied", "playback-only WirePlumber policy installed");
        if o.restart_wp {
            match policy::restart_wireplumber() {
                Ok(()) => println!("  restarted WirePlumber"),
                Err(e) => println!("  could not restart WirePlumber: {e}"),
            }
        } else {
            println!("  Restart WirePlumber to activate: systemctl --user restart wireplumber");
        }
    }
    if s {
        run_priv("lock-capture")?;
        let _ = eventlog::record(Severity::Notice, "lockdown_system_applied", "capture nodes made root-only");
    }
    if c {
        run_priv("lock-codec")?;
        let _ = eventlog::record(Severity::Notice, "lockdown_codec_applied", "hwdep nodes made root-only");
    }
    println!("\nDone. Verify with: audioguard status");
    Ok(())
}

fn cmd_restore(o: &Opts) -> Result<(), String> {
    let sys = policy::system_policy_status();
    let (_, st) = policy::default_dirs();
    let has_user = policy::load_manifest(&st).is_some();
    let has_cap = sys.capture_rule != policy::FileState::Absent;
    let has_codec = sys.codec_rule != policy::FileState::Absent;
    if !has_user && !has_cap && !has_codec {
        println!("Nothing to restore: no AudioGuard policy is installed.");
        return Ok(());
    }
    let mut plan = String::from("Restore will:\n");
    if has_user {
        plan.push_str("  - remove the playback-only WirePlumber files (restoring any files they replaced)\n");
    }
    if has_cap {
        plan.push_str("  - sudo audioguard-priv unlock-capture (remove udev rule, restore node permissions/ACLs)\n");
    }
    if has_codec {
        plan.push_str("  - sudo audioguard-priv unlock-codec\n");
    }
    confirm(o, &plan)?;
    if has_user {
        for a in policy::restore_user_policy(&st, o.force)? {
            println!("  {a}");
        }
        println!("  Restart WirePlumber to re-enable microphones: systemctl --user restart wireplumber");
        let _ = eventlog::record(Severity::Notice, "lockdown_user_restored", "playback-only policy removed");
    }
    if has_cap {
        run_priv("unlock-capture")?;
        let _ = eventlog::record(Severity::Notice, "lockdown_system_restored", "capture lockdown removed");
    }
    if has_codec {
        run_priv("unlock-codec")?;
        let _ = eventlog::record(Severity::Notice, "lockdown_codec_restored", "codec lockdown removed");
    }
    Ok(())
}
