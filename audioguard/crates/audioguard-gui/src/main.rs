// SPDX-License-Identifier: GPL-2.0-or-later
//! AudioGuard desktop interface.
//!
//! Native window via eframe/egui (OpenGL). No embedded web view, no HTTP
//! server, no network. The process sandboxes itself (seccomp + Landlock)
//! before opening the window, so it can never open an audio capture node or
//! a network socket, and can never gain privileges (no_new_privs). System-level
//! lockdown therefore runs from a terminal through `audioguard-priv`; the GUI
//! shows the exact command.
mod draw;

use audioguard_core::{
    alsa::{Direction, NodeKind},
    eventlog::{self, Event, Severity},
    findings::{self, Category, Finding},
    hda::{pincap_flags, pinctl_flags, PinExposure},
    netcheck::{self, NetCheck},
    paths, policy, report, sandbox, snapshot, InspectOptions, Inventory, SysRoot,
};
use eframe::egui::{self, Color32, RichText};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

pub const RED: Color32 = Color32::from_rgb(0xe5, 0x48, 0x4d);
pub const ORANGE: Color32 = Color32::from_rgb(0xf7, 0x6b, 0x15);
pub const AMBER: Color32 = Color32::from_rgb(0xff, 0xc5, 0x3d);
pub const GREEN: Color32 = Color32::from_rgb(0x46, 0xa7, 0x58);
pub const GREY: Color32 = Color32::from_rgb(0x8b, 0x8d, 0x98);
pub const BLUE: Color32 = Color32::from_rgb(0x5b, 0x8d, 0xef);
pub const PANEL: Color32 = Color32::from_rgb(0x1c, 0x1e, 0x24);
pub const BG: Color32 = Color32::from_rgb(0x12, 0x13, 0x17);
pub const TEXT_DIM: Color32 = Color32::from_rgb(0xa0, 0xa3, 0xad);

pub fn cat_color(c: Category) -> Color32 {
    match c {
        Category::DetectedActivity => RED,
        Category::DetectedConfiguration => ORANGE,
        Category::PotentialExposure => AMBER,
        Category::VerifiedProtection => GREEN,
        Category::Unsupported => GREY,
        Category::Info => BLUE,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Findings,
    Topology,
    SignalFlow,
    Permissions,
    Jacks,
    Processes,
    Lockdown,
    EventLog,
    Network,
    Report,
}

const PAGES: [(Page, &str); 11] = [
    (Page::Overview, "Overview"),
    (Page::Findings, "Findings"),
    (Page::Topology, "Hardware topology"),
    (Page::SignalFlow, "Signal flow"),
    (Page::Permissions, "Recording permissions"),
    (Page::Jacks, "Jack inspector"),
    (Page::Processes, "Audio processes"),
    (Page::Lockdown, "Lockdown & restore"),
    (Page::EventLog, "Security event log"),
    (Page::Network, "Network isolation"),
    (Page::Report, "Capability report"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    ApplyPlaybackOnly,
    RestoreUser,
}

struct Snapshot {
    inv: Inventory,
    findings: Vec<Finding>,
    net: NetCheck,
}

struct App {
    root: SysRoot,
    opts: InspectOptions,
    sandbox: sandbox::SandboxStatus,
    page: Page,
    data: Option<Snapshot>,
    rx: Option<Receiver<Snapshot>>,
    last_refresh: Option<Instant>,
    auto_refresh: bool,
    interval: u64,
    filter: BTreeSet<Category>,
    events: Vec<Event>,
    prev_activity: Option<BTreeSet<String>>,
    prev_baseline: Option<snapshot::Baseline>,
    baseline_changes: Vec<snapshot::Change>,
    pending: Option<Pending>,
    message: Option<(Color32, String)>,
    probes: Option<Vec<sandbox::Probe>>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, root: SysRoot, opts: InspectOptions, sandbox: sandbox::SandboxStatus) -> Self {
        let ctx = &cc.egui_ctx;
        ctx.set_theme(egui::ThemePreference::Dark);
        let mut v = egui::Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = PANEL;
        v.extreme_bg_color = Color32::from_rgb(0x0c, 0x0d, 0x10);
        v.faint_bg_color = Color32::from_rgb(0x1a, 0x1c, 0x22);
        v.selection.bg_fill = Color32::from_rgb(0x2b, 0x45, 0x7a);
        ctx.set_visuals_of(egui::Theme::Dark, v);
        ctx.style_mut_of(egui::Theme::Dark, |s| {
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
            s.spacing.button_padding = egui::vec2(10.0, 5.0);
        });
        let mut app = App {
            root,
            opts,
            sandbox,
            page: Page::Overview,
            data: None,
            rx: None,
            last_refresh: None,
            auto_refresh: true,
            interval: 3,
            filter: Category::ALL.iter().copied().collect(),
            events: eventlog::read(),
            prev_activity: None,
            prev_baseline: snapshot::load(&snapshot::baseline_path()),
            baseline_changes: Vec::new(),
            pending: None,
            message: None,
            probes: None,
        };
        app.refresh(ctx);
        app
    }

    fn refresh(&mut self, ctx: &egui::Context) {
        if self.rx.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let root = self.root.clone();
        let opts = self.opts.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let inv = audioguard_core::inspect(&root, &opts);
            let findings = findings::analyze(&inv);
            let net = netcheck::check();
            let _ = tx.send(Snapshot { inv, findings, net });
            ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.last_refresh = Some(Instant::now());
    }

    /// Log transitions (capture start/stop, configuration changes) like `audioguard watch`.
    fn ingest(&mut self, snap: Snapshot) {
        let key = |f: &Finding| format!("{}|{}", f.subject, f.title);
        let act: BTreeSet<String> =
            snap.findings.iter().filter(|f| f.category == Category::DetectedActivity).map(key).collect();
        if let Some(prev) = &self.prev_activity {
            for a in act.difference(prev) {
                let _ = eventlog::record(Severity::Alert, "capture_started", a.clone());
            }
            for a in prev.difference(&act) {
                let _ = eventlog::record(Severity::Info, "capture_stopped", a.clone());
            }
        } else {
            for a in &act {
                let _ = eventlog::record(Severity::Notice, "capture_active_at_start", a.clone());
            }
        }
        self.prev_activity = Some(act);
        let base = snapshot::baseline_from(&snap.inv);
        if let Some(prev) = &self.prev_baseline {
            let changes = snapshot::diff(prev, &base);
            for c in &changes {
                let sev = if c.security_relevant() { Severity::Warning } else { Severity::Notice };
                let _ = eventlog::record(sev, "config_change", c.describe());
            }
            if !changes.is_empty() {
                self.baseline_changes.extend(changes);
            }
        }
        self.prev_baseline = Some(base);
        self.events = eventlog::read();
        self.data = Some(snap);
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if let Some(rx) = &self.rx {
            if let Ok(s) = rx.try_recv() {
                self.rx = None;
                self.ingest(s);
            }
        }
        if self.auto_refresh {
            let due = self.last_refresh.map(|t| t.elapsed() >= Duration::from_secs(self.interval)).unwrap_or(true);
            if due {
                self.refresh(&ctx);
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        egui::Panel::left("nav").exact_size(220.0).resizable(false).show(ui, |ui| {
            ui.add_space(10.0);
            ui.label(RichText::new("AudioGuard").size(22.0).strong().color(Color32::WHITE));
            ui.label(RichText::new("offline audio privacy").color(TEXT_DIM).size(12.0));
            ui.add_space(12.0);
            for (p, name) in PAGES {
                let mut label = RichText::new(name).size(14.5);
                if p == Page::Findings {
                    if let Some(d) = &self.data {
                        let n = d.findings.iter().filter(|f| f.category == Category::DetectedActivity).count();
                        if n > 0 {
                            label = RichText::new(format!("{name}  ({n} active)")).size(14.5).color(RED);
                        }
                    }
                }
                if ui.add_sized([200.0, 28.0], egui::Button::selectable(self.page == p, label)).clicked() {
                    self.page = p;
                }
            }
            ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                ui.add_space(8.0);
                sandbox_badge(ui, &self.sandbox);
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        self.refresh(&ctx);
                    }
                    ui.checkbox(&mut self.auto_refresh, "auto");
                });
                if self.rx.is_some() {
                    ui.label(RichText::new("inspecting…").color(TEXT_DIM));
                } else if let Some(d) = &self.data {
                    ui.label(RichText::new(format!("updated {}", eventlog::fmt_ts(d.inv.generated_at))).color(TEXT_DIM).size(11.0));
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            if let Some((c, m)) = self.message.clone() {
                egui::Frame::new().fill(PANEL).corner_radius(6).inner_margin(8).stroke(egui::Stroke::new(1.0, c)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&m).color(c));
                        if ui.small_button("dismiss").clicked() {
                            self.message = None;
                        }
                    });
                });
                ui.add_space(6.0);
            }
            let Some(_) = &self.data else {
                ui.centered_and_justified(|ui| ui.label("Inspecting audio hardware…"));
                return;
            };
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.page {
                Page::Overview => self.page_overview(ui),
                Page::Findings => self.page_findings(ui),
                Page::Topology => draw::topology(ui, &self.data.as_ref().unwrap().inv),
                Page::SignalFlow => draw::signal_flow(ui, &self.data.as_ref().unwrap().inv),
                Page::Permissions => self.page_permissions(ui),
                Page::Jacks => self.page_jacks(ui),
                Page::Processes => self.page_processes(ui),
                Page::Lockdown => self.page_lockdown(ui),
                Page::EventLog => self.page_events(ui),
                Page::Network => self.page_network(ui),
                Page::Report => self.page_report(ui),
            });
        });

        self.confirm_dialog(&ctx);
    }
}

fn sandbox_badge(ui: &mut egui::Ui, st: &sandbox::SandboxStatus) {
    let (c, t) = match (&st.seccomp, &st.landlock) {
        (Ok(()), Ok(v)) => (GREEN, format!("sandbox: seccomp + Landlock v{v}")),
        (Ok(()), Err(_)) => (AMBER, "sandbox: seccomp only".to_string()),
        _ => (RED, "sandbox: NOT ACTIVE".to_string()),
    };
    ui.label(RichText::new(t).color(c).size(11.5));
}

fn heading(ui: &mut egui::Ui, title: &str, sub: &str) {
    ui.label(RichText::new(title).size(20.0).strong().color(Color32::WHITE));
    if !sub.is_empty() {
        ui.label(RichText::new(sub).color(TEXT_DIM));
    }
    ui.add_space(8.0);
}

fn card<R>(ui: &mut egui::Ui, accent: Color32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let w = (ui.available_width() - 30.0).max(200.0);
    egui::Frame::new()
        .fill(PANEL)
        .corner_radius(8)
        .inner_margin(12)
        .stroke(egui::Stroke::new(1.0, accent.gamma_multiply(0.5)))
        .show(ui, |ui| {
            ui.set_width(w);
            add(ui)
        })
        .inner
}

fn finding_row(ui: &mut egui::Ui, f: &Finding) {
    let c = cat_color(f.category);
    card(ui, c, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(f.category.label()).color(c).strong().size(11.0));
            ui.label(RichText::new(&f.subject).color(TEXT_DIM).size(11.0));
        });
        ui.label(RichText::new(&f.title).strong().size(14.5));
        ui.label(RichText::new(&f.detail).color(Color32::from_gray(200)));
    });
    ui.add_space(4.0);
}

fn status_line(ui: &mut egui::Ui, ok: Option<bool>, label: &str, detail: &str) {
    ui.horizontal(|ui| {
        let c = match ok {
            Some(true) => GREEN,
            Some(false) => AMBER,
            None => GREY,
        };
        let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 5.0, c);
        ui.label(RichText::new(label).strong());
        ui.label(RichText::new(detail).color(TEXT_DIM));
    });
}

impl App {
    fn d(&self) -> &Snapshot {
        self.data.as_ref().unwrap()
    }

    fn page_overview(&mut self, ui: &mut egui::Ui) {
        let d = self.d();
        heading(
            ui,
            "Overview",
            &format!("{} sound card(s) · {} HD Audio codec(s) · {} USB audio device(s)", d.inv.cards.len(), d.inv.codecs.len(), d.inv.usb_devices.len()),
        );
        let counts = findings::counts(&d.findings);
        let avail = ui.available_width() - 30.0;
        ui.columns(counts.len(), |cols| {
            for (col, (cat, n)) in cols.iter_mut().zip(counts) {
                let c = cat_color(cat);
                egui::Frame::new().fill(PANEL).corner_radius(8).inner_margin(10).stroke(egui::Stroke::new(1.0, c.gamma_multiply(0.6))).show(col, |ui| {
                    ui.set_width((avail / 6.0 - 28.0).max(60.0));
                    ui.label(RichText::new(n.to_string()).size(28.0).strong().color(if n > 0 { c } else { TEXT_DIM }));
                    ui.label(RichText::new(cat.label()).size(10.5).color(c));
                });
            }
        });
        ui.add_space(10.0);
        let (cfg, _) = policy::default_dirs();
        let sys = policy::system_policy_status();
        let caps: Vec<_> = d.inv.device_nodes.iter().filter(|n| n.kind == NodeKind::PcmCapture).collect();
        let locked = !caps.is_empty() && caps.iter().all(|n| !n.readable_by_me && !n.writable_by_me);
        card(ui, BLUE, |ui| {
            ui.label(RichText::new("Protection status").strong().size(15.0));
            status_line(
                ui,
                Some(policy::user_policy_active(&cfg)),
                "Playback-only mode (PipeWire)",
                if policy::user_policy_active(&cfg) { "installed" } else { "off — microphones visible to PipeWire apps" },
            );
            status_line(
                ui,
                if caps.is_empty() { None } else { Some(locked) },
                "Capture devices (kernel permission check)",
                &if caps.is_empty() { "no capture nodes".to_string() } else if locked { format!("all {} inaccessible to you — verified", caps.len()) } else { "accessible to your user".to_string() },
            );
            status_line(ui, Some(sys.capture_rule == policy::FileState::Installed), "Capture lockdown udev rule", &format!("{:?}", sys.capture_rule));
            status_line(ui, Some(sys.codec_rule == policy::FileState::Installed), "Hardware command (hwdep) lockdown rule", &format!("{:?}", sys.codec_rule));
            status_line(ui, Some(d.net.passes()), "Network isolation of AudioGuard", if d.net.passes() { "no network sockets — verified" } else { "FAILED" });
        });
        ui.add_space(10.0);
        let act: Vec<_> = d.findings.iter().filter(|f| f.category == Category::DetectedActivity).cloned().collect();
        ui.label(RichText::new("Detected capture activity").strong().size(15.0));
        if act.is_empty() {
            ui.label(RichText::new("No audio capture observed right now.").color(GREEN));
        }
        for f in &act {
            finding_row(ui, f);
        }
        if !self.baseline_changes.is_empty() {
            ui.add_space(10.0);
            ui.label(RichText::new("Configuration changes while AudioGuard was open").strong().size(15.0));
            for c in self.baseline_changes.iter().rev().take(20) {
                ui.label(RichText::new(c.describe()).color(if c.security_relevant() { ORANGE } else { TEXT_DIM }).monospace());
            }
        }
        if !d.inv.notes.is_empty() {
            ui.add_space(10.0);
            ui.label(RichText::new("Inspection limitations").strong());
            for n in d.inv.notes.clone() {
                ui.label(RichText::new(n).color(TEXT_DIM));
            }
        }
    }

    fn page_findings(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Findings", "Hypothetical capabilities are never shown as activity. Click a category to filter.");
        ui.horizontal_wrapped(|ui| {
            for cat in Category::ALL {
                let on = self.filter.contains(&cat);
                let t = RichText::new(cat.label()).color(if on { cat_color(cat) } else { GREY }).size(12.0);
                if ui.add(egui::Button::selectable(on, t)).on_hover_text(cat.explanation()).clicked() {
                    if on {
                        self.filter.remove(&cat);
                    } else {
                        self.filter.insert(cat);
                    }
                }
            }
        });
        ui.add_space(6.0);
        let items: Vec<Finding> = self.d().findings.iter().filter(|f| self.filter.contains(&f.category)).cloned().collect();
        if items.is_empty() {
            ui.label("Nothing to show.");
        }
        for f in &items {
            finding_row(ui, f);
        }
    }

    fn page_permissions(&mut self, ui: &mut egui::Ui) {
        let d = self.d();
        heading(ui, "Recording permissions", "Who can open each capture device, as decided by the kernel (access(2)), plus PipeWire's view.");
        egui::Grid::new("perm").striped(true).num_columns(7).spacing([14.0, 6.0]).show(ui, |ui| {
            for h in ["Capture node", "Device", "Owner:group mode", "ACL", "You", "Root-only", "In use by"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for n in d.inv.device_nodes.iter().filter(|n| n.kind == NodeKind::PcmCapture) {
                let stream = d.inv.pcm_streams.iter().find(|s| s.node_path() == n.path);
                ui.label(RichText::new(&n.path).monospace());
                ui.label(stream.map(|s| s.name.clone()).unwrap_or_default());
                ui.label(RichText::new(format!("{}:{} {:04o}", n.uid, n.gid, n.mode & 0o7777)).monospace());
                ui.label(n.acl.iter().map(|a| format!("{}:{}:{}", a.tag, a.id.map(|x| x.to_string()).unwrap_or_default(), audioguard_core::alsa::perm_rwx(a.perm))).collect::<Vec<_>>().join(" "));
                let me = n.readable_by_me || n.writable_by_me;
                ui.label(RichText::new(if me { "can record" } else { "blocked" }).color(if me { AMBER } else { GREEN }));
                ui.label(RichText::new(if n.root_only() { "yes" } else { "no" }).color(if n.root_only() { GREEN } else { TEXT_DIM }));
                let users: Vec<String> = stream
                    .map(|s| s.substreams.iter().filter(|x| x.is_open()).map(|x| format!("{} pid {}", x.state, x.owner_pid.map(|p| p.to_string()).unwrap_or("?".into()))).collect())
                    .unwrap_or_default();
                ui.label(RichText::new(if users.is_empty() { "—".into() } else { users.join(", ") }).color(if users.is_empty() { TEXT_DIM } else { RED }));
                ui.end_row();
            }
        });
        ui.add_space(12.0);
        ui.label(RichText::new("PipeWire capture sources").strong().size(15.0));
        match &d.inv.pipewire {
            None => {
                ui.label(RichText::new(format!("Not available: {}", d.inv.pipewire_error.clone().unwrap_or_default())).color(GREY));
            }
            Some(g) => {
                egui::Grid::new("pwsrc").striped(true).num_columns(4).spacing([14.0, 6.0]).show(ui, |ui| {
                    for h in ["Source", "Class", "State", "Kind"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for n in g.nodes.iter().filter(|n| n.is_source()) {
                        ui.label(n.label());
                        ui.label(&n.media_class);
                        ui.label(RichText::new(&n.state).color(if n.state == "running" { RED } else { TEXT_DIM }));
                        ui.label(if n.disabled { "disabled" } else if n.is_virtual_source() { "virtual" } else { "hardware" });
                        ui.end_row();
                    }
                });
            }
        }
    }

    fn page_jacks(&mut self, ui: &mut egui::Ui) {
        let d = self.d();
        heading(
            ui,
            "Jack configuration inspector",
            "HD Audio pins: configured purpose vs. what the silicon can do. Read-only — AudioGuard never sends codec verbs.",
        );
        if d.inv.codecs.is_empty() {
            ui.label("No HD Audio codecs on this system. (USB audio interfaces have no retaskable jacks; see Hardware topology.)");
        }
        for c in &d.inv.codecs {
            card(ui, BLUE, |ui| {
                ui.label(RichText::new(format!("Card {} · codec {} · {}", c.card, c.address, c.name)).strong().size(15.0));
                ui.label(
                    RichText::new(format!(
                        "vendor {} · subsystem {} · runtime reconfiguration interface: {} · hwdep node: {}",
                        c.vendor_id.map(|v| format!("0x{v:08x}")).unwrap_or("?".into()),
                        c.subsystem_id.map(|v| format!("0x{v:08x}")).unwrap_or("?".into()),
                        if c.reconfig_interface { "present" } else { "absent" },
                        c.hwdep_node.clone().unwrap_or("none".into())
                    ))
                    .color(TEXT_DIM),
                );
                egui::Grid::new(format!("pins{}-{}", c.card, c.address)).striped(true).num_columns(8).spacing([12.0, 5.0]).show(ui, |ui| {
                    for h in ["NID", "", "Configured as", "Location", "Silicon can", "Enabled now", "Override", "Assessment"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for p in &c.pins {
                        let def = p.def();
                        ui.label(RichText::new(format!("0x{:02x}", p.nid)).monospace());
                        let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                        ui.painter().circle_filled(rect.center(), 6.0, draw::jack_color(def.color()));
                        ui.label(format!("{} [{}]", def.device_name(), def.connectivity_name()));
                        ui.label(def.location_name());
                        ui.label(p.pincap.map(|x| pincap_flags(x).join(" ")).unwrap_or("?".into()));
                        ui.label(p.pinctl.map(pinctl_flags).unwrap_or("?".into()));
                        ui.label(
                            RichText::new(match p.user_cfg {
                                Some(u) if p.overridden() => format!(
                                    "0x{u:08x} (was {})",
                                    audioguard_core::hda::PinDefault(p.driver_cfg.or(p.init_cfg).unwrap_or(0)).device_name()
                                ),
                                Some(u) => format!("0x{u:08x}"),
                                None => "—".into(),
                            })
                                .color(if p.overridden() { ORANGE } else { TEXT_DIM }),
                        );
                        let (c2, t) = match p.exposure() {
                            PinExposure::None => (TEXT_DIM, "not input-capable / unconnected"),
                            PinExposure::IntendedInput => (BLUE, "input (intended)"),
                            PinExposure::RetaskableOutput => (AMBER, "output, input-capable (potential)"),
                            PinExposure::OutputWithInputEnabled => (ORANGE, "output with input ENABLED"),
                            PinExposure::Unknown => (GREY, "unknown"),
                        };
                        ui.label(RichText::new(t).color(c2));
                        ui.end_row();
                    }
                });
            });
            ui.add_space(8.0);
        }
    }

    fn page_processes(&mut self, ui: &mut egui::Ui) {
        let d = self.d();
        heading(ui, "Active audio processes", "Open /dev/snd file descriptors, kernel capture substreams and PipeWire streams.");
        ui.label(RichText::new("Kernel capture substreams (all users)").strong().size(15.0));
        let mut any = false;
        for s in d.inv.pcm_streams.iter().filter(|s| s.direction == Direction::Capture) {
            for sub in s.substreams.iter().filter(|x| x.is_open()) {
                any = true;
                let who = sub.owner_pid.map(|p| format!("pid {p} ({})", findings::comm(&d.inv, p))).unwrap_or("unknown".into());
                ui.label(RichText::new(format!("{}  sub{}  {}  {}", s.node_path(), sub.index, sub.state, who)).color(RED).monospace());
            }
        }
        if !any {
            ui.label(RichText::new("No capture substream is open.").color(GREEN));
        }
        ui.add_space(10.0);
        egui::Grid::new("procs").striped(true).num_columns(5).spacing([14.0, 6.0]).show(ui, |ui| {
            for h in ["PID", "Process", "Access", "Software", "Device nodes"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for p in &d.inv.processes.processes {
                ui.label(RichText::new(p.pid.to_string()).monospace());
                ui.label(&p.comm);
                let mut acc = Vec::new();
                if p.capture {
                    acc.push("CAPTURE");
                }
                if p.playback {
                    acc.push("playback");
                }
                if p.hwdep {
                    acc.push("codec");
                }
                if p.control {
                    acc.push("mixer");
                }
                ui.label(RichText::new(acc.join(" ")).color(if p.capture { RED } else { Color32::from_gray(210) }));
                ui.label(format!("{}{}", p.software.clone().unwrap_or_default(), if p.ndi_loaded { " [NDI]" } else { "" }));
                ui.label(RichText::new(p.nodes.join(" ")).monospace().size(11.0));
                ui.end_row();
            }
        });
        ui.label(RichText::new(format!("{} processes scanned; {} belong to other users and need root to inspect.", d.inv.processes.total_pids, d.inv.processes.inaccessible_pids)).color(TEXT_DIM));
        if let Some(g) = &d.inv.pipewire {
            ui.add_space(10.0);
            ui.label(RichText::new("PipeWire recording streams").strong().size(15.0));
            let flows = g.capture_flows();
            if flows.is_empty() {
                ui.label(RichText::new("None.").color(GREEN));
            }
            for f in flows {
                let src: Vec<String> = f.sources.iter().map(|n| n.label()).collect();
                ui.label(
                    RichText::new(format!("[{}] {} <- {}{}", f.stream.state, f.stream.label(), src.join(", "), if f.records_playback_monitor { "  (system playback monitor)" } else { "" }))
                        .color(if f.stream.state == "running" { RED } else { TEXT_DIM }),
                );
            }
        }
    }

    fn page_lockdown(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Lockdown & restore", "Every change is opt-in, shown in full before it is made, and reversible.");
        let (cfg, st) = policy::default_dirs();
        let user_on = policy::user_policy_active(&cfg);
        card(ui, if user_on { GREEN } else { BLUE }, |ui| {
            ui.label(RichText::new("Playback-only mode (PipeWire / WirePlumber)").strong().size(15.0));
            ui.label("Disables every ALSA capture node in PipeWire and limits Bluetooth to playback roles. No root needed. Programs that open ALSA devices directly are not affected — use capture lockdown for that.");
            for (p, s) in policy::user_policy_status(&cfg) {
                ui.label(RichText::new(format!("{:?}  {}", s, p.display())).monospace().size(11.5).color(TEXT_DIM));
            }
            ui.horizontal(|ui| {
                if !user_on && ui.button("Enable playback-only mode…").clicked() {
                    self.pending = Some(Pending::ApplyPlaybackOnly);
                }
                if policy::load_manifest(&st).is_some() && ui.button("Restore original configuration…").clicked() {
                    self.pending = Some(Pending::RestoreUser);
                }
            });
        });
        ui.add_space(8.0);
        let sys = policy::system_policy_status();
        for (title, state, lock, unlock, text, explain) in [
            (
                "Capture lockdown (kernel device permissions)",
                sys.capture_rule.clone(),
                "sudo audioguard-priv lock-capture",
                "sudo audioguard-priv unlock-capture",
                policy::CAPTURE_RULE,
                "Makes every ALSA capture node root-only and stops logind from granting your session an ACL on it. The kernel then refuses capture by any non-root process — including programs that bypass PipeWire. Playback is untouched.",
            ),
            (
                "Hardware command (hwdep) lockdown",
                sys.codec_rule.clone(),
                "sudo audioguard-priv lock-codec",
                "sudo audioguard-priv unlock-codec",
                policy::CODEC_RULE,
                "Makes /dev/snd/hwC*D* root-only. The HDA driver already requires CAP_SYS_RAWIO to open its node; this adds a file-permission layer and covers other drivers' hwdep nodes.",
            ),
        ] {
            let on = state == policy::FileState::Installed;
            card(ui, if on { GREEN } else { BLUE }, |ui| {
                ui.label(RichText::new(title).strong().size(15.0));
                ui.label(explain);
                ui.label(RichText::new(format!("State: {state:?}")).color(if on { GREEN } else { TEXT_DIM }));
                ui.label(RichText::new("This window is sandboxed and can never obtain root, so run this in a terminal:").color(TEXT_DIM));
                let cmd = if on { unlock } else { lock };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(cmd).monospace().color(Color32::WHITE));
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(cmd.to_string());
                    }
                });
                egui::CollapsingHeader::new("Exact udev rule installed").id_salt(title).show(ui, |ui| {
                    ui.label(RichText::new(text).monospace().size(11.0));
                });
            });
            ui.add_space(8.0);
        }
        card(ui, ORANGE, |ui| {
            ui.label(RichText::new("Restore everything").strong().size(15.0));
            ui.label("Removes all AudioGuard changes. The user-level policy can be restored here; system-level rules need the terminal command:");
            ui.horizontal(|ui| {
                ui.label(RichText::new("audioguard restore").monospace().color(Color32::WHITE));
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text("audioguard restore".into());
                }
            });
        });
    }

    fn page_events(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Security event log", &format!("Stored locally in {} (metadata only, never audio).", eventlog::log_path().display()));
        if ui.button("Reload").clicked() {
            self.events = eventlog::read();
        }
        if self.events.is_empty() {
            ui.label("No events yet.");
        }
        egui::Grid::new("events").striped(true).num_columns(4).spacing([14.0, 4.0]).show(ui, |ui| {
            for e in self.events.iter().rev().take(500) {
                let c = match e.severity {
                    Severity::Alert => RED,
                    Severity::Warning => ORANGE,
                    Severity::Notice => AMBER,
                    Severity::Info => TEXT_DIM,
                };
                ui.label(RichText::new(eventlog::fmt_ts(e.ts)).monospace().size(11.5));
                ui.label(RichText::new(format!("{:?}", e.severity)).color(c));
                ui.label(&e.kind);
                ui.label(&e.message);
                ui.end_row();
            }
        });
    }

    fn page_network(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Network isolation verification", "Evidence that this AudioGuard process cannot and does not use the network.");
        let net = self.d().net.clone();
        card(ui, if net.passes() { GREEN } else { RED }, |ui| {
            ui.label(RichText::new(if net.passes() { "PASS — no network sockets, nothing listening" } else { "FAIL" }).strong().size(16.0).color(if net.passes() { GREEN } else { RED }));
            ui.label(format!("Network (non-UNIX) sockets held: {}", net.network_sockets));
            ui.label(format!("Listening sockets: {}", net.listening_sockets));
            ui.label(format!(
                "All sockets: {}",
                if net.sockets.is_empty() { "none".into() } else { net.sockets.iter().map(|s| format!("fd {} {}", s.fd, s.family)).collect::<Vec<_>>().join(", ") }
            ));
            ui.label(format!(
                "Interfaces visible: {} ({})",
                net.interfaces.join(", "),
                if net.isolated_namespace { "isolated namespace" } else { "host namespace — start with `unshare -rn` or the systemd-run wrapper for full isolation" }
            ));
            ui.label(format!(
                "seccomp: {} · no_new_privs: {}",
                match net.seccomp_mode {
                    Some(2) => "filter active",
                    Some(1) => "strict",
                    Some(0) => "off",
                    _ => "unknown",
                },
                match net.no_new_privs {
                    Some(true) => "set",
                    Some(false) => "not set",
                    None => "unknown",
                }
            ));
        });
        ui.add_space(8.0);
        card(ui, BLUE, |ui| {
            ui.label(RichText::new("Kernel sandbox self-test").strong().size(15.0));
            ui.label("Attempts forbidden operations from inside this process (socket creation, listen, io_uring, audio ioctls, opening /dev nodes). Nothing is sent; every attempt should be refused.");
            if ui.button("Run self-test").clicked() {
                self.probes = Some(sandbox::self_test(&self.sandbox));
            }
            if let Some(ps) = &self.probes {
                for p in ps {
                    let (c, m) = if p.skipped { (GREY, "SKIP") } else if p.blocked { (GREEN, "BLOCKED") } else { (RED, "ALLOWED") };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(m).color(c).monospace());
                        ui.label(&p.name);
                        ui.label(RichText::new(&p.detail).color(TEXT_DIM));
                    });
                }
            }
        });
    }

    fn page_report(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Hardware capability report", "Full text report. Export writes a file to your AudioGuard state directory only.");
        let text = {
            let d = self.d();
            report::full_report(&d.inv, &d.findings)
        };
        ui.horizontal(|ui| {
            if ui.button("Copy to clipboard").clicked() {
                ui.ctx().copy_text(text.clone());
            }
            if ui.button("Export to file").clicked() {
                let p = paths::state_dir().join(format!("report-{}.txt", self.d().inv.generated_at));
                self.message = Some(match std::fs::write(&p, &text) {
                    Ok(()) => (GREEN, format!("Saved {}", p.display())),
                    Err(e) => (RED, format!("Could not save {}: {e}", p.display())),
                });
            }
        });
        ui.add(egui::TextEdit::multiline(&mut text.as_str()).code_editor().desired_width(f32::INFINITY));
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(p) = self.pending else { return };
        let (cfg, st) = policy::default_dirs();
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("audioguard-confirm")).show(ctx, |ui| {
            ui.set_max_width(640.0);
            match p {
                Pending::ApplyPlaybackOnly => {
                    ui.label(RichText::new("Enable playback-only mode?").strong().size(17.0));
                    ui.label("These files will be written (existing files at these paths are backed up and restored on undo):");
                    for (rel, content) in policy::user_policy_files() {
                        ui.label(RichText::new(cfg.join(rel).display().to_string()).monospace().color(Color32::WHITE));
                        ui.label(RichText::new(content).monospace().size(11.0).color(TEXT_DIM));
                    }
                    ui.label("WirePlumber will then be restarted (systemctl --user restart wireplumber), which briefly interrupts audio.");
                }
                Pending::RestoreUser => {
                    ui.label(RichText::new("Restore original configuration?").strong().size(17.0));
                    ui.label("The playback-only files written by AudioGuard are removed, any files they replaced are put back, and WirePlumber is restarted.");
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button(RichText::new("Confirm").strong()).clicked() {
                    let res = match p {
                        Pending::ApplyPlaybackOnly => policy::apply_user_policy(&cfg, &st),
                        Pending::RestoreUser => policy::restore_user_policy(&st, false),
                    };
                    self.message = Some(match res {
                        Ok(actions) => {
                            let kind = if p == Pending::ApplyPlaybackOnly { "lockdown_user_applied" } else { "lockdown_user_restored" };
                            let _ = eventlog::record(Severity::Notice, kind, actions.join("; "));
                            let restart = policy::restart_wireplumber().err().map(|e| format!(" (WirePlumber restart failed: {e}; restart it manually)")).unwrap_or_default();
                            (GREEN, format!("{}{}", actions.join(" · "), restart))
                        }
                        Err(e) => (RED, e),
                    });
                    close = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if close || modal.should_close() {
            self.pending = None;
            self.events = eventlog::read();
        }
    }
}

fn main() -> eframe::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut root = SysRoot::host();
    let mut opts = InspectOptions::default();
    let mut landlock = std::env::var_os("AUDIOGUARD_GUI_NO_LANDLOCK").is_none();
    let mut screenshot: Option<(String, PathBuf)> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--root" => root = SysRoot::new(args.next().expect("--root DIR")),
            "--pw-dump" => opts.pw_dump_file = Some(args.next().expect("--pw-dump FILE").into()),
            "--no-landlock" => landlock = false,
            "--no-pipewire" => opts.skip_pipewire = true,
            "--help" | "-h" => {
                println!("audioguard-gui [--root DIR] [--pw-dump FILE] [--no-pipewire] [--no-landlock]");
                return Ok(());
            }
            // Development aid used to produce documentation screenshots.
            "--page" => screenshot = Some((args.next().unwrap_or_default(), screenshot.map(|s| s.1).unwrap_or_default())),
            _ => {}
        }
    }

    // Prepare writable locations, then lock the process down before any
    // window, GPU or inspection code runs.
    let state = paths::ensure_state_dir().ok();
    let wp_dir = paths::config_home().join("wireplumber");
    let _ = std::fs::create_dir_all(&wp_dir);
    let mut write: Vec<PathBuf> = state.into_iter().collect();
    write.push(wp_dir);
    if let Some(c) = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache"))) {
        write.push(c);
    }
    let st = sandbox::apply(if landlock { Some(sandbox::LandlockPolicy::gui(&write)) } else { None }.as_ref());
    if let Err(e) = &st.seccomp {
        eprintln!("audioguard-gui: WARNING: seccomp sandbox not active: {e}");
    }

    let start_page = screenshot.as_ref().map(|s| s.0.clone());
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 820.0]).with_min_inner_size([900.0, 600.0]).with_title("AudioGuard"),
        ..Default::default()
    };
    eframe::run_native(
        "AudioGuard",
        options,
        Box::new(move |cc| {
            let mut app = App::new(cc, root, opts, st);
            if let Some(p) = start_page {
                if let Some((pg, _)) = PAGES.iter().find(|(_, n)| n.to_lowercase().starts_with(&p.to_lowercase())) {
                    app.page = *pg;
                }
            }
            Ok(Box::new(app))
        }),
    )
}
