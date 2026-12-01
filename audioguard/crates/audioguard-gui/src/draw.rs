// SPDX-License-Identifier: GPL-2.0-or-later
//! Diagrams: hardware topology and audio signal flow.
use crate::{heading, AMBER, BLUE, GREEN, GREY, ORANGE, PANEL, RED, TEXT_DIM};
use audioguard_core::alsa::{Direction, NodeKind};
use audioguard_core::hda::PinExposure;
use audioguard_core::Inventory;
use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Vec2};
use std::collections::HashMap;

pub fn jack_color(c: u32) -> Color32 {
    match c {
        1 => Color32::from_gray(30),
        2 => Color32::from_gray(128),
        3 => Color32::from_rgb(0x3b, 0x6c, 0xe0),
        4 => Color32::from_rgb(0x3f, 0xb9, 0x50),
        5 => Color32::from_rgb(0xe0, 0x40, 0x40),
        6 => Color32::from_rgb(0xf0, 0x90, 0x30),
        7 => Color32::from_rgb(0xf0, 0xd0, 0x30),
        8 => Color32::from_rgb(0x90, 0x50, 0xd0),
        9 => Color32::from_rgb(0xf0, 0x8c, 0xc0),
        14 => Color32::from_gray(235),
        _ => Color32::from_gray(90),
    }
}

pub struct NodeBox {
    pub id: String,
    pub title: String,
    pub sub: String,
    pub color: Color32,
}

/// Draw boxes in columns with edges between them. Returns nothing; purely visual.
fn columns(ui: &mut egui::Ui, headers: &[&str], cols: &[Vec<NodeBox>], edges: &[(String, String, Color32)]) {
    let box_h = 46.0;
    let gap = 12.0;
    let top = 26.0;
    let rows = cols.iter().map(|c| c.len()).max().unwrap_or(0).max(1);
    let width = ui.available_width().max(700.0);
    let height = top + rows as f32 * (box_h + gap) + 10.0;
    let (resp, painter) = ui.allocate_painter(Vec2::new(width, height), Sense::hover());
    let origin = resp.rect.min;
    let n = cols.len() as f32;
    let col_w = (width - 40.0 * (n - 1.0)) / n;
    let mut pos: HashMap<&str, Rect> = HashMap::new();
    for (ci, col) in cols.iter().enumerate() {
        let x = origin.x + ci as f32 * (col_w + 40.0);
        painter.text(Pos2::new(x, origin.y + 6.0), Align2::LEFT_TOP, headers.get(ci).copied().unwrap_or(""), FontId::proportional(12.0), TEXT_DIM);
        // Centre shorter columns vertically.
        let offset = (rows - col.len()) as f32 * (box_h + gap) / 2.0;
        for (ri, b) in col.iter().enumerate() {
            let y = origin.y + top + offset + ri as f32 * (box_h + gap);
            let r = Rect::from_min_size(Pos2::new(x, y), Vec2::new(col_w, box_h));
            pos.insert(b.id.as_str(), r);
        }
    }
    for (a, b, c) in edges {
        if let (Some(ra), Some(rb)) = (pos.get(a.as_str()), pos.get(b.as_str())) {
            let p1 = Pos2::new(ra.right(), ra.center().y);
            let p2 = Pos2::new(rb.left(), rb.center().y);
            let mid = (p1.x + p2.x) / 2.0;
            let stroke = Stroke::new(2.0, *c);
            painter.line_segment([p1, Pos2::new(mid, p1.y)], stroke);
            painter.line_segment([Pos2::new(mid, p1.y), Pos2::new(mid, p2.y)], stroke);
            painter.arrow(Pos2::new(mid, p2.y), Vec2::new(p2.x - mid, 0.0), stroke);
        }
    }
    for col in cols {
        for b in col {
            let r = pos[b.id.as_str()];
            painter.rect_filled(r, 6.0, PANEL);
            painter.rect_stroke(r, 6.0, Stroke::new(1.5, b.color), StrokeKind::Inside);
            painter.rect_filled(Rect::from_min_size(r.min, Vec2::new(5.0, r.height())), 3.0, b.color);
            let clip = |s: &str, max: usize| if s.chars().count() > max { format!("{}…", s.chars().take(max).collect::<String>()) } else { s.to_string() };
            let chars = ((col_w - 20.0) / 7.2) as usize;
            painter.text(Pos2::new(r.min.x + 12.0, r.min.y + 7.0), Align2::LEFT_TOP, clip(&b.title, chars), FontId::proportional(13.5), Color32::WHITE);
            painter.text(Pos2::new(r.min.x + 12.0, r.min.y + 26.0), Align2::LEFT_TOP, clip(&b.sub, chars + 4), FontId::proportional(11.5), TEXT_DIM);
        }
    }
}

fn legend(ui: &mut egui::Ui, items: &[(Color32, &str)]) {
    ui.horizontal_wrapped(|ui| {
        for (c, t) in items {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(12.0, 12.0), Sense::hover());
            ui.painter().rect_filled(rect, 2.0, *c);
            ui.label(RichText::new(*t).color(TEXT_DIM).size(12.0));
            ui.add_space(8.0);
        }
    });
}

pub fn topology(ui: &mut egui::Ui, inv: &Inventory) {
    heading(ui, "Hardware topology", "Sound cards, the audio hardware behind them, and their device nodes. Colours show who can use each node right now.");
    legend(
        ui,
        &[
            (RED, "capture active"),
            (AMBER, "capture available to you"),
            (GREEN, "blocked for you / playback"),
            (ORANGE, "hwdep node file-accessible to you"),
            (BLUE, "hardware"),
        ],
    );
    if inv.cards.is_empty() {
        ui.label(RichText::new("No sound cards visible.").color(GREY));
        return;
    }
    for card in &inv.cards {
        let mut hw = Vec::new();
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let card_id = format!("card{}", card.index);
        for c in inv.codecs.iter().filter(|c| c.card == card.index) {
            let id = format!("codec{}-{}", c.card, c.address);
            let retask = c.pins.iter().filter(|p| p.exposure() == PinExposure::RetaskableOutput).count();
            let ins = c.pins.iter().filter(|p| p.exposure() == PinExposure::IntendedInput).count();
            hw.push(NodeBox {
                id: id.clone(),
                title: format!("HDA codec {}: {}", c.address, c.name),
                sub: format!("{} input jack(s) · {} input-capable output(s)", ins, retask),
                color: if retask > 0 { AMBER } else { BLUE },
            });
            edges.push((card_id.clone(), id, GREY));
        }
        for u in inv.usb_devices.iter().filter(|u| u.alsa_card == Some(card.index)) {
            let id = format!("usb{}", u.sysfs_name);
            let d = &u.descriptors;
            hw.push(NodeBox {
                id: id.clone(),
                title: format!("USB {} [{}]", u.display_name(), u.id_string()),
                sub: format!("UAC{} · fw {} · {} capture / {} playback ep", d.uac_version.unwrap_or(0), u.firmware_string(), d.capture_endpoints.len(), d.playback_endpoints.len()),
                color: BLUE,
            });
            edges.push((card_id.clone(), id, GREY));
        }
        let hw_id = hw.first().map(|h| h.id.clone()).unwrap_or_else(|| card_id.clone());
        for n in inv.device_nodes.iter().filter(|n| n.card == Some(card.index)) {
            let stream = inv.pcm_streams.iter().find(|s| s.node_path() == n.path);
            let active = stream.map(|s| s.substreams.iter().any(|x| x.is_open())).unwrap_or(false);
            let me = n.readable_by_me || n.writable_by_me;
            let (color, state) = match n.kind {
                NodeKind::PcmCapture if active => (RED, "CAPTURE ACTIVE".to_string()),
                NodeKind::PcmCapture if me => (AMBER, "capture · you can record".into()),
                NodeKind::PcmCapture => (GREEN, "capture · blocked for you".into()),
                NodeKind::PcmPlayback => (GREEN, if active { "playback · in use".into() } else { "playback".into() }),
                NodeKind::Hwdep if me => (ORANGE, "hwdep · file permissions allow you".into()),
                NodeKind::Hwdep => (GREEN, "codec commands · blocked".into()),
                _ => continue,
            };
            let id = n.path.clone();
            nodes.push(NodeBox {
                id: id.clone(),
                title: format!("{}  {}", n.path.trim_start_matches("/dev/snd/"), stream.map(|s| s.name.as_str()).unwrap_or("")),
                sub: format!("{state} · {}", n.perm_string()),
                color,
            });
            let from = if n.kind == NodeKind::Hwdep { hw.iter().find(|h| h.id.starts_with("codec")).map(|h| h.id.clone()).unwrap_or(hw_id.clone()) } else { hw_id.clone() };
            let ec = if color == RED { RED } else { GREY };
            if n.kind == NodeKind::PcmCapture {
                edges.push((from, id, ec));
            } else {
                edges.push((from, id, ec));
            }
        }
        if hw.is_empty() {
            hw.push(NodeBox { id: format!("virt{}", card.index), title: format!("{} driver", card.driver), sub: "software or non-HDA/USB hardware".into(), color: GREY });
            edges.push((card_id.clone(), format!("virt{}", card.index), GREY));
            for e in edges.iter_mut() {
                if e.0 == card_id && e.1.starts_with("/dev") {
                    e.0 = format!("virt{}", card.index);
                }
            }
            for n in &nodes {
                edges.push((format!("virt{}", card.index), n.id.clone(), if n.color == RED { RED } else { GREY }));
            }
        }
        let cardbox = vec![NodeBox { id: card_id.clone(), title: format!("Card {} [{}]", card.index, card.id), sub: format!("{} · {}", card.driver, card.name), color: BLUE }];
        ui.add_space(6.0);
        columns(ui, &["Sound card", "Audio hardware", "Device nodes"], &[cardbox, hw, nodes], &edges);
    }
}

pub fn signal_flow(ui: &mut egui::Ui, inv: &Inventory) {
    heading(ui, "Audio signal flow", "PipeWire graph (also covers PulseAudio and JACK clients served by PipeWire). Red = audio being recorded now.");
    let Some(g) = &inv.pipewire else {
        ui.label(RichText::new(format!("PipeWire graph not available: {}", inv.pipewire_error.clone().unwrap_or_default())).color(GREY));
        ui.label(RichText::new("Kernel-level capture activity is still shown under Audio processes.").color(TEXT_DIM));
        return;
    };
    legend(ui, &[(RED, "recording now"), (AMBER, "virtual / monitor source"), (BLUE, "hardware source or sink"), (GREEN, "playback stream"), (GREY, "idle")]);

    // Recording: sources (and sinks whose monitor is recorded) -> capture streams.
    let flows = g.capture_flows();
    let mut srcs: Vec<NodeBox> = Vec::new();
    let mut streams = Vec::new();
    let mut edges = Vec::new();
    for n in g.nodes.iter().filter(|n| n.is_source()) {
        srcs.push(NodeBox {
            id: format!("n{}", n.id),
            title: n.label(),
            sub: format!("{} · {}{}", n.media_class, n.state, if n.disabled { " · disabled" } else { "" }),
            color: if n.is_virtual_source() { AMBER } else if n.state == "running" { RED } else { BLUE },
        });
    }
    for f in &flows {
        for s in &f.sources {
            if !srcs.iter().any(|b| b.id == format!("n{}", s.id)) {
                srcs.push(NodeBox { id: format!("n{}", s.id), title: format!("{} (monitor)", s.label()), sub: format!("{} · recorded as monitor", s.media_class), color: AMBER });
            }
            edges.push((format!("n{}", s.id), format!("n{}", f.stream.id), if f.stream.state == "running" { RED } else { GREY }));
        }
        streams.push(NodeBox {
            id: format!("n{}", f.stream.id),
            title: f.stream.label(),
            sub: format!("recording · {}", f.stream.state),
            color: if f.stream.state == "running" { RED } else { GREY },
        });
    }
    ui.label(RichText::new("Recording").strong().size(15.0));
    if srcs.is_empty() && streams.is_empty() {
        ui.label(RichText::new("No capture sources and no recording streams in PipeWire.").color(GREEN));
    } else {
        columns(ui, &["Sources", "Recording applications"], &[srcs, streams], &edges);
    }

    // Playback: playback streams -> sinks.
    ui.add_space(12.0);
    ui.label(RichText::new("Playback").strong().size(15.0));
    let mut pstreams = Vec::new();
    let mut sinks = Vec::new();
    let mut pedges = Vec::new();
    for n in g.nodes.iter().filter(|n| n.media_class == "Stream/Output/Audio") {
        pstreams.push(NodeBox { id: format!("n{}", n.id), title: n.label(), sub: format!("playing · {}", n.state), color: if n.state == "running" { GREEN } else { GREY } });
        for l in g.links.iter().filter(|l| l.output_node == n.id) {
            pedges.push((format!("n{}", n.id), format!("n{}", l.input_node), GREEN));
        }
    }
    for n in g.nodes.iter().filter(|n| n.is_sink() && !n.is_source()) {
        sinks.push(NodeBox { id: format!("n{}", n.id), title: n.label(), sub: format!("{} · {}", n.media_class, n.state), color: BLUE });
    }
    columns(ui, &["Applications", "Outputs"], &[pstreams, sinks], &pedges);

    let _ = Direction::Capture;
}
