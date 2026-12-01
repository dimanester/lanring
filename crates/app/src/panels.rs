//! The window chrome around the ring: the toolbar (range, adapter, Scan /
//! Stop, search, color mode, Export, settings), the left panel (network
//! card, known networks, state chips, legend, Support), the status bar,
//! the settings popup and the About dialog.
//!
//! Each function takes plain inputs and returns [`Action`]s; the settings
//! they edit are passed as `&mut` and compared by the caller. Buttons the
//! harness aims at are reported as probes (`@btn:<name>`).

use std::net::Ipv4Addr;

use eframe::egui::{
    self, Align, Align2, Color32, FontId, Layout, Rect, RichText, Sense, Stroke, StrokeKind,
    TextureHandle, Ui, pos2, vec2,
};
use lanring_core::Mac;
use lanring_core::addr::{RangeSpec, Scope};
use lanring_core::ports::{DEFAULT_PORTS, format_port_list, parse_port_list};
use lanring_engine::backend::Medium;

use crate::actions::{Action, ExportFormat};
use crate::colors::{self, KindGroup};
use crate::i18n::Tr;
use crate::model::{Counts, NetView, StateFilter};
use crate::settings::{self, ColorMode, LangPref, RingLayout, Settings, ThemePref};
use crate::theme::{self, Pal, device, icon};
use crate::widgets;

/// Named button rects for the harness.
pub type Probes = Vec<(&'static str, Rect)>;

// ---------------------------------------------------------------------------
// Toolbar
// ---------------------------------------------------------------------------

/// One adapter of the picker.
#[derive(Clone, Debug, PartialEq)]
pub struct AdapterChoice {
    pub luid: u64,
    pub name: String,
    pub medium: Medium,
    /// First IPv4 address and prefix.
    pub ip: Option<(Ipv4Addr, u8)>,
    /// A virtual switch without a gateway (listed under "Other").
    pub other: bool,
}

/// The medium's glyph.
pub fn medium_glyph(m: Medium) -> &'static str {
    match m {
        Medium::Wifi => icon::WIFI,
        Medium::Ethernet => icon::ETHERNET,
        Medium::Other(_) => icon::NETWORK,
    }
}

pub struct ToolbarIn<'a> {
    pub tr: Tr,
    pub pal: Pal,
    pub scanning: bool,
    /// The range the empty field stands for ("192.168.77.0/24").
    pub auto_range: Option<String>,
    pub adapters: &'a [AdapterChoice],
    /// Ask the search box to take keyboard focus.
    pub focus_search: bool,
    /// Something to export.
    pub can_export: bool,
    /// The ring's breadcrumb while zoomed into a block of a larger range
    /// (range, block): the range goes back to the overview.
    pub crumb: Option<(String, String)>,
}

pub struct ToolbarOut {
    pub actions: Vec<Action>,
    pub search_changed: bool,
    pub probes: Probes,
}

/// Edit buffers of the settings popup (kept by the app between frames).
#[derive(Clone, Debug, Default)]
pub struct SettingsEdit {
    /// The port list as typed.
    pub ports: String,
    /// The last port list that parsed (what `ports` started from).
    pub ports_for: Vec<u16>,
    pub ports_error: Option<String>,
    /// The popup is open (harness log).
    pub open: bool,
}

/// The ring's breadcrumb while it is zoomed into a block ("10.0.0.0/20 ›
/// 10.0.3.0/24"); a click on the range goes back to the overview. Left out
/// when the toolbar is too narrow for it and the controls on the right.
fn breadcrumb(ui: &mut Ui, inp: &ToolbarIn, range: &str, block: &str, out: &mut ToolbarOut) {
    let pal = inp.pal;
    let font = FontId::proportional(13.0);
    let size = |t: &str, f: &FontId| {
        ui.painter()
            .layout_no_wrap(t.to_string(), f.clone(), pal.text)
            .size()
    };
    let (w_range, w_block) = (size(range, &font).x, size(block, &theme::semibold(13.0)).x);
    if ui.available_width() < w_range + w_block + 60.0 + 520.0 {
        return;
    }
    ui.add_space(10.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(w_range + 14.0, 28.0), Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.painter().rect_filled(rect, 4.0, pal.card_hover);
    }
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        range,
        font.clone(),
        if hovered { pal.accent } else { pal.text_dim },
    );
    out.probes.push(("crumb-out", rect));
    if resp.on_hover_text(inp.tr.s.ring_overview).clicked() {
        out.actions.push(Action::Zoom(None));
    }
    ui.label(
        RichText::new("›")
            .font(FontId::proportional(15.0))
            .color(pal.text_faint),
    );
    ui.label(
        RichText::new(block)
            .font(theme::semibold(13.0))
            .color(pal.text),
    );
}

pub fn toolbar(
    ui: &mut Ui,
    inp: &ToolbarIn,
    search: &mut String,
    st: &mut Settings,
    edit: &mut SettingsEdit,
) -> ToolbarOut {
    let s = inp.tr.s;
    let pal = inp.pal;
    let mut out = ToolbarOut {
        actions: Vec::new(),
        search_changed: false,
        probes: Vec::new(),
    };
    ui.horizontal_centered(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let r = widgets::icon_button(ui, icon::PANEL_LEFT, s.panel_toggle_tip, true);
        out.probes.push(("panel-left", r.rect));
        if r.clicked() {
            st.left_panel = !st.left_panel;
        }
        ui.add_space(4.0);
        // Range field.
        let valid = st.range.trim().is_empty() || st.range.trim().parse::<RangeSpec>().is_ok();
        let hint = match &inp.auto_range {
            Some(r) => r.clone(),
            None => s.range_hint.to_string(),
        };
        // Narrower on a small window, so the search box keeps room for
        // its hint ("192.168.77.0/24" still fits).
        let range_w = if ui.ctx().content_rect().width() < 1000.0 {
            150.0
        } else {
            190.0
        };
        let edit_resp = ui
            .add(
                egui::TextEdit::singleline(&mut st.range)
                    .hint_text(RichText::new(hint).color(pal.text_faint))
                    .desired_width(range_w)
                    .char_limit(64)
                    .margin(vec2(8.0, 6.0))
                    .id(egui::Id::unique("range-box")),
            )
            .on_hover_text(s.range_tip);
        out.probes.push(("range", edit_resp.rect));
        if !valid {
            ui.painter().rect_stroke(
                edit_resp.rect,
                4.0,
                Stroke::new(1.5, pal.danger),
                StrokeKind::Inside,
            );
        }
        let submitted =
            edit_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && valid;
        adapter_chip(ui, inp, st, &mut out);
        ui.add_space(4.0);
        // Scan / Stop.
        let b = if inp.scanning {
            let b = widgets::plain_button(ui, s.stop);
            out.probes.push(("stop", b.rect));
            if b.clicked() {
                out.actions.push(Action::Stop);
            }
            b
        } else {
            let b = ui.add_enabled_ui(valid, |ui| {
                widgets::filled_button(ui, s.scan, pal.accent, pal.accent_hover, pal.on_accent)
            });
            out.probes.push(("scan", b.inner.rect));
            if b.inner.clicked() || submitted {
                out.actions.push(Action::Scan);
            }
            b.inner
        };
        b.on_hover_text(if inp.scanning { s.stop_tip } else { s.scan_tip });
        if let Some((range, block)) = &inp.crumb {
            breadcrumb(ui, inp, range, block, &mut out);
        }

        // Right-aligned controls.
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let r = widgets::icon_button(ui, icon::PANEL_RIGHT, s.panel_toggle_tip, true);
            out.probes.push(("panel-right", r.rect));
            if r.clicked() {
                st.right_panel = !st.right_panel;
            }
            settings_popup(ui, inp, st, edit, &mut out);
            export_button(ui, inp, &mut out);
            let mut cm = usize::from(st.color_mode == ColorMode::State);
            if widgets::segmented(
                ui,
                "colors",
                &[s.colors_type, s.colors_state],
                &mut cm,
                s.color_mode_tip,
            ) {
                st.color_mode = if cm == 1 {
                    ColorMode::State
                } else {
                    ColorMode::Type
                };
            }
            ui.add_space(4.0);
            let w = (ui.available_width() - 8.0).clamp(120.0, 260.0);
            // Room on the left for the magnifier, on the right for the
            // clear button only when there is something to clear.
            let right: i8 = if search.is_empty() { 8 } else { 28 };
            let edit = egui::TextEdit::singleline(search)
                .hint_text(RichText::new(s.search_hint).color(pal.text_faint))
                .desired_width(w - 30.0 - f32::from(right))
                .margin(egui::Margin {
                    left: 30,
                    right,
                    top: 6,
                    bottom: 6,
                })
                .id(egui::Id::unique("search-box"));
            let resp = ui.add(edit).on_hover_text(s.search_tip);
            out.probes.push(("search", resp.rect));
            ui.painter().text(
                resp.rect.left_center() + vec2(15.0, 0.0),
                Align2::CENTER_CENTER,
                icon::SEARCH,
                theme::icon_font(13.0),
                pal.text_dim,
            );
            if !search.is_empty() {
                let r = Rect::from_center_size(
                    resp.rect.right_center() - vec2(15.0, 0.0),
                    vec2(22.0, 22.0),
                );
                let x = ui.interact(r, egui::Id::unique("search-clear"), Sense::click());
                out.probes.push(("search-clear", r));
                if x.hovered() {
                    ui.painter().rect_filled(r, 4.0, pal.card_hover);
                }
                ui.painter().text(
                    r.center(),
                    Align2::CENTER_CENTER,
                    icon::CANCEL,
                    theme::icon_font(10.0),
                    pal.text_dim,
                );
                if x.on_hover_text(s.clear_search_tip).clicked() {
                    search.clear();
                    out.search_changed = true;
                }
            }
            if inp.focus_search {
                resp.request_focus();
            }
            if resp.changed() {
                out.search_changed = true;
            }
            if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                search.clear();
                out.search_changed = true;
                resp.surrender_focus();
            }
        });
    });
    out
}

/// The adapter chip next to the range field, with its picker.
fn adapter_chip(ui: &mut Ui, inp: &ToolbarIn, st: &mut Settings, out: &mut ToolbarOut) {
    let s = inp.tr.s;
    let pal = inp.pal;
    let chosen = st
        .adapter
        .and_then(|l| inp.adapters.iter().find(|a| a.luid == l));
    let (glyph, label) = match chosen {
        Some(a) => (medium_glyph(a.medium), a.name.clone()),
        None => (
            inp.adapters
                .first()
                .map_or(icon::NETWORK, |a| medium_glyph(a.medium)),
            s.adapter_auto.to_string(),
        ),
    };
    let label = widgets::fit_text(ui, &label, &FontId::proportional(13.0), 110.0, false);
    let button = egui::Button::new((
        RichText::new(glyph)
            .font(theme::icon_font(13.0))
            .color(pal.text_dim),
        RichText::new(label).size(13.0),
        RichText::new(icon::CHEVRON_DOWN)
            .font(theme::icon_font(9.0))
            .color(pal.text_faint),
    ))
    .min_size(vec2(0.0, 30.0));
    let resp = ui.add(button).on_hover_text(s.adapter_tip);
    out.probes.push(("adapter", resp.rect));
    egui::Popup::menu(&resp)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(260.0);
            let auto = ui
                .selectable_label(st.adapter.is_none(), s.adapter_auto)
                .on_hover_text(s.adapter_auto_tip);
            crate::harness::probe(ui.ctx(), "adapter-auto", auto.rect);
            if auto.clicked() {
                out.actions.push(Action::PickAdapter(None));
                ui.close();
            }
            let mut other_header = false;
            for (i, a) in inp.adapters.iter().enumerate() {
                if a.other && !other_header {
                    other_header = true;
                    ui.separator();
                    ui.label(
                        RichText::new(s.adapter_other)
                            .size(12.0)
                            .color(pal.text_dim),
                    );
                }
                let ip =
                    a.ip.map(|(ip, p)| format!("  {ip}/{p}"))
                        .unwrap_or_default();
                let text = (
                    RichText::new(medium_glyph(a.medium))
                        .font(theme::icon_font(13.0))
                        .color(pal.text_dim),
                    RichText::new(format!("{}{ip}", a.name)),
                );
                let r = ui.add(egui::Button::selectable(st.adapter == Some(a.luid), text));
                crate::harness::probe(ui.ctx(), &format!("adapter-{i}"), r.rect);
                if r.clicked() {
                    out.actions.push(Action::PickAdapter(Some(a.luid)));
                    ui.close();
                }
            }
            if inp.adapters.is_empty() {
                ui.label(RichText::new(s.no_adapters).color(pal.text_dim));
            }
        });
}

/// "Export" with its format menu; only the icon on a small window (the
/// search box needs the room more).
fn export_button(ui: &mut Ui, inp: &ToolbarIn, out: &mut ToolbarOut) {
    let s = inp.tr.s;
    let pal = inp.pal;
    let glyph = RichText::new(icon::SAVE)
        .font(theme::icon_font(14.0))
        .color(pal.text_dim);
    let button = if ui.ctx().content_rect().width() < 1000.0 {
        egui::Button::new(glyph).min_size(vec2(34.0, 30.0))
    } else {
        egui::Button::new((glyph, RichText::new(s.export).size(13.5))).min_size(vec2(0.0, 30.0))
    }
    .frame_when_inactive(false);
    let resp = ui
        .add_enabled(inp.can_export, button)
        .on_hover_text(s.export_tip)
        .on_disabled_hover_text(s.export_tip);
    out.probes.push(("export", resp.rect));
    egui::Popup::menu(&resp).show(|ui| {
        ui.set_min_width(160.0);
        let csv = ui.button(s.export_csv);
        crate::harness::probe(ui.ctx(), "export-csv", csv.rect);
        if csv.clicked() {
            out.actions.push(Action::Export(ExportFormat::Csv));
            ui.close();
        }
        let json = ui.button(s.export_json);
        crate::harness::probe(ui.ctx(), "export-json", json.rect);
        if json.clicked() {
            out.actions.push(Action::Export(ExportFormat::Json));
            ui.close();
        }
    });
}

/// The settings popup (gear), SPEC.md §4.5.
fn settings_popup(
    ui: &mut Ui,
    inp: &ToolbarIn,
    st: &mut Settings,
    edit: &mut SettingsEdit,
    out: &mut ToolbarOut,
) {
    let s = inp.tr.s;
    let pal = inp.pal;
    let tr = inp.tr;
    let button = egui::Button::new(RichText::new(icon::SETTINGS).font(theme::icon_font(16.0)))
        .frame_when_inactive(false)
        .min_size(vec2(34.0, 30.0));
    let resp = ui.add(button).on_hover_text(s.settings);
    out.probes.push(("settings", resp.rect));
    if edit.ports_for != st.ports {
        edit.ports = format_port_list(&st.ports).replace(',', ", ");
        edit.ports_for = st.ports.clone();
        edit.ports_error = None;
    }
    let max_h = (ui.ctx().content_rect().height() - 110.0).max(240.0);
    let shown = egui::Popup::menu(&resp)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_width(340.0);
            ui.add_space(2.0);
            ui.label(RichText::new(s.settings).font(theme::semibold(15.0)));
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt("settings-scroll")
                .max_height(max_h)
                // The popup's first (sizing) frame offers only egui's
                // default area height; ask for the real one.
                .min_scrolled_height(max_h)
                .show(ui, |ui| settings_body(ui, tr, &pal, st, edit, out));
        });
    edit.open = shown.is_some();
}

fn settings_body(
    ui: &mut Ui,
    tr: Tr,
    pal: &Pal,
    st: &mut Settings,
    edit: &mut SettingsEdit,
    out: &mut ToolbarOut,
) {
    let s = tr.s;
    let row = |ui: &mut Ui, label: &str| {
        ui.label(RichText::new(label).color(pal.text_dim).size(12.5));
    };
    row(ui, s.language);
    ui.horizontal(|ui| {
        for (v, text, probe) in [
            (LangPref::Auto, s.lang_auto, "lang-auto"),
            (LangPref::Uk, "Українська", "lang-uk"),
            (LangPref::En, "English", "lang-en"),
        ] {
            let r = ui.selectable_value(&mut st.language, v, text);
            crate::harness::probe(ui.ctx(), probe, r.rect);
        }
    });
    ui.add_space(4.0);
    row(ui, s.theme);
    ui.horizontal(|ui| {
        for (v, text, probe) in [
            (ThemePref::System, s.theme_system, "theme-system"),
            (ThemePref::Light, s.theme_light, "theme-light"),
            (ThemePref::Dark, s.theme_dark, "theme-dark"),
        ] {
            let r = ui.selectable_value(&mut st.theme, v, text);
            crate::harness::probe(ui.ctx(), probe, r.rect);
        }
    });
    ui.add_space(4.0);
    row(ui, s.ring_layout);
    ui.horizontal(|ui| {
        for (v, text, tip, probe) in [
            (
                RingLayout::Compact,
                s.ring_layout_compact,
                s.ring_layout_compact_tip,
                "layout-compact",
            ),
            (
                RingLayout::Uniform,
                s.ring_layout_uniform,
                s.ring_layout_uniform_tip,
                "layout-uniform",
            ),
        ] {
            let r = ui
                .selectable_value(&mut st.ring_layout, v, text)
                .on_hover_text(tip);
            crate::harness::probe(ui.ctx(), probe, r.rect);
        }
    });
    ui.separator();

    widgets::caption(ui, s.sec_probing);
    let r =
        widgets::toggle(ui, &mut st.probe_ports, s.probe_ports).on_hover_text(s.probe_ports_tip);
    crate::harness::probe(ui.ctx(), "set-probe-ports", r.rect);
    row(ui, s.ports);
    ui.horizontal(|ui| {
        let r = framed(ui, pal, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut edit.ports)
                    .desired_rows(2)
                    .desired_width(ui.available_width() - 70.0)
                    .margin(vec2(6.0, 4.0))
                    .id(egui::Id::unique("ports-box")),
            )
        });
        if r.changed() {
            // Multi-line only to wrap: Enter adds nothing.
            edit.ports.retain(|c| c != '\n' && c != '\r');
            match parse_port_list(&edit.ports) {
                Ok(p) if !p.is_empty() => {
                    st.ports = p.clone();
                    edit.ports_for = p;
                    edit.ports_error = None;
                }
                Ok(_) => edit.ports_error = Some(s.ports_empty.to_string()),
                Err(e) => edit.ports_error = Some(e.to_string()),
            }
        }
        let reset = ui.button(s.reset).on_hover_text(s.ports_reset_tip);
        crate::harness::probe(ui.ctx(), "ports-reset", reset.rect);
        if reset.clicked() {
            st.ports = DEFAULT_PORTS.to_vec();
        }
    });
    match &edit.ports_error {
        Some(e) => {
            ui.label(RichText::new(e).size(12.0).color(pal.danger));
        }
        None => {
            ui.label(
                RichText::new(tr.n_ports(st.ports.len() as u64))
                    .size(12.0)
                    .color(pal.text_faint),
            );
        }
    }
    let r = widgets::toggle(ui, &mut st.names, s.resolve_names).on_hover_text(s.resolve_names_tip);
    crate::harness::probe(ui.ctx(), "set-names", r.rect);
    let r = widgets::toggle(ui, &mut st.allow_public_dns, s.allow_public_dns)
        .on_hover_text(s.allow_public_dns_tip);
    crate::harness::probe(ui.ctx(), "set-public-dns", r.rect);
    let r = widgets::toggle(ui, &mut st.gentle, s.gentle).on_hover_text(s.gentle_tip);
    crate::harness::probe(ui.ctx(), "set-gentle", r.rect);
    let ms = move |v: f64, _: std::ops::RangeInclusive<usize>| tr.millis(v as u32);
    row(ui, s.icmp_timeout);
    ui.add(
        egui::Slider::new(&mut st.icmp_timeout_ms, settings::TIMEOUT_RANGE).custom_formatter(ms),
    );
    ui.horizontal(|ui| {
        row(ui, s.tcp_timeout);
        let mut auto = st.tcp_timeout_ms.is_none();
        let r = ui
            .selectable_label(auto, s.auto)
            .on_hover_text(s.tcp_auto_tip);
        crate::harness::probe(ui.ctx(), "tcp-auto", r.rect);
        if r.clicked() {
            auto = !auto;
            st.tcp_timeout_ms = if auto { None } else { Some(400) };
        }
    });
    let mut tcp = st.tcp_timeout_ms.unwrap_or(400);
    if ui
        .add_enabled(
            st.tcp_timeout_ms.is_some(),
            egui::Slider::new(&mut tcp, settings::TIMEOUT_RANGE).custom_formatter(ms),
        )
        .changed()
    {
        st.tcp_timeout_ms = Some(tcp);
    }
    row(ui, s.sweep);
    ui.add(
        egui::Slider::new(&mut st.sweep_ms, settings::SWEEP_RANGE)
            .step_by(100.0)
            .custom_formatter(ms),
    );
    ui.separator();

    widgets::caption(ui, s.sec_devices);
    let r = widgets::toggle(ui, &mut st.show_offline, s.show_offline);
    crate::harness::probe(ui.ctx(), "set-offline", r.rect);
    let r = widgets::toggle(ui, &mut st.flag_new, s.flag_new);
    crate::harness::probe(ui.ctx(), "set-new", r.rect);
    let r = widgets::toggle(ui, &mut st.scan_on_start, s.scan_on_start)
        .on_hover_text(s.scan_on_start_tip);
    crate::harness::probe(ui.ctx(), "set-scan-on-start", r.rect);
    ui.add_space(4.0);
    row(ui, s.exclude);
    framed(ui, pal, |ui| {
        ui.add(
            egui::TextEdit::multiline(&mut st.exclude)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .hint_text(RichText::new(s.exclude_hint).color(pal.text_faint))
                .char_limit(settings::MAX_EXCLUDE_CHARS)
                .id(egui::Id::unique("exclude-box")),
        )
    })
    .on_hover_text(s.exclude_tip);
    match st.exclude_list() {
        Ok(l) if l.is_empty() => {}
        Ok(l) => {
            ui.label(
                RichText::new(tr.n_entries((l.ranges.len() + l.macs.len()) as u64))
                    .size(12.0)
                    .color(pal.text_faint),
            );
        }
        Err(e) => {
            ui.label(RichText::new(e).size(12.0).color(pal.danger));
        }
    }
    ui.separator();
    ui.horizontal(|ui| {
        let b = egui::Button::new((
            RichText::new(icon::HEART)
                .font(theme::icon_font(13.0))
                .color(crate::support::heart_color(pal)),
            s.support_menu,
        ))
        .frame_when_inactive(false);
        let r = ui.add(b);
        crate::harness::probe(ui.ctx(), "settings-support", r.rect);
        if r.clicked() {
            out.actions.push(Action::ShowSupport);
            ui.close();
        }
        let b = egui::Button::new((
            RichText::new(icon::INFO)
                .font(theme::icon_font(13.0))
                .color(pal.text_dim),
            s.about_menu,
        ))
        .frame_when_inactive(false);
        let r = ui.add(b);
        out.probes.push(("about", r.rect));
        if r.clicked() {
            out.actions.push(Action::ShowAbout);
            ui.close();
        }
    });
}

/// Runs `f` with the text-field borders back on: menus draw their widgets
/// frameless, which leaves a text field in a popup without its box.
fn framed<R>(ui: &mut Ui, pal: &Pal, f: impl FnOnce(&mut Ui) -> R) -> R {
    ui.scope(|ui| {
        let w = &mut ui.style_mut().visuals.widgets;
        let stroke = Stroke::new(1.0, pal.border);
        w.inactive.bg_stroke = stroke;
        w.hovered.bg_stroke = Stroke::new(1.0, pal.text_faint);
        w.active.bg_stroke = Stroke::new(1.0, pal.accent);
        f(ui)
    })
    .inner
}

// ---------------------------------------------------------------------------
// Left panel
// ---------------------------------------------------------------------------

/// What the network card shows.
#[derive(Clone, Debug, PartialEq)]
pub struct NetCard {
    pub adapter: String,
    pub medium: Medium,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub mac: Option<Mac>,
    pub gateway: Option<Ipv4Addr>,
    pub gateway_vendor: Option<&'static str>,
    pub gateway_mac: Option<Mac>,
    pub dns: Vec<Ipv4Addr>,
}

/// One remembered network.
#[derive(Clone, Debug, PartialEq)]
pub struct KnownNet {
    pub label: String,
    pub subnet: String,
    /// "2 days ago".
    pub last_scan: String,
    pub devices: usize,
    /// The network shown now.
    pub current: bool,
}

pub struct LeftIn<'a> {
    pub tr: Tr,
    pub pal: Pal,
    pub logo: Option<&'a TextureHandle>,
    pub card: Option<&'a NetCard>,
    pub known: &'a [KnownNet],
    pub counts: Counts,
    pub chip: StateFilter,
    pub color_mode: ColorMode,
    /// Kind groups present in the view (Type legend), with counts.
    pub kinds: &'a [(Option<KindGroup>, u32)],
    pub has_self: bool,
    pub has_gateway: bool,
}

pub struct LeftOut {
    pub actions: Vec<Action>,
    pub chip: Option<StateFilter>,
    pub probes: Probes,
}

pub fn left_panel(ui: &mut Ui, inp: &LeftIn) -> LeftOut {
    let mut out = LeftOut {
        actions: Vec::new(),
        chip: None,
        probes: Vec::new(),
    };
    let (tr, pal) = (inp.tr, inp.pal);
    let s = tr.s;
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.add_space(4.0);
        if let Some(logo) = inp.logo {
            ui.add(egui::Image::new(logo).fit_to_exact_size(vec2(22.0, 22.0)));
        }
        ui.label(
            RichText::new(s.app_name)
                .font(theme::semibold(16.0))
                .color(pal.text),
        );
    });
    ui.add_space(10.0);
    // The Support link goes first, pinned to the bottom, so the rest can
    // scroll in the height that is left.
    let avail = ui.available_rect_before_wrap();
    let mut bottom = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(avail)
            .layout(Layout::bottom_up(Align::Min)),
    );
    bottom.add_space(6.0);
    let link = support_link_ui(&mut bottom, &pal, s.support);
    out.probes.push(("support", link.rect));
    if link.clicked() {
        out.actions.push(Action::ShowSupport);
    }
    let list_h = avail.height() - bottom.min_rect().height() - 8.0;
    let scroll = egui::ScrollArea::vertical()
        .id_salt("left-panel")
        .max_height(list_h.max(0.0))
        .auto_shrink([false, true])
        .show(ui, |ui| {
            network_card(ui, inp);
            ui.add_space(8.0);
            chips(ui, inp, &mut out);
            ui.add_space(6.0);
            legend(ui, inp);
            if !inp.known.is_empty() {
                ui.add_space(6.0);
                widgets::caption(ui, s.known_networks);
                for (i, k) in inp.known.iter().enumerate() {
                    known_row(ui, inp, i, k, &mut out);
                }
            }
        });
    // When the list is taller than the panel, its cut edges fade into the
    // panel (egui's scroll bar only shows on hover, so a half-cut row alone
    // would look like a layout bug rather than "there is more").
    let r = scroll.inner_rect;
    let top = scroll.state.clamped_offset().y > 0.5;
    let bottom = scroll.state.clamped_offset().y + r.height() < scroll.content_size.y - 0.5;
    widgets::fade_edges(ui.painter(), r, pal.side, top, bottom);
    out
}

/// The card of the scanned (or about to be scanned) network.
fn network_card(ui: &mut Ui, inp: &LeftIn) {
    let (tr, pal) = (inp.tr, inp.pal);
    let s = tr.s;
    egui::Frame::new()
        .fill(pal.card)
        .stroke(Stroke::new(1.0, pal.divider))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let Some(c) = inp.card else {
                ui.label(RichText::new(s.no_network).color(pal.text_dim));
                return;
            };
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(medium_glyph(c.medium))
                        .font(theme::icon_font(16.0))
                        .color(pal.accent),
                );
                let w = ui.available_width() - 70.0;
                let name = widgets::fit_text(ui, &c.adapter, &theme::semibold(13.5), w, false);
                ui.label(RichText::new(name).font(theme::semibold(13.5)));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    scope_pill(ui, tr, &pal, lanring_core::addr::scope_of(c.ip));
                });
            });
            ui.add_space(2.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            // The label column is as wide as the longest label of this
            // language (right-aligned, form style), so the values keep as
            // much of a narrow panel as they can; a value that still does
            // not fit is shortened and shows in full on hover.
            let label_font = FontId::proportional(12.0);
            let value_font = FontId::proportional(12.5);
            let label_w = [s.card_ip, s.card_mac, s.card_gateway, s.card_dns]
                .iter()
                .map(|l| {
                    ui.painter()
                        .layout_no_wrap(l.to_string(), label_font.clone(), pal.text)
                        .size()
                        .x
                })
                .fold(0.0_f32, f32::max)
                .ceil();
            let line = |ui: &mut Ui, label: &str, value: String| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(label_w, 16.0), Sense::hover());
                    ui.painter().text(
                        r.right_center(),
                        Align2::RIGHT_CENTER,
                        label,
                        label_font.clone(),
                        pal.text_faint,
                    );
                    ui.add_space(4.0);
                    let w = ui.available_width();
                    let v = widgets::fit_text(ui, &value, &value_font, w, false);
                    let short = v != value;
                    let resp = ui.label(RichText::new(v).font(value_font.clone()).color(pal.text));
                    if short {
                        resp.on_hover_text(value);
                    }
                });
            };
            line(ui, s.card_ip, format!("{}/{}", c.ip, c.prefix));
            if let Some(m) = c.mac {
                line(ui, s.card_mac, m.format_with(':'));
            }
            if let Some(gw) = c.gateway {
                line(ui, s.card_gateway, gw.to_string());
                let sub = match (c.gateway_vendor, c.gateway_mac) {
                    (Some(v), Some(m)) => format!("{v} · {}", m.format_with(':')),
                    (None, Some(m)) => m.format_with(':'),
                    (Some(v), None) => v.to_string(),
                    (None, None) => String::new(),
                };
                if !sub.is_empty() {
                    line(ui, "", sub);
                }
            }
            if !c.dns.is_empty() {
                let dns: Vec<String> = c.dns.iter().map(|d| d.to_string()).collect();
                line(ui, s.card_dns, dns.join(", "));
            }
        });
}

/// "Private" / "CGNAT" / "⚠ Public".
fn scope_pill(ui: &mut Ui, tr: Tr, pal: &Pal, scope: Scope) {
    let (text, color) = match scope {
        Scope::Private => (tr.s.scope_private, pal.success),
        Scope::Cgnat => (tr.s.scope_cgnat, pal.caution),
        Scope::LinkLocal => (tr.s.scope_link_local, pal.caution),
        _ => (tr.s.scope_public, pal.danger),
    };
    let warn = !matches!(scope, Scope::Private);
    let label = if warn {
        format!("\u{26A0} {text}")
    } else {
        text.to_string()
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label, FontId::proportional(11.0), color);
    let size = galley.size() + vec2(12.0, 4.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect(
        rect,
        size.y * 0.5,
        color.gamma_multiply(0.12),
        Stroke::new(1.0, color.gamma_multiply(0.6)),
        StrokeKind::Inside,
    );
    ui.painter()
        .galley(rect.min + vec2(6.0, 2.0), galley, color);
}

/// The state chips: All / Online / New (n, "Mark all known") / Offline.
fn chips(ui: &mut Ui, inp: &LeftIn, out: &mut LeftOut) {
    let (tr, pal) = (inp.tr, inp.pal);
    let s = tr.s;
    let c = inp.counts;
    let items = [
        (StateFilter::All, s.chip_all, None, "chip-all"),
        (
            StateFilter::Online,
            s.chip_online,
            Some(c.online),
            "chip-online",
        ),
        (StateFilter::New, s.chip_new, Some(c.new), "chip-new"),
        (
            StateFilter::Offline,
            s.chip_offline,
            Some(c.offline),
            "chip-offline",
        ),
    ];
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
        for (f, label, n, probe) in items {
            let text = match n {
                Some(n) => format!("{label} {}", tr.count(u64::from(n))),
                None => label.to_string(),
            };
            let on = inp.chip == f;
            let fill = if on { pal.accent } else { pal.card };
            let fg = if on { pal.on_accent } else { pal.text };
            let b = egui::Button::new(RichText::new(text).size(12.5).color(fg))
                .fill(fill)
                .corner_radius(12.0)
                .min_size(vec2(0.0, 24.0));
            let r = ui.add(b);
            out.probes.push((probe, r.rect));
            if r.clicked() {
                out.chip = Some(if on && f != StateFilter::All {
                    StateFilter::All
                } else {
                    f
                });
            }
        }
    });
    if c.new > 0 {
        ui.add_space(2.0);
        let r = ui
            .add(
                egui::Button::new((
                    RichText::new(icon::CHECK)
                        .font(theme::icon_font(12.0))
                        .color(pal.text_dim),
                    RichText::new(s.mark_all_known).size(12.5),
                ))
                .frame_when_inactive(false),
            )
            .on_hover_text(s.mark_all_known_tip);
        out.probes.push(("mark-all-known", r.rect));
        if r.clicked() {
            out.actions.push(Action::MarkAllKnown);
        }
    }
}

/// The legend of the main band's colors.
fn legend(ui: &mut Ui, inp: &LeftIn) {
    let (tr, pal) = (inp.tr, inp.pal);
    let s = tr.s;
    widgets::caption(ui, s.legend);
    ui.spacing_mut().item_spacing.y = 2.0;
    let swatch_row = |ui: &mut Ui,
                      color: Color32,
                      glyph: Option<&str>,
                      text: &str,
                      n: Option<u32>,
                      outline: bool| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(12.0, 16.0), Sense::hover());
            let sw = Rect::from_center_size(r.center(), vec2(10.0, 10.0));
            if outline {
                ui.painter()
                    .rect_stroke(sw, 2.0, Stroke::new(1.2, color), StrokeKind::Inside);
            } else {
                ui.painter().rect_filled(sw, 2.0, color);
            }
            if let Some(g) = glyph {
                ui.label(
                    RichText::new(g)
                        .font(theme::icon_font(12.0))
                        .color(pal.text_dim),
                );
            }
            ui.label(RichText::new(text).size(12.5).color(pal.text));
            if let Some(n) = n {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(tr.count(u64::from(n)))
                            .size(12.0)
                            .color(pal.text_faint),
                    );
                });
            }
        });
    };
    let dark = pal.dark;
    // The legend names groups, so it uses the plural forms (the chips'
    // words), not the one-host state names of the tooltip.
    match inp.color_mode {
        ColorMode::Type => {
            if inp.has_self {
                swatch_row(
                    ui,
                    colors::self_color(dark),
                    Some(device::COMPUTER),
                    s.this_pc,
                    None,
                    false,
                );
            }
            if inp.has_gateway {
                swatch_row(
                    ui,
                    colors::gateway_color(dark),
                    Some(device::ROUTER),
                    s.gateway,
                    None,
                    false,
                );
            }
            for &(g, n) in inp.kinds {
                let (color, kind) = match g {
                    Some(g) => (colors::group_color(g, dark), g.kind()),
                    None => (
                        colors::unknown_color(dark),
                        lanring_core::host::DeviceKind::Unknown,
                    ),
                };
                let name = match g {
                    Some(g) => tr.group_name(g),
                    None => tr.kind_name(kind),
                };
                swatch_row(ui, color, Some(device::glyph(kind)), name, Some(n), false);
            }
            if inp.kinds.is_empty() {
                ui.label(
                    RichText::new(s.legend_empty)
                        .size(12.0)
                        .color(pal.text_faint),
                );
            }
        }
        ColorMode::State => {
            let c = inp.counts;
            swatch_row(
                ui,
                colors::online_color(dark),
                None,
                s.chip_online,
                Some(c.online.saturating_sub(c.new)),
                false,
            );
            swatch_row(
                ui,
                colors::new_color(dark),
                None,
                s.chip_new,
                Some(c.new),
                false,
            );
            swatch_row(
                ui,
                colors::unconfirmed_color(dark),
                None,
                s.legend_unconfirmed,
                Some(c.unconfirmed),
                false,
            );
            swatch_row(
                ui,
                colors::offline_color(dark),
                None,
                s.chip_offline,
                Some(c.offline),
                true,
            );
        }
    }
}

/// One remembered network; a click puts its subnet into the range field.
fn known_row(ui: &mut Ui, inp: &LeftIn, i: usize, k: &KnownNet, out: &mut LeftOut) {
    let pal = inp.pal;
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 40.0), Sense::click());
    crate::harness::probe(ui.ctx(), &format!("known-{i}"), rect);
    let resp = resp.on_hover_text(inp.tr.s.known_network_tip);
    let p = ui.painter();
    let fill = if k.current {
        pal.nav_selected
    } else if resp.hovered() {
        pal.card_hover
    } else {
        Color32::TRANSPARENT
    };
    p.rect_filled(rect, 6.0, fill);
    if k.current {
        let bar = Rect::from_min_size(rect.left_top() + vec2(0.0, 10.0), vec2(3.0, 20.0));
        p.rect_filled(bar, 1.5, pal.accent);
    }
    p.text(
        pos2(rect.left() + 18.0, rect.center().y),
        Align2::CENTER_CENTER,
        icon::HISTORY,
        theme::icon_font(14.0),
        pal.text_dim,
    );
    let x = rect.left() + 34.0;
    let title = widgets::fit_text(
        ui,
        &k.label,
        &theme::semibold(13.0),
        rect.right() - x - 6.0,
        false,
    );
    p.text(
        pos2(x, rect.top() + 12.0),
        Align2::LEFT_CENTER,
        title,
        theme::semibold(13.0),
        pal.text,
    );
    let sub = format!(
        "{} · {} · {}",
        k.subnet,
        inp.tr.n_devices(k.devices as u64),
        k.last_scan
    );
    let sub = widgets::fit_text(
        ui,
        &sub,
        &FontId::proportional(11.5),
        rect.right() - x - 6.0,
        false,
    );
    p.text(
        pos2(x, rect.top() + 28.0),
        Align2::LEFT_CENTER,
        sub,
        FontId::proportional(11.5),
        pal.text_dim,
    );
    if resp.clicked() {
        out.actions.push(Action::SetRange(k.subnet.clone()));
    }
}

/// A quiet "♥ Support" text link, centered (from RingScan).
fn support_link_ui(ui: &mut Ui, pal: &Pal, text: &str) -> egui::Response {
    let font = FontId::proportional(12.5);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), pal.text_dim);
    let w = galley.size().x + 22.0;
    let (row, _) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
    let rect = Rect::from_center_size(row.center(), vec2(w + 12.0, 24.0));
    let resp = ui
        .interact(rect, egui::Id::unique("support-link"), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, 4.0, pal.card_hover);
    }
    let color = if resp.hovered() {
        pal.text
    } else {
        pal.text_dim
    };
    let x = rect.left() + 6.0;
    p.text(
        pos2(x + 7.0, rect.center().y),
        Align2::CENTER_CENTER,
        icon::HEART,
        theme::icon_font(12.0),
        crate::support::heart_color(pal),
    );
    p.text(
        pos2(x + 20.0, rect.center().y),
        Align2::LEFT_CENTER,
        text,
        font,
        color,
    );
    resp
}

// ---------------------------------------------------------------------------
// Status bar
// ---------------------------------------------------------------------------

pub struct StatusIn<'a> {
    pub tr: Tr,
    pub pal: Pal,
    pub view: &'a NetView,
    pub counts: Counts,
    /// A re-probe runs (its host).
    pub reprobe: Option<Ipv4Addr>,
    pub time: f64,
    /// Seconds since the running scan started (app clock).
    pub elapsed: f64,
    /// While a filter (search or chip) is active: the rows shown and all
    /// rows.
    pub shown: Option<(usize, usize)>,
}

pub struct StatusOut {
    pub probes: Probes,
}

pub fn status_bar(ui: &mut Ui, inp: &StatusIn, st: &mut Settings) -> StatusOut {
    let (tr, pal) = (inp.tr, inp.pal);
    let s = tr.s;
    let v = inp.view;
    let mut probes = Vec::new();
    ui.horizontal_centered(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let font = FontId::proportional(12.5);
        let (rect, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
        let running = v.running || inp.reprobe.is_some();
        if running {
            widgets::spinner(ui.painter(), rect.center(), 6.0, pal.accent, inp.time);
        } else if let Some(f) = v.finished {
            let color = if f.cancelled {
                pal.text_faint
            } else {
                pal.success
            };
            ui.painter().circle_filled(rect.center(), 4.0, color);
        }
        let phase = if v.running {
            tr.phase_text(v.progress, inp.elapsed)
        } else if let Some(ip) = inp.reprobe {
            tr.reprobing(ip)
        } else {
            match v.finished {
                Some(f) if f.cancelled => tr.stopped_after(f.elapsed_ms),
                Some(f) => tr.done_in(f.elapsed_ms),
                None => s.st_idle.to_string(),
            }
        };
        ui.label(
            RichText::new(phase)
                .font(theme::semibold(12.5))
                .color(pal.text),
        );
        if v.running
            && let Some(p) = v.progress
            && p.total > 0
        {
            let (r, _) = ui.allocate_exact_size(vec2(90.0, 14.0), Sense::hover());
            let bar = Rect::from_center_size(r.center(), vec2(90.0, 4.0));
            let frac = p.done as f32 / p.total as f32;
            widgets::bar(ui.painter(), bar, frac, pal.bar_fill, pal.bar_track);
        }
        if v.range.is_some() {
            // Room for the panel toggles and the notes button on the
            // right: the counts give way (shortened, in full on hover)
            // instead of running under them.
            let notes_w = if v.notes.is_empty() {
                0.0
            } else {
                ui.painter()
                    .layout_no_wrap(
                        tr.n_notes(v.notes.len() as u64),
                        FontId::proportional(12.0),
                        pal.text,
                    )
                    .size()
                    .x
                    + 44.0
            };
            let divider = |ui: &mut Ui| {
                let (r, _) = ui.allocate_exact_size(vec2(1.0, 14.0), Sense::hover());
                ui.painter()
                    .vline(r.center().x, r.y_range(), Stroke::new(1.0, pal.divider));
            };
            divider(ui);
            if let Some((n, total)) = inp.shown {
                ui.label(
                    RichText::new(tr.shown_of(n as u64, total as u64))
                        .font(theme::semibold(12.5))
                        .color(pal.accent),
                );
                divider(ui);
            }
            let line = tr.counts_line(inp.counts);
            let w = (ui.available_width() - 60.0 - notes_w).max(40.0);
            let short = widgets::fit_text(ui, &line, &font, w, false);
            let cut = short != line;
            let resp = ui.label(RichText::new(short).font(font.clone()).color(pal.text_dim));
            if cut {
                resp.on_hover_text(line);
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let r = small_icon_button(ui, icon::PANEL_RIGHT, s.toggle_table_tip, st.right_panel);
            probes.push(("toggle-table", r.rect));
            if r.clicked() {
                st.right_panel = !st.right_panel;
            }
            let r = small_icon_button(ui, icon::PANEL_LEFT, s.toggle_left_tip, st.left_panel);
            probes.push(("toggle-left", r.rect));
            if r.clicked() {
                st.left_panel = !st.left_panel;
            }
            if !v.notes.is_empty() {
                let (r, _) = ui.allocate_exact_size(vec2(1.0, 14.0), Sense::hover());
                ui.painter()
                    .vline(r.center().x, r.y_range(), Stroke::new(1.0, pal.divider));
                let b = egui::Button::new((
                    RichText::new(icon::WARNING)
                        .font(theme::icon_font(12.0))
                        .color(pal.caution),
                    RichText::new(tr.n_notes(v.notes.len() as u64))
                        .size(12.0)
                        .color(pal.text_dim),
                ))
                .frame_when_inactive(false)
                .min_size(vec2(0.0, 22.0));
                let resp = ui.add(b);
                probes.push(("notes", resp.rect));
                egui::Popup::menu(&resp)
                    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                    .show(|ui| {
                        ui.set_max_width(360.0);
                        ui.label(RichText::new(s.notes).font(theme::semibold(13.5)));
                        for n in &v.notes {
                            ui.add_space(2.0);
                            ui.label(RichText::new(tr.note(n)).size(12.5).color(pal.text));
                        }
                    });
            }
        });
    });
    StatusOut { probes }
}

/// A 22 px icon button that fits the status bar; `on` draws it pressed.
fn small_icon_button(ui: &mut Ui, glyph: &str, tooltip: &str, on: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::click());
    let pal = theme::current(ui.ctx());
    let fill = if resp.is_pointer_button_down_on() {
        pal.card_pressed
    } else if resp.hovered() {
        pal.card_hover
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 4.0, fill);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        glyph,
        theme::icon_font(12.0),
        if on { pal.text } else { pal.text_faint },
    );
    resp.on_hover_text(tooltip)
}

// ---------------------------------------------------------------------------
// About
// ---------------------------------------------------------------------------

/// The About dialog while `open`; returns the Close button's rect.
pub fn about_dialog(ctx: &egui::Context, tr: Tr, pal: &Pal, open: &mut bool) -> Option<Rect> {
    if !*open {
        return None;
    }
    let s = tr.s;
    let mut close = None;
    let resp = crate::dialogs::modal("about-dialog", pal).show(ctx, |ui| {
        ui.set_width(460.0);
        ui.label(
            RichText::new(format!("LanRing {}", env!("CARGO_PKG_VERSION")))
                .font(theme::semibold(20.0))
                .color(pal.text),
        );
        ui.add_space(4.0);
        ui.label(RichText::new(s.about_text).color(pal.text_dim));
        ui.add_space(10.0);
        let oui_date = lanring_core::oui::data_date().unwrap_or("—");
        ui.label(
            RichText::new(tr.oui_data(oui_date))
                .size(13.0)
                .color(pal.text),
        );
        ui.label(
            RichText::new(lanring_core::oui::ATTRIBUTION)
                .size(12.0)
                .color(pal.text_dim),
        );
        ui.add_space(8.0);
        ui.label(
            RichText::new(s.about_licenses)
                .size(12.5)
                .color(pal.text_dim),
        );
        ui.add_space(16.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let b = widgets::plain_button(ui, s.close);
            close = Some(b.rect);
            if b.clicked() {
                *open = false;
            }
        });
    });
    if resp.should_close() {
        *open = false;
    }
    close
}

/// The progress phases as status-bar text keys (tests).
#[cfg(test)]
pub const PHASES: [lanring_engine::Phase; 7] = [
    lanring_engine::Phase::Preparing,
    lanring_engine::Phase::Sweep,
    lanring_engine::Phase::Confirm,
    lanring_engine::Phase::Names,
    lanring_engine::Phase::Ports,
    lanring_engine::Phase::Http,
    lanring_engine::Phase::Finishing,
];

/// Notes the status bar can list (tests).
#[cfg(test)]
pub fn all_notes() -> Vec<lanring_engine::Note> {
    use lanring_engine::Note;
    vec![
        Note::PtrSkippedPublicDns,
        Note::IcmpUnavailable(5),
        Note::RtoIoctlUnavailable,
        Note::NeighborCacheFull,
        Note::WifiIsolationSuspected,
        Note::RangeClamped {
            network: "10.0.0.0/16".parse().unwrap(),
            scanned: "10.0.3.0/24".parse().unwrap(),
        },
        Note::NoMulticastReplies,
        Note::NeighborTableUnavailable,
    ]
}
