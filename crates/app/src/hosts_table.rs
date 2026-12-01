//! The host table (right panel): a virtualized, sortable list of the
//! view's rows (RingScan's `details.rs` pattern).
//!
//! * Only the visible rows are laid out (`ScrollArea::show_rows`, row
//!   height 26); the header stays put above the scrolling rows.
//! * The app gives the table the rows' order (visible rows sorted by the
//!   setting's column, cached by the view's serial, the filter and the
//!   sort), so the table itself never sorts.
//! * Clicking a header sorts by it (again: reverse); the header's context
//!   menu shows and hides columns (persisted in the settings). On a narrow
//!   panel the less important columns step aside for this frame only.
//! * Hovering a row reports the host back (the ring highlights it); the
//!   ring's hovered host is highlighted here in turn. A click selects, a
//!   double click runs the default action, a right click opens the host
//!   menu shared with the ring.
//! * The custom name is edited inline (F2 or "Rename…"): Enter saves, Esc
//!   cancels, clicking elsewhere saves.

use std::net::Ipv4Addr;

use eframe::egui::{self, Align2, Color32, FontId, Rect, RichText, Sense, Stroke, Ui, pos2, vec2};
use lanring_core::host::HostState;

use crate::actions::{self, Action, MenuCaps, MenuTarget};
use crate::colors;
use crate::i18n::Tr;
use crate::model::{NetView, Row};
use crate::settings::{ColorMode, Column, Settings};
use crate::theme::{self, Pal, device, icon};
use crate::widgets;

/// Row height (points).
pub const ROW_H: f32 = 26.0;
/// Header height (points).
const HEADER_H: f32 = 28.0;

/// Table state kept between frames.
#[derive(Default)]
pub struct HostsTable {
    /// The row whose custom name is being edited, with the text so far;
    /// `true` once the text field got the focus.
    pub editing: Option<(Ipv4Addr, String, bool)>,
    /// The row under the pointer this frame.
    pub hovered: Option<Ipv4Addr>,
    /// Scroll so that this host's row shows (once).
    pub scroll_to: Option<Ipv4Addr>,
    /// `scroll_to` puts its row at the top (not in the middle) when it is
    /// out of view: the first host of the block the ring zoomed into.
    pub scroll_to_top: bool,
    /// Screen rects of the rows drawn this frame (harness `@row:<ip>`).
    pub row_rects: Vec<(Ipv4Addr, Rect)>,
    /// The rows shown by the last frame (first, end).
    shown: (usize, usize),
}

/// Everything the table reads from the app.
pub struct TableIn<'a> {
    pub view: &'a NetView,
    /// Visible rows in display order (indices into `view.rows()`).
    pub order: &'a [usize],
    pub tr: Tr,
    pub pal: Pal,
    pub color_mode: ColorMode,
    pub selected: Option<Ipv4Addr>,
    pub ring_hover: Option<Ipv4Addr>,
    pub caps: MenuCaps,
    /// Unix seconds now (for "last seen").
    pub now: i64,
    /// Unix time to local wall-clock time (identity for demo data).
    pub local_time: fn(i64) -> i64,
    /// No host matches (with a filter) / nothing scanned yet.
    pub empty_text: &'a str,
}

/// Default width of a column; `None` = flexible (shares the rest).
fn width(c: Column) -> Option<f32> {
    match c {
        Column::State => Some(84.0),
        Column::Ip => Some(104.0),
        Column::Name | Column::Custom => None,
        Column::Mac => Some(124.0),
        Column::Vendor => Some(96.0),
        Column::Latency => Some(70.0),
        Column::Services => Some(130.0),
        Column::FirstSeen | Column::LastSeen => Some(92.0),
    }
}

/// Least width of a flexible column.
const FLEX_MIN: f32 = 96.0;

/// Which columns step aside first on a narrow panel.
const DROP_ORDER: [Column; 7] = [
    Column::FirstSeen,
    Column::Vendor,
    Column::Custom,
    Column::LastSeen,
    Column::Mac,
    Column::Services,
    Column::Latency,
];

/// The columns to draw at `avail` points and their widths.
pub fn layout(settings: &Settings, avail: f32) -> Vec<(Column, f32)> {
    let mut cols: Vec<Column> = Column::ALL
        .into_iter()
        .filter(|&c| settings.column_visible(c))
        .collect();
    let need = |cols: &[Column]| -> f32 {
        cols.iter()
            .map(|&c| width(c).unwrap_or(FLEX_MIN))
            .sum::<f32>()
    };
    for d in DROP_ORDER {
        if need(&cols) <= avail {
            break;
        }
        cols.retain(|&c| c != d);
    }
    let fixed: f32 = cols.iter().filter_map(|&c| width(c)).sum();
    let flex = cols.iter().filter(|&&c| width(c).is_none()).count().max(1) as f32;
    let each = ((avail - fixed) / flex).max(FLEX_MIN);
    // The custom name gets a bit less than the name.
    let (name_w, custom_w) = if cols.contains(&Column::Custom) && cols.contains(&Column::Name) {
        (each * 1.15, each * 0.85)
    } else {
        (each, each)
    };
    cols.into_iter()
        .map(|c| {
            let w = match c {
                Column::Name => name_w,
                Column::Custom => custom_w,
                _ => width(c).unwrap_or(each),
            };
            (c, w)
        })
        .collect()
}

/// The header title of a column.
pub fn title(tr: Tr, c: Column) -> &'static str {
    let s = tr.s;
    match c {
        Column::State => s.col_state,
        Column::Ip => s.col_ip,
        Column::Name => s.col_name,
        Column::Custom => s.col_custom,
        Column::Mac => s.col_mac,
        Column::Vendor => s.col_vendor,
        Column::Latency => s.col_latency,
        Column::Services => s.col_services,
        Column::FirstSeen => s.col_first_seen,
        Column::LastSeen => s.col_last_seen,
    }
}

/// Right-aligned columns.
fn right_aligned(c: Column) -> bool {
    matches!(c, Column::Latency)
}

impl HostsTable {
    /// Draws the table; returns what the user asked for. Sorting and
    /// column visibility change `settings` directly.
    pub fn ui(&mut self, ui: &mut Ui, inp: &TableIn<'_>, settings: &mut Settings) -> Vec<Action> {
        let mut out = Vec::new();
        self.hovered = None;
        self.row_rects.clear();
        ui.set_min_width(ui.available_width());
        let pal = inp.pal;
        let tr = inp.tr;
        let avail = ui.available_width();
        let cols = layout(settings, avail - 4.0);
        self.header(ui, inp, settings, &cols);
        if inp.order.is_empty() {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(inp.empty_text).color(pal.text_dim));
            });
            return out;
        }
        let mut area = egui::ScrollArea::vertical()
            .id_salt("hosts-table")
            .auto_shrink([false, false]);
        if let Some(ip) = self.scroll_to.take()
            && let Some(pos) = inp
                .order
                .iter()
                .position(|&i| inp.view.rows()[i].ip() == ip)
        {
            let (first, end) = self.shown;
            if std::mem::take(&mut self.scroll_to_top) {
                if pos < first || pos + 1 >= end {
                    area = area.vertical_scroll_offset(pos as f32 * ROW_H);
                }
            } else if pos <= first || pos + 1 >= end {
                let rows_shown = end.saturating_sub(first).max(1) as f32;
                let top = (pos as f32 - rows_shown * 0.5 + 1.0).max(0.0);
                area = area.vertical_scroll_offset(top * ROW_H);
            }
        }
        let editing = self.editing.clone();
        let mut edit_done: Option<Option<String>> = None;
        let mut edit_text = editing.as_ref().map(|e| e.1.clone()).unwrap_or_default();
        let mut edit_focused = editing.as_ref().is_some_and(|e| e.2);
        let mut hovered = None;
        let mut shown = (0, 0);
        let mut rects = Vec::new();
        ui.spacing_mut().item_spacing.y = 0.0;
        area.show_rows(ui, ROW_H, inp.order.len(), |ui, range| {
            shown = (range.start, range.end);
            let w = ui.available_width();
            for &i in &inp.order[range] {
                let r = &inp.view.rows()[i];
                let ip = r.ip();
                let (rect, resp) = ui.allocate_exact_size(vec2(w, ROW_H), Sense::click());
                rects.push((ip, rect));
                if resp.hovered() {
                    hovered = Some(ip);
                }
                let selected = inp.selected == Some(ip);
                let synced = inp.ring_hover == Some(ip);
                let bg = if selected {
                    Some(pal.selection)
                } else if resp.hovered() || synced {
                    Some(pal.card_hover)
                } else {
                    None
                };
                if let Some(bg) = bg {
                    ui.painter()
                        .rect_filled(rect.shrink2(vec2(2.0, 1.0)), 4.0, bg);
                }
                if selected {
                    let bar = Rect::from_min_size(
                        rect.left_top() + vec2(2.0, 7.0),
                        vec2(3.0, ROW_H - 14.0),
                    );
                    ui.painter().rect_filled(bar, 1.5, pal.accent);
                }
                let mut x = rect.left();
                for &(c, cw) in &cols {
                    let cell = Rect::from_min_size(pos2(x, rect.top()), vec2(cw, ROW_H));
                    x += cw;
                    let is_edit = editing.as_ref().is_some_and(|e| e.0 == ip)
                        && (c == Column::Custom
                            || (c == Column::Name && !cols.iter().any(|k| k.0 == Column::Custom)));
                    if is_edit {
                        let te = egui::TextEdit::singleline(&mut edit_text)
                            .hint_text(tr.s.rename_hint)
                            .char_limit(lanring_core::known::MAX_NAME_CHARS)
                            .margin(vec2(6.0, 3.0))
                            .id(egui::Id::unique("rename-edit"));
                        let er = ui.put(cell.shrink2(vec2(2.0, 2.0)), te);
                        if !edit_focused {
                            er.request_focus();
                            edit_focused = true;
                        }
                        let (enter, esc) = ui.input(|i| {
                            (
                                i.key_pressed(egui::Key::Enter),
                                i.key_pressed(egui::Key::Escape),
                            )
                        });
                        if esc {
                            edit_done = Some(None);
                        } else if enter || er.lost_focus() {
                            edit_done = Some(Some(edit_text.clone()));
                        }
                        continue;
                    }
                    let painter = ui.painter_at(cell.shrink2(vec2(1.0, 0.0)));
                    cell_ui(&painter, ui, cell, c, r, inp);
                }
                if resp.double_clicked() {
                    out.push(Action::Default(ip));
                } else if resp.clicked() {
                    out.push(Action::Select(Some(ip)));
                }
                let target = MenuTarget::of(r);
                if resp.secondary_clicked() {
                    out.push(Action::Select(Some(ip)));
                }
                if let Some(a) = actions::attach_menu(&resp, tr, Some(&target), inp.caps) {
                    out.push(a);
                }
            }
        });
        self.shown = shown;
        self.hovered = hovered;
        self.row_rects = rects;
        if let Some((ip, _, _)) = editing {
            match edit_done {
                Some(Some(text)) => {
                    self.editing = None;
                    let t = text.trim();
                    out.push(Action::Rename(ip, (!t.is_empty()).then(|| t.to_string())));
                }
                Some(None) => self.editing = None,
                None => self.editing = Some((ip, edit_text, edit_focused)),
            }
        }
        out
    }

    fn header(
        &mut self,
        ui: &mut Ui,
        inp: &TableIn<'_>,
        st: &mut Settings,
        cols: &[(Column, f32)],
    ) {
        let pal = inp.pal;
        let tr = inp.tr;
        let (hrect, hresp) =
            ui.allocate_exact_size(vec2(ui.available_width(), HEADER_H), Sense::click());
        let mut x = hrect.left();
        for (k, &(c, w)) in cols.iter().enumerate() {
            let r = Rect::from_min_size(pos2(x, hrect.top()), vec2(w, HEADER_H));
            x += w;
            let resp = ui.interact(r, ui.scope_id().with(("hdr", k)), Sense::click());
            crate::harness::probe(ui.ctx(), &format!("col-{}", c.key()), r);
            if resp.hovered() {
                ui.painter().rect_filled(r.shrink(1.0), 4.0, pal.card_hover);
            }
            if resp.clicked() {
                if st.sort == c {
                    st.sort_ascending = !st.sort_ascending;
                } else {
                    st.sort = c;
                    // Times and latency read best newest / fastest first.
                    st.sort_ascending = !matches!(c, Column::FirstSeen | Column::LastSeen);
                }
            }
            let active = st.sort == c;
            let color = if active { pal.text } else { pal.text_dim };
            let font = if active {
                theme::semibold(12.0)
            } else {
                FontId::proportional(12.0)
            };
            let right = right_aligned(c);
            let pos = if right {
                r.right_center() - vec2(if active { 22.0 } else { 8.0 }, 0.0)
            } else {
                r.left_center() + vec2(8.0, 0.0)
            };
            let painter = ui.painter_at(r);
            let g = painter.text(
                pos,
                if right {
                    Align2::RIGHT_CENTER
                } else {
                    Align2::LEFT_CENTER
                },
                title(tr, c),
                font,
                color,
            );
            if active {
                let arrow = if st.sort_ascending {
                    icon::SORT_UP
                } else {
                    icon::SORT_DOWN
                };
                let ax = if right {
                    r.right() - 14.0
                } else {
                    g.right() + 9.0
                };
                painter.text(
                    pos2(ax, r.center().y),
                    Align2::CENTER_CENTER,
                    arrow,
                    theme::icon_font(9.0),
                    pal.text_dim,
                );
            }
            resp.context_menu(|ui| column_menu(ui, tr, st));
        }
        hresp.context_menu(|ui| column_menu(ui, tr, st));
        ui.painter().hline(
            hrect.x_range(),
            hrect.bottom(),
            Stroke::new(1.0, pal.divider),
        );
    }
}

/// The header's context menu: one checkbox per column.
fn column_menu(ui: &mut Ui, tr: Tr, st: &mut Settings) {
    ui.set_min_width(180.0);
    ui.label(
        RichText::new(tr.s.columns)
            .font(theme::semibold(12.5))
            .color(theme::current(ui.ctx()).text_dim),
    );
    for c in Column::ALL {
        let mut on = st.column_visible(c);
        if ui
            .add_enabled(!c.required(), egui::Checkbox::new(&mut on, title(tr, c)))
            .changed()
        {
            st.set_column(c, on);
        }
    }
}

/// One cell.
fn cell_ui(painter: &egui::Painter, ui: &Ui, cell: Rect, c: Column, r: &Row, inp: &TableIn<'_>) {
    let pal = inp.pal;
    let tr = inp.tr;
    let cy = cell.center().y;
    let x0 = cell.left() + 8.0;
    let font = FontId::proportional(13.0);
    let room = cell.width() - 14.0;
    let text = |s: &str, color: Color32| {
        let shown = widgets::fit_text(ui, s, &font, room, false);
        painter.text(
            pos2(x0, cy),
            Align2::LEFT_CENTER,
            shown,
            font.clone(),
            color,
        );
    };
    let h = &r.host;
    let dim = if h.state == HostState::Alive {
        pal.text
    } else {
        pal.text_dim
    };
    match c {
        Column::State => {
            let dot = colors::state_color(h.state, r.new, pal.dark).unwrap_or(pal.text_faint);
            if h.state == HostState::OfflineKnown {
                painter.circle_stroke(pos2(x0 + 3.0, cy), 3.5, Stroke::new(1.2, dot));
            } else {
                painter.circle_filled(pos2(x0 + 3.0, cy), 4.0, dot);
            }
            let glyph_color = match inp.color_mode {
                ColorMode::Type if h.is_self => colors::self_color(pal.dark),
                ColorMode::Type if h.is_gateway => colors::gateway_color(pal.dark),
                ColorMode::Type => colors::kind_color(h.kind, pal.dark),
                ColorMode::State => pal.text_dim,
            };
            painter.text(
                pos2(x0 + 20.0, cy),
                Align2::CENTER_CENTER,
                device::glyph(h.kind),
                theme::icon_font(14.0),
                glyph_color,
            );
            if r.new {
                pill(
                    painter,
                    pos2(x0 + 32.0, cy),
                    tr.s.new_pill,
                    colors::new_color(pal.dark),
                );
            }
        }
        Column::Ip => {
            let f = if h.is_self || h.is_gateway {
                theme::semibold(13.0)
            } else {
                font.clone()
            };
            painter.text(pos2(x0, cy), Align2::LEFT_CENTER, h.ip.to_string(), f, dim);
        }
        Column::Name => {
            let mut name = r.display_name().to_string();
            if h.is_self && name.is_empty() {
                name = tr.s.this_pc.to_string();
            }
            text(&name, dim);
        }
        Column::Custom => {
            if let Some(cn) = &r.custom {
                text(cn, pal.text);
            }
        }
        Column::Mac => {
            if let Some(m) = h.mac {
                let color = if m.is_local_admin() {
                    pal.text_faint
                } else {
                    pal.text_dim
                };
                text(&m.format_with(':'), color);
            }
        }
        Column::Vendor => {
            if let Some(v) = r.vendor {
                text(v, pal.text_dim);
            }
        }
        Column::Latency => {
            if let Some(ms) = h.rtt_ms {
                let t = tr.latency(ms);
                let g = painter.text(
                    pos2(cell.right() - 8.0, cy),
                    Align2::RIGHT_CENTER,
                    t,
                    FontId::proportional(12.5),
                    pal.text_dim,
                );
                painter.circle_filled(
                    pos2(g.left() - 7.0, cy),
                    3.0,
                    colors::latency_color(Some(ms), pal.dark),
                );
            }
        }
        Column::Services => {
            let mut x = x0;
            let services = r.services();
            for (k, (_, name)) in services.iter().enumerate() {
                let galley = painter.layout_no_wrap(
                    name.to_string(),
                    FontId::proportional(11.0),
                    pal.text_dim,
                );
                let w = galley.size().x + 10.0;
                let left = services.len() - k;
                // Keep room for "+N" unless this is the last chip.
                let reserve = if left > 1 { 26.0 } else { 0.0 };
                if x + w + reserve > cell.right() - 4.0 {
                    painter.text(
                        pos2(x + 2.0, cy),
                        Align2::LEFT_CENTER,
                        format!("+{left}"),
                        FontId::proportional(11.0),
                        pal.text_faint,
                    );
                    break;
                }
                let chip = Rect::from_min_size(pos2(x, cy - 9.0), vec2(w, 18.0));
                painter.rect_filled(chip, 9.0, pal.bar_track);
                painter.galley(
                    pos2(chip.left() + 5.0, cy - galley.size().y * 0.5),
                    galley,
                    pal.text_dim,
                );
                x += w + 4.0;
            }
        }
        Column::FirstSeen => {
            if let Some(t) = r.first_seen {
                text(&tr.short_date((inp.local_time)(t)), pal.text_dim);
            }
        }
        Column::LastSeen => {
            if h.state == HostState::Alive && r.seen {
                text(tr.s.seen_now, pal.text_dim);
            } else if let Some(t) = r.last_seen {
                text(&tr.ago(inp.now - t), pal.text_dim);
            }
        }
    }
}

/// A small rounded label ("New").
fn pill(painter: &egui::Painter, left_center: egui::Pos2, text: &str, color: Color32) {
    let galley = painter.layout_no_wrap(
        text.to_string(),
        theme::semibold(10.0),
        colors::text_on(color),
    );
    let size = galley.size() + vec2(8.0, 2.0);
    let rect = Rect::from_min_size(left_center - vec2(0.0, size.y * 0.5), size);
    painter.rect_filled(rect, size.y * 0.5, color);
    painter.galley(rect.min + vec2(4.0, 1.0), galley, colors::text_on(color));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_panels_drop_the_least_important_columns() {
        let mut s = Settings::default();
        let wide = layout(&s, 1400.0);
        let cols: Vec<Column> = wide.iter().map(|c| c.0).collect();
        assert_eq!(
            cols,
            vec![
                Column::State,
                Column::Ip,
                Column::Name,
                Column::Custom,
                Column::Mac,
                Column::Vendor,
                Column::Latency,
                Column::Services,
                Column::LastSeen
            ]
        );
        let total: f32 = wide.iter().map(|c| c.1).sum();
        assert!((total - 1400.0).abs() < 1.0, "{total}");
        // 600 pt (the default width): the essentials stay.
        let narrow: Vec<Column> = layout(&s, 596.0).iter().map(|c| c.0).collect();
        for c in [Column::State, Column::Ip, Column::Name] {
            assert!(narrow.contains(&c), "{narrow:?}");
        }
        let w: f32 = layout(&s, 596.0).iter().map(|c| c.1).sum();
        assert!(w <= 596.5, "{w}");
        // The narrowest panel (360 pt) still has room for the name.
        let min = layout(&s, 356.0);
        assert!(min.iter().any(|c| c.0 == Column::Name && c.1 >= FLEX_MIN));
        // Hidden columns stay hidden however wide.
        s.set_column(Column::Mac, false);
        assert!(!layout(&s, 2000.0).iter().any(|c| c.0 == Column::Mac));
        s.set_column(Column::FirstSeen, true);
        assert!(layout(&s, 2000.0).iter().any(|c| c.0 == Column::FirstSeen));
    }
}
