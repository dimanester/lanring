//! The ring area: the app side of the ring contract (`crate::ring`).
//!
//! Builds the [`RingInput`] from the app's state, calls [`ring::show`],
//! and turns its [`RingOutput`] into app state and actions: the hovered
//! host (the table highlights it), selection, the default action on a
//! double click, the shared host menu on a secondary click (RingScan's
//! "context target" pattern: the target is fixed when the menu opens), and
//! zoom requests. The ring's probe points go to the harness.
//!
//! The ring runs on the app's clock (`App::now`, the clock of
//! `Row::found_at`), so the ping-in pulse of a host starts when its event
//! was applied. Animations follow Windows' "Animation effects" setting.

use eframe::egui::{self, Ui};

use super::App;
use crate::actions::{self, Action, MenuTarget};
use crate::platform;
use crate::ring::{self, RingHit, RingInput};
use crate::theme;

impl App {
    pub(super) fn ring_ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let pal = theme::current(&ctx);
        let tr = self.tr();
        let filter = self.filtering() || !self.settings.show_offline;
        let visible = filter.then(|| self.visible());
        let hovered_from_table = self.table.hovered;
        let now = self.now();
        let elapsed = match &self.job {
            Some(j) if self.view.running => now - j.started,
            _ => 0.0,
        };
        let inp = RingInput {
            view: &self.view,
            pal: &pal,
            tr,
            color_mode: self.settings.color_mode,
            layout: self.settings.ring_layout,
            selected: self.selected,
            hovered_from_table,
            visible: visible.as_deref().map(|v| v.as_slice()),
            time: now,
            elapsed,
            now_unix: self.now_unix(),
            local_time: self.local_time_fn(),
            animate: ui.style().animation_time > 0.0 && platform::animations_enabled(),
            popup_was_open: self.popup_was_open,
        };
        let out = ring::show(ui, &mut self.ring, inp);
        self.ring_rect = out.rect;
        self.ring_hover = out.hovered;
        match out.clicked {
            Some(RingHit::Host(ip)) => self.actions.push(Action::Select(Some(ip))),
            Some(RingHit::Empty(_) | RingHit::None) => self.actions.push(Action::Select(None)),
            Some(RingHit::Block(_) | RingHit::Center) | None => {}
        }
        if let Some(z) = out.zoom {
            self.actions.push(Action::Zoom(z));
        }
        if let Some(ip) = out.double_clicked {
            self.actions.push(Action::Default(ip));
        }
        if let Some(ip) = out.context {
            self.context_target = self.view.row(ip).map(MenuTarget::of);
            self.selected = Some(ip);
        }
        if let Some(resp) = &out.response
            && let Some(a) =
                actions::attach_menu(resp, tr, self.context_target.as_ref(), self.menu_caps())
        {
            self.actions.push(a);
        }
        if let Some(h) = &mut self.harness {
            h.resolver = out
                .probes
                .map(|p| Box::new(move |name: &str| p.point(name)) as crate::harness::Resolver);
        }
        if out.response.is_some_and(|r| !r.context_menu_opened()) && !egui::Popup::is_any_open(&ctx)
        {
            self.context_target = None;
        }
    }

    /// The toolbar's breadcrumb while the ring is zoomed into a block of a
    /// larger range.
    pub(super) fn ring_breadcrumb(&self) -> Option<(String, String)> {
        ring::breadcrumb(&self.view, self.ring.zoom())
    }
}
