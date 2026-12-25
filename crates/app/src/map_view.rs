//! The map: one lane per device type, hanging off the gateway. It never draws one device behind another,
//! because on a flat network nmap cannot tell how devices are cabled.
use crate::{icons::{icon, kind_icon}, theme::{*, px}, view::{Netsonde, text_button}};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::*;
use netsonde_model::{Tile, map};

const X0: f32 = 226.;
const STEP: f32 = 124.;
const ROW: f32 = 130.;
const TRUNK: f32 = 126.;

type Wire = (Vec<(f32, f32)>, u32);

impl Netsonde {
    pub fn map_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let z = self.zoom;
        let (root, lanes) = map(&self.net);
        let top = |r: usize| 48. + r as f32 * ROW;
        let mid = top(lanes.len().saturating_sub(1) / 2) + 30.;
        let mut wires: Vec<Wire> = vec![];
        let mut tiles: Vec<AnyElement> = vec![];
        let mut labels: Vec<AnyElement> = vec![];
        if !lanes.is_empty() { wires.push((vec![(94., mid), (TRUNK, mid)], EDGE)) }
        for (r, lane) in lanes.iter().enumerate() {
            let y = top(r) - 16.;
            let end = X0 + (lane.tiles.len() - 1) as f32 * STEP + 64.;
            wires.push((vec![(TRUNK, mid), (TRUNK, y), (end, y)], EDGE));
            labels.push(div().absolute().left(px(148. * z)).top(px((top(r) - 40.) * z)).text_color(c(SOFT)).child(lane.group).into_any_element());
            for (i, tile) in lane.tiles.iter().enumerate() {
                let x = X0 + i as f32 * STEP;
                wires.push((vec![(x + 64., y), (x + 64., top(r))], if tile.hot { HOT } else { EDGE }));
                tiles.push(self.tile(tile, lane.group, x, top(r), cx));
            }
        }
        if let Some(i) = root {
            let row = &self.net.rows[i];
            let tile = Tile { rows: vec![i], label: row.host.display_name(), sub: if row.hot() { row.note() } else { row.host.addr.to_string() }, kind: row.host.kind, hot: row.hot(), overflow: false };
            tiles.push(self.tile(&tile, "", 0., if lanes.is_empty() { 48. } else { mid - 30. }, cx));
        }
        let height = 48. + lanes.len().max(1) as f32 * ROW - 10.;
        let note = if lanes.is_empty() { "Only one device was found, so there is nothing to connect it to" }
            else { "Grouped by device type. Nmap sees every device one hop away, so cabling is not shown" };
        div().id("map").flex_1().min_h_0().overflow_scrollbar().child(
            div().relative().w(px(860. * z)).h(px((height + 24.) * z)).text_size(px(14. * z)).line_height(px(20. * z))
                .child(canvas(|_, _, _| (), move |bounds, _, window, _| for (points, color) in &wires { draw(points, *color, bounds.origin, z, window) }).absolute().size_full())
                .children(labels).children(tiles)
                .child(div().absolute().left_0().top(px(height * z)).text_color(c(SOFT)).child(note)))
    }

    fn tile(&self, t: &Tile, group: &'static str, x: f32, y: f32, cx: &mut Context<Self>) -> AnyElement {
        let z = self.zoom;
        let addrs: Vec<_> = t.rows.iter().map(|&i| self.net.rows[i].host.addr).collect();
        let first = addrs[0];
        let on = !t.overflow && self.selected.is_some_and(|a| addrs.contains(&a));
        let dim = !self.search.is_empty() && !t.rows.iter().any(|&i| self.net.rows[i].host.matches(&self.search));
        let (label, overflow, tone) = (t.label.clone(), t.overflow, if t.hot { HOT } else { LIME });
        text_button(("tile", t.rows[0] * 2 + t.overflow as usize), format!("{}, {}", t.label, t.sub)).aria_selected(on)
            .absolute().left(px(x * z)).top(px(y * z)).w(px(128. * z)).flex_col().when(dim, |d| d.opacity(0.25))
            .child(div().size(px(60. * z)).flex().items_center().justify_center().rounded(px(14. * z)).border_2().bg(c(if on { RAISED } else { 0x1f2226 })).border_color(c(if on { tone } else { 0x1f2226 })).hover(|s| s.bg(c(RAISED)))
                .child(icon(kind_icon(t.kind), 28. * z, if t.hot { HOT } else { TEXT })))
            .child(div().mt(px(6. * z)).line_height(px(18. * z)).font_weight(FontWeight::MEDIUM).max_w(px(118. * z)).truncate().child(t.label.clone()))
            .child(div().text_size(px(13. * z)).line_height(px(18. * z)).whitespace_nowrap().text_color(c(if t.hot { HOT } else { SOFT })).child(t.sub.clone()))
            .on_click(cx.listener(move |this, _, _, cx| {
                if overflow { return this.show_group(group, cx) }
                this.select(first, cx);
                if addrs.len() > 1 { this.keep_label(cx); this.fold = Some((label.clone(), addrs.clone())) }
            }))
            .into_any_element()
    }
}

/// A 2px line through the points, with rounded corners.
fn draw(points: &[(f32, f32)], color: u32, origin: Point<Pixels>, z: f32, window: &mut Window) {
    let at = |(x, y): (f32, f32)| origin + point(px(x * z), px(y * z));
    let mut path = PathBuilder::stroke(px(2.));
    path.move_to(at(points[0]));
    for w in points.windows(3) {
        let (a, b, d) = (w[0], w[1], w[2]);
        let toward = |p: (f32, f32)| { let (dx, dy) = (p.0 - b.0, p.1 - b.1); let len = (dx * dx + dy * dy).sqrt().max(0.01); let k = (14f32).min(len) / len; (b.0 + dx * k, b.1 + dy * k) };
        path.line_to(at(toward(a)));
        path.curve_to(at(toward(d)), at(b));
    }
    path.line_to(at(*points.last().unwrap()));
    if let Ok(path) = path.build() { window.paint_path(path, c(color)) }
}
