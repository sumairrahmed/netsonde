//! The map: an open canvas with the router on top and a branch for each kind of device. It can be moved, zoomed and
//! rearranged. A scan cannot tell how devices are cabled, so they are only grouped, unless managed switches were asked.
use crate::{icons::{icon, kind_icon}, theme::{*, px}, view::{Netsonde, text_button, tip}};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::Kind;
use netsonde_model::{By, RAIL_Y, ROOT_Y, TILE, branches, cabled, layout, now, when};
use std::{cell::Cell, collections::HashMap, net::IpAddr, rc::Rc};

const SMALLEST: f32 = 0.2;
const LARGEST: f32 = 2.;
/// Room for the buttons on the left, and at the other edges.
const LEFT: f32 = 68.;
const EDGE_ROOM: f32 = 12.;
/// Below this, names cannot be read, so only the devices are drawn.
const NAMES_FROM: f32 = 0.4;
/// A click in which the hand moves a little is still a click.
const SLIP: f32 = 4.;

/// Something held with the mouse: the canvas, or a device with where it was.
struct Held { device: Option<(IpAddr, (f32, f32))>, from: (f32, f32), pan: (f32, f32) }

pub struct Map {
    pub by: By,
    zoom: f32,
    pan: (f32, f32),
    /// Shows all of it, whatever the size of the window, until someone zooms or moves.
    fit: bool,
    held: Option<Held>,
    /// The mouse went far enough for what is held to follow, so its release is not a click.
    dragged: bool,
    /// What is said about a device in place of its address: its cable.
    notes: HashMap<usize, String>,
    /// How far devices were moved from their usual place.
    pub moved: HashMap<IpAddr, (f32, f32)>,
    /// Where the canvas is in the window, and its size, as it was drawn last. In lengths of the design.
    area: Rc<Cell<(f32, f32, f32, f32)>>,
}

impl Default for Map {
    fn default() -> Self { Self { by: By::default(), zoom: 1., pan: (0., 0.), fit: true, held: None, dragged: false, notes: HashMap::new(), moved: HashMap::new(), area: Rc::default() } }
}

/// A line to draw, through corners.
struct Wire { points: Vec<(f32, f32)>, color: u32, width: f32, dashed: bool, plug: bool }

fn place(p: Point<Pixels>) -> (f32, f32) { (f32::from(p.x) / scale(), f32::from(p.y) / scale()) }

impl Netsonde {
    /// Reads where devices were put, for the network and the grouping on show.
    pub fn load_places(&mut self) {
        self.map.moved = self.store.as_ref().and_then(|s| s.places(&self.target, self.map.by.name()).ok()).unwrap_or_default();
        self.map.fit = true;
        self.load_cables();
    }

    pub fn fit_map(&mut self) { self.map.fit = true }

    fn group_map(&mut self, by: By, cx: &mut Context<Self>) { self.map.by = by; self.load_places(); cx.notify() }

    /// Makes it larger or smaller around a point, which stays where it is.
    fn zoom_map(&mut self, factor: f32, at: Option<(f32, f32)>, cx: &mut Context<Self>) {
        let (x, y, w, h) = self.map.area.get();
        let at = at.map_or((w / 2., h / 2.), |p| (p.0 - x, p.1 - y));
        let m = &mut self.map;
        let to = (m.zoom * factor).clamp(SMALLEST, LARGEST);
        m.pan = (at.0 - (at.0 - m.pan.0) * to / m.zoom, at.1 - (at.1 - m.pan.1) * to / m.zoom);
        (m.zoom, m.fit) = (to, false);
        cx.notify();
    }

    fn drag_map(&mut self, to: (f32, f32), cx: &mut Context<Self>) {
        let m = &mut self.map;
        let Some(h) = &m.held else { return };
        let by = (to.0 - h.from.0, to.1 - h.from.1);
        if !m.dragged && by.0.hypot(by.1) < SLIP { return }
        m.dragged = true;
        match h.device {
            Some((a, was)) => { m.moved.insert(a, (was.0 + by.0 / m.zoom, was.1 + by.1 / m.zoom)); }
            None => m.pan = (h.pan.0 + by.0, h.pan.1 + by.1),
        }
        // Otherwise everything would shift under the hand.
        m.fit = false;
        cx.notify();
    }

    fn drop_map(&mut self, cx: &mut Context<Self>) {
        let Some((a, _)) = self.map.held.take().and_then(|h| h.device) else { return };
        if !self.map.dragged { return }
        if let (Some(store), Some(&at)) = (&self.store, self.map.moved.get(&a)) && let Err(e) = store.set_place(&self.target, self.map.by.name(), a, at) { self.message = Some(format!("The place on the map could not be saved: {e}")) }
        cx.notify();
    }

    /// Whether a click on something was one, and not the end of dragging it. The canvas does not hear about that end.
    fn clicked(&mut self, cx: &mut Context<Self>) -> bool {
        self.drop_map(cx);
        !std::mem::take(&mut self.map.dragged)
    }

    fn tidy_map(&mut self, cx: &mut Context<Self>) {
        if let Some(store) = &self.store && let Err(e) = store.clear_places(&self.target, self.map.by.name()) { self.message = Some(format!("The map could not be put in order: {e}")); return cx.notify() }
        self.map.moved.clear();
        self.map.fit = true;
        cx.notify();
    }

    pub fn map_view(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let cables = self.cables.read.as_ref().filter(|_| self.map.by == By::Cable);
        let (root, list, notes) = match cables { Some(k) => cabled(&self.net, k), None => { let (r, l) = branches(&self.net, self.map.by); (r, l, HashMap::new()) } };
        self.map.notes = notes;
        let (_, _, w, h) = self.map.area.get();
        let known = w > 0. && h > 0.;
        let room = if known { ((w - LEFT - EDGE_ROOM).max(100.), (h - 2. * EDGE_ROOM - 24.).max(100.)) } else { (900., 640.) };
        let plan = layout(&list, room);
        if self.map.fit && known {
            let z = (room.0 / plan.width).min(room.1 / plan.height).clamp(SMALLEST, 1.1);
            self.map.zoom = z;
            self.map.pan = (LEFT + (room.0 - plan.width * z) / 2., EDGE_ROOM + ((room.1 - plan.height * z) / 2.).min(40.));
        }
        let (z, pan) = (self.map.zoom, self.map.pan);
        let to = |x: f32, y: f32| (x * z + pan.0, y * z + pan.1);
        let shifted = |i: usize, x: f32, y: f32| { let m = self.map.moved.get(&self.net.rows[i].host.addr).copied().unwrap_or_default(); (x + m.0, y + m.1) };
        let top = root.map(|i| shifted(i, plan.root, ROOT_Y));
        let leaves = top.map_or((plan.root, RAIL_Y), |p| (p.0, p.1 + TILE / 2.));

        let (mut wires, mut nodes): (Vec<Wire>, Vec<AnyElement>) = (vec![], vec![]);
        if let (Some(i), Some(p)) = (root, top) {
            let router = self.net.rows[i].host.kind == Kind::Router;
            if router {
                wires.push(Wire { points: vec![(plan.root, 40.), (plan.root, (40. + p.1 - TILE / 2.) / 2.), (p.0, (40. + p.1 - TILE / 2.) / 2.), (p.0, p.1 - TILE / 2.)], color: EDGE, width: 2., dashed: false, plug: false });
                let (x, y) = to(plan.root, 22.);
                nodes.push(div().absolute().left(px(x - 16. * z)).top(px(y - 16. * z)).flex().items_center().gap(px(8. * z)).child(icon("globe", 32. * z, SOFT)).when(z >= NAMES_FROM, |d| d.child(div().text_size(px(15. * z)).line_height(px(20. * z)).text_color(c(SOFT)).child("Internet"))).into_any_element());
            }
            nodes.push(self.node(i, to(p.0, p.1), cx));
        }
        let mut quiet = false;
        for (b, spot) in list.iter().zip(&plan.spots) {
            for (k, &(x, y, column)) in spot.nodes.iter().enumerate() {
                let trunk = spot.trunks[column];
                let down = |end: (f32, f32)| vec![leaves, (leaves.0, RAIL_Y), (trunk, RAIL_Y), (trunk, end.1), end];
                let Some(&i) = b.rows.get(k) else {
                    wires.push(Wire { points: down((x - TILE / 2. - 3., y)), color: EDGE, width: 2., dashed: false, plug: true });
                    nodes.push(self.rest(b, to(x, y), cx));
                    continue;
                };
                let (row, at) = (&self.net.rows[i], shifted(i, x, y));
                // A device that was moved to the other side of its line is reached from above, clear of its name.
                let beside = at.0 - TILE / 2. >= trunk;
                let end = if beside { (at.0 - TILE / 2. - 3., at.1) } else { (at.0, at.1 - TILE / 2. - 3.) };
                let bend = if beside { end.1 } else { end.1 - 16. };
                let path = vec![leaves, (leaves.0, RAIL_Y), (trunk, RAIL_Y), (trunk, bend), (end.0, bend), end];
                let on = self.selected == Some(row.host.addr);
                quiet |= row.host.quiet;
                wires.push(Wire { points: path, color: if !on { EDGE } else if row.hot() { HOT } else { LIME }, width: if on { 3. } else { 2. }, dashed: row.host.quiet && !on, plug: true });
                // Only the last piece shows a change, because the rest of the line belongs to others too.
                if row.hot() && !on { wires.push(Wire { points: if beside { vec![(trunk, end.1 - 18.), (trunk, end.1), end] } else { vec![(end.0, bend), end] }, color: HOT, width: 2., dashed: false, plug: true }) }
                nodes.push(self.node(i, to(at.0, at.1), cx));
            }
            if z >= NAMES_FROM && let Some(&trunk) = spot.trunks.first() { nodes.push(self.head(b, to(trunk + 16., RAIL_Y + 12.), cx)) }
        }
        // Plain ones first, then changed ones, and the one selected on top.
        wires.sort_by_key(|w| (w.width > 2., w.color == HOT));

        let note = if list.is_empty() { "Only one device was found, so there is nothing to connect it to".to_string() }
            else if let Some(k) = cables { format!("As {} said, {}", if k.switches.len() == 1 { k.switches[0].name.clone() } else { format!("{} switches", k.switches.len()) }, when(k.at, now())) }
            else { format!("Grouped, not cabled: a scan sees every device one step from the router{}", if quiet && self.live { ". Dashed: still being checked" } else if quiet { ". Dashed: on the network, but did not answer Nmap" } else { "" }) };
        let (area, view) = (self.map.area.clone(), cx.entity().downgrade());
        let ground = canvas(move |bounds, window, _| {
            let (o, s) = (place(bounds.origin), scale());
            let now = (o.0, o.1, f32::from(bounds.size.width) / s, f32::from(bounds.size.height) / s);
            // Its size is only known once it is drawn, and what is shown depends on it.
            if area.replace(now) != now { window.on_next_frame(move |_, cx| { let _ = view.update(cx, |_, cx| cx.notify()); }) }
        }, move |bounds, _, window, _| {
            dots(bounds, z, pan, window);
            for w in &wires { draw(w, bounds.origin, z, pan, window) }
        }).absolute().size_full();
        div().id("map").flex_1().min_h_0().relative().overflow_hidden().rounded(px(12.)).cursor(if self.map.held.is_some() && self.map.dragged { CursorStyle::ClosedHand } else { CursorStyle::Arrow })
            .on_mouse_down(MouseButton::Left, cx.listener(|this, e: &MouseDownEvent, _, _| { this.map.dragged = false; this.map.held = Some(Held { device: None, from: place(e.position), pan: this.map.pan }) }))
            .on_mouse_move(cx.listener(|this, e: &MouseMoveEvent, _, cx| if e.pressed_button == Some(MouseButton::Left) { this.drag_map(place(e.position), cx) } else if this.map.held.is_some() { this.drop_map(cx) }))
            .on_mouse_up(MouseButton::Left, cx.listener(|this, _, _, cx| this.drop_map(cx))).on_mouse_up_out(MouseButton::Left, cx.listener(|this, _, _, cx| this.drop_map(cx)))
            .on_scroll(cx.listener(|this, e: &ScrollEvent, _, cx| { let turn = f32::from(e.delta.pixel_delta(gpui_kit::px(20.)).y); if turn != 0. { this.zoom_map((turn / 300.).clamp(-0.4, 0.4).exp(), Some(place(e.position)), cx) } }))
            .child(ground).children(nodes).child(self.map_tools(cx))
            .child(div().absolute().left(px(LEFT)).bottom(px(4.)).px_2().rounded(px(6.)).bg(c(GROUND)).text_size(px(13.)).text_color(c(SOFT)).child(note))
    }

    /// How devices are grouped, for the row of controls above.
    pub fn map_controls(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div().flex().p(px(3.)).gap(px(2.)).border_1().border_color(c(EDGE)).rounded(px(8.)).children(By::ALL.into_iter().chain([By::Cable]).map(|by| {
            let on = by == self.map.by;
            text_button(by.name(), format!("Group by {}", by.name().to_lowercase())).aria_selected(on).h(px(28.)).px_3().rounded(px(5.)).when(on, |d| d.bg(c(RAISED))).when(!on, |d| d.text_color(c(SOFT)).hover(|s| s.bg(c(PANEL))))
                .child(by.name()).tooltip(tip(if by == By::Cable { "Show which switch and port devices are plugged into".into() } else { format!("Group devices by {}", by.name().to_lowercase()) })).on_click(cx.listener(move |this, _, _, cx| this.group_map(by, cx)))
        }))
    }

    fn map_tools(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tool = |id: &'static str, name: &'static str, glyph: &'static str| text_button(id, name).size(px(36.)).justify_center().rounded(px(8.)).hover(|s| s.bg(c(RAISED))).tooltip(tip(name)).child(icon(glyph, 18., TEXT));
        div().absolute().left_0().top_0().bottom_0().flex().items_center().child(div().id("map-tools").occlude().p(px(4.)).rounded(px(12.)).bg(c(PANEL)).border_1().border_color(c(LINE)).flex().flex_col().gap(px(2.))
            .child(tool("map-in", "Zoom in", "zoom-in").on_click(cx.listener(|this, _, _, cx| this.zoom_map(1.25, None, cx))))
            .child(tool("map-out", "Zoom out", "zoom-out").on_click(cx.listener(|this, _, _, cx| this.zoom_map(0.8, None, cx))))
            .child(tool("map-fit", "Show everything", "maximize").on_click(cx.listener(|this, _, _, cx| { this.map.fit = true; cx.notify() })))
            .when(self.map.by == By::Cable && !self.sample, |d| d.child(tool("map-cables", "Ask the switches again", "network").on_click(cx.listener(|this, _, window, cx| this.open_cables(window, cx)))))
            .when(!self.map.moved.is_empty(), |d| d.child(div().mx(px(6.)).my(px(2.)).h(px(1.)).bg(c(RAISED))).child(tool("map-tidy", "Put devices back in order", "undo-2").on_click(cx.listener(|this, _, _, cx| this.tidy_map(cx))))))
    }

    /// A device: its picture, and beside it its name and address, or what changed.
    fn node(&self, i: usize, (x, y): (f32, f32), cx: &mut Context<Self>) -> AnyElement {
        let (r, z) = (&self.net.rows[i], self.map.zoom);
        let (addr, hot, on) = (r.host.addr, r.hot(), self.selected == Some(r.host.addr));
        let dim = !self.search.is_empty() && !r.host.matches(&self.search);
        let (name, sub, tone) = (r.host.display_name(), self.map.notes.get(&i).cloned().unwrap_or_else(|| if hot { r.note() } else { addr.to_string() }), if hot { HOT } else { LIME });
        text_button(("node", i), format!("{name}, {sub}")).aria_selected(on)
            .absolute().left(px(x - TILE / 2. * z)).top(px(y - TILE / 2. * z)).h(px(TILE * z)).gap(px(10. * z)).rounded(px(14. * z)).when(dim, |d| d.opacity(0.25))
            .child(div().size(px(TILE * z)).flex_none().flex().items_center().justify_center().rounded(px(14. * z)).border_2().bg(c(if on { RAISED } else { SELECTED })).border_color(c(if on || hot { tone } else { SELECTED })).hover(|s| s.bg(c(RAISED)))
                .child(icon(kind_icon(r.host.kind), 26. * z, if hot { HOT } else { TEXT })))
            .when(z >= NAMES_FROM, |d| d.child(div().w(px(112. * z)).flex_none()
                .child(div().truncate().text_size(px(15. * z)).line_height(px(20. * z)).font_weight(FontWeight::MEDIUM).child(name.clone()))
                .child(div().truncate().text_size(px(13. * z)).line_height(px(18. * z)).text_color(c(if hot { HOT } else { SOFT })).child(sub.clone()))))
            // What is cut short here, or too small to read, is in the hint.
            .tooltip(tip(format!("{name}\n{addr}{}{}", self.map.notes.get(&i).map(|n| format!("\n{n}")).unwrap_or_default(), if hot { format!("\n{}", r.note()) } else { String::new() })))
            .on_mouse_down(MouseButton::Left, cx.listener(move |this, e: &MouseDownEvent, _, cx| {
                cx.stop_propagation();
                this.map.dragged = false;
                this.map.held = Some(Held { device: Some((addr, this.map.moved.get(&addr).copied().unwrap_or_default())), from: place(e.position), pan: this.map.pan });
            }))
            .on_click(cx.listener(move |this, _, _, cx| if this.clicked(cx) { this.select(addr, cx) }))
            .into_any_element()
    }

    /// The name of a branch, which leads to its devices in the list.
    fn head(&self, b: &netsonde_model::Branch, (x, y): (f32, f32), cx: &mut Context<Self>) -> AnyElement {
        let (z, all) = (self.map.zoom, b.rows.iter().chain(&b.more).map(|&i| self.net.rows[i].host.addr).collect::<Vec<_>>());
        let count = if b.changed > 0 { format!("{} changed", crate::view::thousands(b.changed)) } else { crate::view::thousands(b.count()) };
        let group = b.name.clone();
        text_button(SharedString::from(format!("branch-{}", b.name)), format!("{}, {count}, show in the list", b.name)).absolute().left(px(x - 6. * z)).top(px(y)).max_w(px(176. * z)).px(px(6. * z)).h(px(24. * z)).gap(px(8. * z)).rounded(px(6. * z)).bg(c(GROUND)).whitespace_nowrap().text_size(px(14. * z)).line_height(px(19. * z)).hover(|s| s.bg(c(PANEL)))
            .child(div().min_w_0().truncate().font_weight(FontWeight::SEMIBOLD).child(b.name.clone())).child(div().flex_none().text_color(c(if b.changed > 0 { HOT } else { SOFT })).child(count))
            .tooltip(tip("Show them in the list"))
            .on_click(cx.listener(move |this, _, _, cx| if this.clicked(cx) { this.show_only(group.clone(), all.clone(), cx) })).into_any_element()
    }

    fn rest(&self, b: &netsonde_model::Branch, (x, y): (f32, f32), cx: &mut Context<Self>) -> AnyElement {
        let (z, all) = (self.map.zoom, b.more.iter().map(|&i| self.net.rows[i].host.addr).collect::<Vec<_>>());
        let text = format!("{} more", crate::view::thousands(b.more.len()));
        let group = b.name.clone();
        text_button(SharedString::from(format!("rest-{}", b.name)), format!("{text} in {}, show in the list", b.name)).absolute().left(px(x - TILE / 2. * z)).top(px(y - TILE / 2. * z)).h(px(TILE * z)).gap(px(10. * z))
            .child(div().size(px(TILE * z)).flex_none().flex().items_center().justify_center().rounded(px(14. * z)).border_1().border_color(c(EDGE)).bg(c(GROUND)).hover(|s| s.bg(c(PANEL))).child(icon("list", 24. * z, SOFT)))
            .when(z >= NAMES_FROM, |d| d.child(div().child(div().text_size(px(15. * z)).line_height(px(20. * z)).font_weight(FontWeight::MEDIUM).child(text)).child(div().text_size(px(13. * z)).line_height(px(18. * z)).text_color(c(SOFT)).child("Show in list"))))
            .on_click(cx.listener(move |this, _, _, cx| if this.clicked(cx) { this.show_only(group.clone(), all.clone(), cx) })).into_any_element()
    }
}

/// A quiet grid that moves along, so that it is felt where one is.
fn dots(bounds: Bounds<Pixels>, z: f32, pan: (f32, f32), window: &mut Window) {
    let step = [28., 56., 112., 224.].into_iter().map(|s| s * z).find(|s| *s >= 20.).unwrap_or(224. * z);
    let (w, h) = (f32::from(bounds.size.width) / scale(), f32::from(bounds.size.height) / scale());
    let (mut y, color) = (pan.1.rem_euclid(step), c(LINE));
    while y < h {
        let mut x = pan.0.rem_euclid(step);
        while x < w { window.paint_quad(fill(Bounds::new(bounds.origin + point(px(x), px(y)), size(px(1.5), px(1.5))), color)); x += step }
        y += step;
    }
}

/// A line through the corners, which are rounded, with a plug where it ends at a device.
fn draw(w: &Wire, origin: Point<Pixels>, z: f32, pan: (f32, f32), window: &mut Window) {
    let at = |(x, y): (f32, f32)| origin + point(px(x * z + pan.0), px(y * z + pan.1));
    let mut points = w.points.clone();
    points.dedup_by(|a, b| (a.0 - b.0).abs() < 0.5 && (a.1 - b.1).abs() < 0.5);
    let (Some(&first), Some(&last)) = (points.first(), points.last()) else { return };
    let thick = px((w.width * z).max(1.));
    let mut path = PathBuilder::stroke(thick);
    if w.dashed { path = path.dash_array(&[px(6. * z), px(5. * z)]) }
    path.move_to(at(first));
    for t in points.windows(3) {
        let (a, b, d) = (t[0], t[1], t[2]);
        let toward = |p: (f32, f32)| { let (dx, dy) = (p.0 - b.0, p.1 - b.1); let len = (dx * dx + dy * dy).sqrt().max(0.01); let k = 14f32.min(len / 2.) / len; (b.0 + dx * k, b.1 + dy * k) };
        path.line_to(at(toward(a)));
        path.curve_to(at(toward(d)), at(b));
    }
    path.line_to(at(last));
    if let Ok(path) = path.build() { window.paint_path(path, c(w.color)) }
    if w.plug && z >= NAMES_FROM {
        let (r, p) = (px(3.5 * z), at(last));
        window.paint_quad(fill(Bounds::new(p - point(r, r), size(r * 2., r * 2.)), c(w.color)).corner_radii(r));
    }
}
