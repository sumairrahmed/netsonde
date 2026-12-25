//! Choosing what to scan: this PC, a network Windows is connected to, something scanned before, or a typed address.
//! Choosing only opens it with its own history. Nothing is sent until the scan button is pressed.
use crate::{icons::icon, networks::place, theme::{*, px}, view::{Netsonde, checkbox, text_button, thousands}};
use gpui_kit::component::{input::Input, scroll::ScrollableElement as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::Target;
use netsonde_engine::{LocalNet, local_networks};
use netsonde_model::{now, when};

pub fn addresses(t: &Target) -> String {
    match t.count() { 1 => "1 address".into(), n => format!("{} addresses", thousands(n as usize)) }
}

impl Netsonde {
    /// The person's own name for it, the one Windows gives the connection, or the addresses themselves.
    pub fn name_of(&self, t: &Target) -> String {
        if let Some(name) = self.names.get(t) { return name.clone() }
        self.usual_name(t)
    }

    /// What it is called when the person gave it no name.
    pub fn usual_name(&self, t: &Target) -> String {
        if t.is_this_pc() { return "This PC".into() }
        if let Some(s) = self.sites.get(&t.site()) && s.net == t.to_string() && !s.name.is_empty() { return s.name.clone() }
        self.nets.iter().find(|n| n.target().as_ref() == Some(t)).map(|n| n.name.clone()).unwrap_or_else(|| t.to_string())
    }

    /// Its addresses, and the network they are on where the name does not say it.
    pub fn with_site(&self, t: &Target, name: &str, addresses: String) -> String {
        match self.sites.get(&t.site()) {
            Some(s) if s.net == t.to_string() && s.name.is_empty() => format!("{addresses}, router {}", s.router),
            Some(s) if s.net != t.to_string() && self.site_name(t.site()) != name => format!("{addresses}, on {}", self.site_name(t.site())),
            _ => addresses,
        }
    }

    pub fn toggle_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.sample { return }
        self.picking = !self.picking;
        if self.picking {
            self.take_nets(local_networks(false), cx);
            self.known = self.store.as_ref().and_then(|s| s.targets().ok()).unwrap_or_default();
            self.allowed = false;
            self.entry.update(cx, |e, cx| { e.set_value("", window, cx); e.focus(window, cx) });
        }
        cx.notify();
    }

    pub fn close_picker(&mut self, cx: &mut Context<Self>) { self.picking = false; cx.notify() }

    pub fn choose(&mut self, target: Target, cx: &mut Context<Self>) {
        self.picking = false;
        if target != self.target {
            self.keep_label(cx);
            self.target = target;
            (self.group, self.changed_only, self.selected, self.port, self.message) = (None, false, None, None, None);
            self.picked.clear();
            self.only = None;
            if self.running.is_none() { self.lines.clear() }
            (self.showing, self.notice) = (None, None);
            self.clear_scans();
            self.clear_scripts();
            (self.exclude, self.left_here) = (None, None);
            self.load_places();
            self.reload(cx);
            if self.on_reports() { self.load_reports(cx) }
            if self.on_scripts() { self.load_scripts(cx) }
            if self.on_new_scan() { self.fill_draft(cx) }
        }
        cx.notify();
    }

    fn typed(&self, cx: &App) -> Option<Result<Target, String>> {
        let text = self.entry.read(cx).value();
        (!text.trim().is_empty()).then(|| Target::parse(&text).map(|t| place(t, &self.nets)))
    }

    pub fn choose_typed(&mut self, cx: &mut Context<Self>) {
        if let Some(Ok(t)) = self.typed(cx) && (self.allowed || !t.is_public()) { self.choose(t, cx) }
    }

    pub fn picker(&self, cx: &mut Context<Self>) -> impl IntoElement {
        // Those this PC is on now: the ones that lead somewhere, this PC itself, and those of virtual machines and the like.
        let mut list: Vec<(Target, &'static str, Vec<&LocalNet>)> = vec![];
        let pc = std::iter::once((Target::this_pc(), "monitor", None));
        let nets = |real: bool| self.nets.iter().filter(move |n| n.gateway.is_some() == real).filter_map(|n| Some((n.target()?, if n.wireless { "wifi" } else { "network" }, Some(n))));
        for (t, glyph, n) in nets(true).chain(pc).chain(nets(false)) {
            // Cable and Wi-Fi can lead to the same network.
            match list.iter_mut().find(|l| l.0 == t) { Some(l) => l.2.extend(n), None => list.push((t, glyph, n.into_iter().collect())) }
        }
        let now_on = list.len();
        for (t, _) in &self.known { if !list.iter().any(|l| l.0 == *t) { list.push((t.clone(), "history", vec![])) } }
        let more = list.len() > now_on;
        let mut rows: Vec<AnyElement> = vec![];
        for (i, (t, glyph, through)) in list.into_iter().enumerate() {
            if more && (i == 0 || i == now_on) { rows.push(div().flex_none().px_3().when(i > 0, |d| d.mt_2()).py_1().text_size(px(13.)).text_color(c(SOFT)).child(if i == 0 { "Connected now" } else { "Scanned before" }).into_any_element()) }
            let on = t == self.target;
            let name = self.name_of(&t);
            let scanned = self.known.iter().find(|k| k.0 == t).map(|k| format!("Scanned {}", when(k.1, now()))).unwrap_or("Not scanned yet".into());
            let mut range = self.with_site(&t, &name, if name == t.to_string() { addresses(&t) } else { t.to_string() });
            if t.site() != 0 && !self.nets.iter().any(|n| n.site == t.site()) { range += ", not connected" }
            // The connection as Windows calls it, unless that is the name already, and the adapter.
            let adapters: Vec<String> = through.iter().map(|n| if n.name == name || n.hardware.is_empty() { n.hardware.clone() } else { format!("{}, {}", n.hardware, n.name) }).filter(|h| !h.is_empty()).collect();
            // A connected network with public addresses goes through the same question as a typed one.
            let ask = t.is_public() && !self.known.iter().any(|k| k.0 == t);
            let small = || div().truncate().text_size(px(13.)).line_height(px(18.)).text_color(c(SOFT));
            rows.push(text_button(("net", i), format!("{name}, {range}, {}, {scanned}", adapters.join(", "))).aria_selected(on).w_full().flex_none().py(px(7.)).px_3().gap_3().rounded(px(8.))
                .when(on, |d| d.bg(c(RAISED))).when(!on, |d| d.hover(|s| s.bg(c(SELECTED))))
                .child(icon(glyph, 18., if on { LIME } else { SOFT }))
                .child(div().flex_1().min_w_0()
                    .child(div().flex().gap_3().child(div().flex_1().min_w_0().truncate().font_weight(FontWeight::MEDIUM).child(name)).child(div().flex_none().text_size(px(13.)).text_color(c(SOFT)).child(scanned)))
                    .child(small().child(range)).children(adapters.into_iter().map(|a| small().child(a))))
                .on_click(cx.listener(move |this, _, window, cx| {
                    if ask { this.entry.update(cx, |e, cx| e.set_value(t.to_string(), window, cx)); return }
                    this.choose(t.clone(), cx)
                })).into_any_element())
        }

        let typed = self.typed(cx);
        let public = matches!(&typed, Some(Ok(t)) if t.is_public());
        let ready = matches!(&typed, Some(Ok(_))) && (!public || self.allowed);
        let (hint, tone) = match &typed {
            None => ("Scan only networks you are allowed to scan".into(), SOFT),
            Some(Err(e)) => (e.clone(), TEXT),
            Some(Ok(t)) if public => (format!("{}, on the public internet", addresses(t)), TEXT),
            Some(Ok(t)) => (addresses(t), SOFT),
        };
        let panel = div().id("picker").role(Role::Dialog).aria_label("Choose what to scan").occlude().absolute().top(px(60.)).left(px(8.)).w(px(440.)).p_2()
            .bg(c(PANEL)).border_1().border_color(c(EDGE)).rounded(px(12.)).flex().flex_col()
            .shadow(vec![BoxShadow { color: hsla(0., 0., 0., 0.45), offset: point(px(0.), px(8.)), blur_radius: px(24.), spread_radius: px(0.), inset: false }])
            .on_key_down(cx.listener(|this, e: &KeyDownEvent, _, cx| if e.keystroke.key == "escape" { this.close_picker(cx) }))
            .child(div().max_h(px(460.)).flex().flex_col().child(div().flex().flex_col().gap_1().children(rows)).overflow_y_scrollbar())
            .child(div().mx_1().mt_2().pt_3().border_t_1().border_color(c(RAISED)).flex().gap_2()
                .child(div().flex_1().min_w_0().h(px(36.)).px_3().flex().items_center().border_1().border_color(c(EDGE)).rounded(px(8.)).child(Input::new(&self.entry).appearance(false).px_0()))
                .child(text_button("open-typed", "Open").h(px(36.)).px_4().rounded(px(8.)).font_weight(FontWeight::MEDIUM)
                    .when(ready, |d| d.bg(c(RAISED)).hover(|s| s.bg(c(EDGE)))).when(!ready, |d| d.text_color(c(OFF)).border_1().border_color(c(RAISED)).cursor_default())
                    .child("Open").on_click(cx.listener(|this, _, _, cx| this.choose_typed(cx)))))
            .child(div().px_1().py_2().text_size(px(13.)).text_color(c(tone)).child(hint))
            .when(public, |d| d.child(checkbox("allowed", "I have permission to scan these addresses", self.allowed).px_1().pb_2().gap_2().child("I have permission to scan these addresses")
                .on_click(cx.listener(|this, _, _, cx| { this.allowed = !this.allowed; cx.notify() }))));
        div().id("picker-behind").absolute().inset_0().occlude().on_click(cx.listener(|this, _, _, cx| this.close_picker(cx)))
            .child(panel.on_click(|_, _, cx| cx.stop_propagation()))
    }
}
