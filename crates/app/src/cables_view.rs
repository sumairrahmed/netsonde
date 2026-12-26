//! Reads from managed switches how devices are cabled, for the map. The person says which switches and gives the password.
use crate::{icons::icon, import_view::dialog, theme::{*, px}, view::{Netsonde, text_button}};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::{Cabling, Kind, Target};
use netsonde_engine::snmp::read_switches;
use netsonde_model::now;
use netsonde_setup::secret;
use std::{net::Ipv4Addr, sync::{Arc, atomic::{AtomicBool, Ordering}}};

/// More than this is a mistake in the addresses.
const MOST: u64 = 64;

pub struct Cables {
    pub read: Option<Cabling>,
    pub open: bool,
    addrs: Entity<InputState>,
    password: Entity<InputState>,
    /// Set while switches are being asked.
    stop: Option<Arc<AtomicBool>>,
    errors: Vec<String>,
}

impl Cables {
    pub fn new(window: &mut Window, cx: &mut Context<Netsonde>) -> Self {
        let addrs = cx.new(|cx| InputState::new(window, cx).placeholder("192.168.1.2, 192.168.1.3"));
        let password = cx.new(|cx| InputState::new(window, cx).placeholder("Read-only community").masked(true));
        for i in [&addrs, &password] { cx.subscribe(i, |_, _, _: &InputEvent, cx| cx.notify()).detach() }
        Self { read: None, open: false, addrs, password, stop: None, errors: vec![] }
    }
}

impl Netsonde {
    /// Reads what is kept for the network on show.
    pub fn load_cables(&mut self) {
        if let Some(s) = self.cables.stop.take() { s.store(true, Ordering::Relaxed) }
        self.cables.read = if self.sample { Some(netsonde_model::sample::cabling()) } else { None }.or_else(|| self.store.as_ref().and_then(|s| s.cabling(&self.target).ok().flatten()));
        (self.cables.open, self.cables.errors) = (false, vec![]);
    }

    pub fn open_cables(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.sample || self.store.is_none() { return }
        let kept = self.store.as_ref().and_then(|s| s.switches(&self.target).ok().flatten());
        let guess = || self.net.rows.iter().filter(|r| r.host.kind == Kind::Switch).map(|r| r.host.addr.to_string()).collect::<Vec<_>>().join(", ");
        // A password from another PC, or of another person, cannot be read and has to be typed again.
        let (addrs, password) = kept.map_or_else(|| (guess(), String::new()), |(a, p)| (a, secret::reveal(&p).unwrap_or_default()));
        self.cables.addrs.update(cx, |i, cx| i.set_value(addrs, window, cx));
        self.cables.password.update(cx, |i, cx| i.set_value(password, window, cx));
        (self.cables.open, self.cables.errors) = (true, vec![]);
        cx.notify();
    }

    fn switches_typed(&self, cx: &App) -> Result<(Vec<Ipv4Addr>, String), String> {
        let text = self.cables.addrs.read(cx).value();
        if text.trim().is_empty() { return Err(String::new()) }
        let t = Target::parse(&text)?;
        if t.is_public() { return Err("Only switches on private addresses are asked, because the password goes over the network unencrypted".into()) }
        if t.count() > MOST { return Err(format!("That is more than {MOST} switches")) }
        Ok((t.addresses().collect(), self.cables.password.read(cx).value().to_string()))
    }

    fn read_cables(&mut self, cx: &mut Context<Self>) {
        let Ok((list, password)) = self.switches_typed(cx) else { return };
        if password.is_empty() || self.cables.stop.is_some() { return }
        if let Some(why) = self.away(&self.target) { self.cables.errors = vec![why]; return cx.notify() }
        let stop = Arc::new(AtomicBool::new(false));
        self.cables.stop = Some(stop.clone());
        self.cables.errors.clear();
        cx.notify();
        let (target, typed, given) = (self.target.clone(), self.cables.addrs.read(cx).value().to_string(), password.clone());
        let mine = stop.clone();
        let work = cx.background_executor().spawn(async move { read_switches(&list, &password, &stop) });
        cx.spawn(async move |this, cx| {
            let all = work.await;
            let _ = this.update(cx, |this, cx| {
                // Another network was opened meanwhile, or it was stopped.
                if mine.load(Ordering::Relaxed) || this.target != target { return }
                this.cables.stop = None;
                let mut c = Cabling { at: now(), switches: vec![] };
                for (a, r) in all { match r { Ok(s) => c.switches.push(s), Err(e) => this.cables.errors.push(format!("{a}: {e}")) } }
                if !c.switches.is_empty() {
                    if let Some(store) = &this.store {
                        let kept = store.set_cabling(&target, &c).map_err(|e| e.to_string()).and_then(|_| secret::hide(&given).ok_or("Windows could not encrypt the password".to_string())).and_then(|p| store.set_switches(&target, typed.trim(), &p).map_err(|e| e.to_string()));
                        if let Err(e) = kept { this.message = Some(format!("The cabling could not be saved: {e}")) }
                    }
                    this.cables.read = Some(c);
                    // With some of them missing, it stays open to say which.
                    this.cables.open = !this.cables.errors.is_empty();
                    this.fit_map();
                }
                cx.notify();
            });
        }).detach();
    }

    pub fn cables_dialog(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (back, panel) = dialog("cables");
        let k = &self.cables;
        let typed = self.switches_typed(cx);
        let ready = typed.as_ref().is_ok_and(|t| !t.1.is_empty()) && k.stop.is_none();
        let field = |name: &'static str, input: &Entity<InputState>| div().mt_4().child(div().mb(px(6.)).text_color(c(SOFT)).child(name)).child(div().h(px(36.)).px_3().flex().items_center().border_1().border_color(c(EDGE)).rounded(px(8.)).bg(c(GROUND)).child(Input::new(input).appearance(false).px_0()));
        back.child(panel
            .child(div().text_size(px(20.)).line_height(px(28.)).font_weight(FontWeight::SEMIBOLD).child("Read the cabling"))
            .child(div().mt_2().text_color(c(SOFT)).child("Managed switches know which device is on which port. Netsonde asks them over SNMP version 2c and only reads. Unmanaged switches cannot tell."))
            .child(field("Switches", &k.addrs)).child(field("SNMP password (community)", &k.password))
            .child(div().mt_2().text_size(px(13.)).line_height(px(18.)).text_color(c(SOFT)).child("It is kept encrypted on this PC, but goes over the network in plain text, as SNMP 2c does. Use one that may only read."))
            .children(typed.err().filter(|e| !e.is_empty()).into_iter().chain(k.errors.iter().take(5).cloned()).map(|e| div().mt_3().text_color(c(HOT)).child(e)))
            .child(div().mt_6().flex().justify_end().gap_2()
                .child(text_button("cables-no", "Close").h(px(36.)).px_4().rounded(px(8.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(RAISED))).child(if k.stop.is_some() { "Stop" } else { "Close" })
                    .on_click(cx.listener(|this, _, _, cx| { if let Some(s) = this.cables.stop.take() { s.store(true, Ordering::Relaxed) } else { this.cables.open = false } cx.notify() })))
                .child(text_button("cables-yes", "Read").h(px(36.)).px_4().gap_2().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD).when(!ready, |d| d.bg(c(RAISED)).text_color(c(DIM)).cursor_default()).when(ready, |d| d.bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f))))
                    .child(icon("network", 16., if ready { GROUND } else { DIM })).child(if k.stop.is_some() { "Asking the switches" } else { "Read" }).on_click(cx.listener(|this, _, _, cx| this.read_cables(cx))))))
    }

    /// In place of the map, as long as nothing is known about cables.
    pub fn no_cables(&self, cx: &mut Context<Self>) -> AnyElement {
        div().flex_1().flex().flex_col().items_center().justify_center().gap_2()
            .child(icon("network", 40., SOFT)).child(div().mt_2().text_size(px(20.)).line_height(px(28.)).font_weight(FontWeight::MEDIUM).child("How are the devices cabled?"))
            .child(div().max_w(px(460.)).text_center().text_color(c(SOFT)).child(if self.sample { "Not available with sample data" } else { "A scan cannot see cables, but managed switches can tell which device is on which port" }))
            .when(!self.sample, |d| d.child(text_button("cables-start", "Read from switches").mt_4().h(px(40.)).px_5().gap_2().rounded(px(8.)).bg(c(LIME)).text_color(c(GROUND)).font_weight(FontWeight::SEMIBOLD).hover(|s| s.bg(c(0xc4f03f))).child(icon("network", 18., GROUND)).child("Read from switches").on_click(cx.listener(|this, _, window, cx| this.open_cables(window, cx)))))
            .into_any_element()
    }
}
