//! Giving a device a name and a note, in its details.
use crate::{theme::{*, px}, view::{Netsonde, text_button}};
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::*;
use netsonde_core::{Host, Target, shared};
use std::net::IpAddr;

/// What is being written, and about which device. It stays the same device while a scan replaces what is on show.
pub struct Writing { pub host: Host, target: Target, shared: bool, name: Entity<InputState>, note: Entity<TextareaState>, _typed: [Subscription; 2] }

impl Netsonde {
    pub fn write_label(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(host) = self.selected.and_then(|a| self.net.find(a)).map(|r| r.host.clone()) else { return };
        let shared = host.mac.as_ref().is_some_and(|m| shared(self.net.rows.iter().map(|r| &r.host)).contains(m));
        let name = cx.new(|cx| { let mut i = InputState::new(window, cx).placeholder(host.usual_name()); i.set_value(host.given.clone().unwrap_or_default(), window, cx); i });
        let note = cx.new(|cx| { let mut i = TextareaState::new(window, cx).auto_grow(3, 8).placeholder("Where it is, who looks after it"); i.set_value(host.note.clone().unwrap_or_default(), window, cx); i });
        let _typed = [
            cx.subscribe(&name, |this, _, e: &InputEvent, cx| if matches!(e, InputEvent::PressEnter { .. }) { this.keep_label(cx) }),
            cx.subscribe(&note, |this, _, e: &InputEvent, cx| if matches!(e, InputEvent::PressEnter { secondary: true, .. }) { this.keep_label(cx) }),
        ];
        name.update(cx, |i, cx| i.focus(window, cx));
        self.writing = Some(Writing { host, target: self.target.clone(), shared, name, note, _typed });
        self.details_scroll.set_offset(point(px(0.), px(0.)));
        cx.notify();
    }

    pub fn drop_label(&mut self, cx: &mut Context<Self>) { self.writing = None; cx.notify() }

    /// Keeps what was written. Going to another device or screen does that too, so that nothing typed is lost.
    pub fn keep_label(&mut self, cx: &mut Context<Self>) {
        let Some(w) = self.writing.take() else { return };
        let mut new = self.labels.write(&w.target, &w.host, w.shared, &w.name.read(cx).value(), &w.note.read(cx).value());
        let as_before = w.host.given.as_deref().unwrap_or_default() == new.name && w.host.note.as_deref().unwrap_or_default() == new.note;
        if as_before { return cx.notify() }
        match &self.store {
            Some(store) => match store.set_label(&new) {
                Ok(id) => new.id = id,
                Err(e) => { (self.message, self.writing) = (Some(format!("The name and note could not be saved: {e}")), Some(w)); return cx.notify() }
            },
            None => if new.id == 0 { new.id = self.labels.next_id() },
        }
        self.labels.put(new);
        self.name_devices();
        if self.sample { self.rename_in_history(w.host.addr) } else { self.load_scans(cx) }
        self.refilter(cx);
    }

    /// Writes names and notes on the devices on show.
    pub fn name_devices(&mut self) {
        self.labels.apply(&self.target, self.net.rows.iter_mut().map(|r| &mut r.host));
        self.labels.apply(&self.target, &mut self.net.gone_hosts);
    }

    /// The sample's history is not in a file that could be read again.
    fn rename_in_history(&mut self, addr: IpAddr) {
        let Some(name) = self.net.find(addr).map(|r| r.host.display_name()) else { return };
        let log = &mut self.changes.log;
        for t in log.tracks.iter_mut().filter(|t| t.addr == addr) { t.name = name.clone() }
        for e in log.events.iter_mut().filter(|e| e.addr == addr) { e.name = name.clone() }
        for p in &mut self.scans.list {
            for d in p.changed.iter_mut().filter(|d| d.1 == addr) { d.0 = name.clone() }
            for d in p.gone.iter_mut().filter(|d| d.1 == addr) { d.0 = name.clone() }
        }
    }

    pub fn label_form(&self, w: &Writing, cx: &mut Context<Self>) -> impl IntoElement {
        let label = |text: &'static str| div().mb(px(6.)).text_color(c(SOFT)).child(text);
        let field = || div().px_3().border_1().border_color(c(EDGE)).rounded(px(8.));
        let where_to = if w.host.private() { "The device made up its hardware address. Name and note stay with it until it makes up another" }
            else if w.host.mac.is_some() { "They stay with the device, also when its address changes" }
            else { "Its hardware address is not known, so they stay with the address" };
        div().mt_5().flex().flex_col().gap_4()
            .on_key_down(cx.listener(|this, e: &KeyDownEvent, _, cx| if e.keystroke.key == "escape" { this.drop_label(cx) }))
            .child(div().child(label("Name")).child(field().h(px(36.)).flex().items_center().child(Input::new(&w.name).appearance(false).px_0().aria_label("Name"))))
            .child(div().child(label("Note")).child(field().px(px(2.)).child(Textarea::new(&w.note).appearance(false).p_0().aria_label("Note")))
                .child(div().mt(px(6.)).text_color(c(SOFT)).child(where_to)))
            .child(div().flex().gap_2()
                .child(text_button("label-save", "Save").h(px(36.)).px_4().rounded(px(8.)).bg(c(LIME)).text_color(c(GROUND)).font_weight(FontWeight::SEMIBOLD).hover(|s| s.bg(c(0xc4f03f))).child("Save").on_click(cx.listener(|this, _, _, cx| this.keep_label(cx))))
                .child(text_button("label-cancel", "Cancel").h(px(36.)).px_3().rounded(px(8.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(SELECTED))).child("Cancel").on_click(cx.listener(|this, _, _, cx| this.drop_label(cx)))))
    }
}
