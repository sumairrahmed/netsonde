//! Takes in scans that Nmap or Zenmap saved. Addresses alone do not say where a scan was made, so that is asked.
use crate::{theme::{*, px}, view::{Netsonde, View, text_button, thousands}};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::Target;
use netsonde_model::{now, since_label};
use netsonde_store::import::{self, Foreign};
use std::{collections::BTreeSet, path::PathBuf};

#[derive(Default)]
pub struct Import {
    zenmap: Option<PathBuf>,
    reading: bool,
    found: Vec<Foreign>,
    /// Scans in the files that could not be used.
    bad: usize,
    errors: Vec<String>,
    /// They were made on the network on show, and not in another place with the same addresses.
    here: bool,
}

fn plural(n: usize, one: &str, many: &str) -> String { format!("{} {}", thousands(n), if n == 1 { one } else { many }) }

/// A question in front of everything else.
pub fn dialog(id: &'static str) -> (Stateful<Div>, Div) {
    (div().id(id).absolute().inset_0().occlude().bg(c(FRAME).opacity(0.8)).flex().items_center().justify_center(),
        div().w(px(520.)).p_6().rounded(px(14.)).bg(c(SELECTED)).border_1().border_color(c(EDGE)).flex().flex_col())
}

impl Netsonde {
    pub fn open_import(&mut self, cx: &mut Context<Self>) {
        if self.store.is_none() { return }
        self.import = Some(Import { zenmap: import::zenmap(), ..Default::default() });
        if self.import.as_ref().is_some_and(|i| i.zenmap.is_none()) { self.choose_import(cx) }
        cx.notify();
    }

    fn choose_import(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions { files: true, directories: false, multiple: true, prompt: None });
        cx.spawn(async move |this, cx| {
            let paths = match answer.await { Ok(Ok(Some(p))) => p, _ => vec![] };
            let _ = this.update(cx, |this, cx| if paths.is_empty() { if this.import.as_ref().is_some_and(|i| i.zenmap.is_none()) { this.import = None; cx.notify() } } else { this.read_import(paths, cx) });
        }).detach();
    }

    fn read_import(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        let Some(i) = &mut self.import else { return };
        i.reading = true;
        cx.notify();
        let work = cx.background_executor().spawn(async move { paths.iter().map(|p| import::read(p)).collect::<Vec<_>>() });
        cx.spawn(async move |this, cx| {
            let all = work.await;
            let _ = this.update(cx, |this, cx| {
                let Some(mut i) = this.import.take() else { return };
                i.reading = false;
                for r in all { match r { Ok((f, bad)) => { i.found.extend(f); i.bad += bad } Err(e) => i.errors.push(e) } }
                i.here = i.found.iter().any(|f| this.fits_here(&f.target));
                this.import = Some(i);
                cx.notify();
            });
        }).detach();
    }

    /// Whether these addresses belong to the network on show, as far as addresses tell.
    fn fits_here(&self, t: &Target) -> bool {
        self.sites.get(&self.target.site()).and_then(|s| Target::parse(&s.net).ok()).is_some_and(|net| !t.is_public() && net.shared(t) == t.count())
    }

    fn finish_import(&mut self, cx: &mut Context<Self>) {
        let Some(mut i) = self.import.take() else { return };
        let site = self.target.site();
        for f in &mut i.found { let there = i.here && self.fits_here(&f.target); f.target = f.target.clone().at(if there { site } else { 0 }) }
        let Some(store) = &self.store else { return };
        match store.import(&i.found) {
            Err(e) => self.message = Some(format!("The scans could not be saved: {e}")),
            Ok(new) => {
                let old = i.found.len() - new;
                let nets: BTreeSet<String> = i.found.iter().map(|f| f.target.key()).collect();
                let only = if nets.len() == 1 { i.found.first().map(|f| f.target.clone()) } else { None };
                self.known = store.targets().unwrap_or_default();
                self.count_nets();
                self.scans.tidy = false;
                match only { Some(t) if t != self.target => self.choose(t, cx), _ => self.reload(cx) }
                self.show(View::Scans, cx);
                self.notice = Some(format!("{} imported{}{}", plural(new, "scan", "scans"), if nets.len() > 1 { format!(", for {}. Click the network at the top to open them", plural(nets.len(), "target", "targets")) } else { String::new() }, if old > 0 { format!(". {} there already", if old == 1 { "1 was".into() } else { format!("{old} were") }) } else { String::new() }));
            }
        }
        cx.notify();
    }

    pub fn import_dialog(&self, i: &Import, cx: &mut Context<Self>) -> impl IntoElement {
        let (back, panel) = dialog("import");
        let plain = |id: &'static str, name: &'static str| text_button(id, name).h(px(36.)).px_4().rounded(px(8.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(RAISED))).child(name);
        let main = |id: &'static str, name: &'static str| text_button(id, name).h(px(36.)).px_4().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD).bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f))).child(name);
        let cancel = plain("import-no", "Cancel").on_click(cx.listener(|this, _, _, cx| { this.import = None; cx.notify() }));
        let title = |t: String| div().text_size(px(20.)).line_height(px(28.)).font_weight(FontWeight::SEMIBOLD).child(t);
        let soft = |t: String| div().mt_2().text_color(c(SOFT)).child(t);
        let errors = i.errors.iter().take(4).map(|e| div().mt_2().text_color(c(HOT)).child(e.clone())).collect::<Vec<_>>();
        if i.reading { return back.child(panel.child(title("Reading the scans".into())).child(soft("Large files take a moment".into()))) }
        if i.found.is_empty() {
            let zenmap = i.zenmap.clone();
            return back.child(panel.child(title("Import scans".into())).child(soft("Scans that Nmap or Zenmap saved as XML are added to the history here and compared like your own. The files stay as they are.".into())).children(errors)
                .child(div().mt_6().flex().justify_end().gap_2().child(cancel).child(plain("import-files", "Choose files").on_click(cx.listener(|this, _, _, cx| this.choose_import(cx))))
                    .when_some(zenmap, |d, z| d.child(main("import-zenmap", "Zenmap's history").on_click(cx.listener(move |this, _, _, cx| this.read_import(vec![z.clone()], cx)))))))
        }
        let nets: BTreeSet<String> = i.found.iter().map(|f| f.target.to_string()).collect();
        let (first, last) = (i.found.iter().map(|f| f.scan.started).min().unwrap_or(0), i.found.iter().map(|f| f.scan.started).max().unwrap_or(0));
        let what = format!("{}{}", nets.iter().take(3).cloned().collect::<Vec<_>>().join(", "), if nets.len() > 3 { format!(" and {} more", nets.len() - 3) } else { String::new() });
        let when = if i.found.len() == 1 { format!("Made {}", since_label(first, now())) } else { format!("Made from {} to {}", since_label(first, now()), since_label(last, now())) };
        let fit = i.found.iter().any(|f| self.fits_here(&f.target));
        let choice = |id: &'static str, on: bool, name: String, about: &'static str, here: bool, cx: &mut Context<Self>| text_button(id, name.clone()).role(Role::RadioButton).aria_selected(on).px_3().py_2().gap_3().rounded(px(8.)).border_1().border_color(c(if on { EDGE } else { RAISED })).when(on, |d| d.bg(c(RAISED)))
            .child(div().size(px(16.)).flex_none().rounded_full().border_1().border_color(c(if on { LIME } else { OFF })).flex().items_center().justify_center().when(on, |d| d.child(div().size(px(8.)).rounded_full().bg(c(LIME)))))
            .child(div().flex_1().min_w_0().child(div().truncate().child(name)).child(div().text_size(px(13.)).line_height(px(18.)).text_color(c(SOFT)).child(about)))
            .on_click(cx.listener(move |this, _, _, cx| { if let Some(i) = &mut this.import { i.here = here } cx.notify() }));
        back.child(panel.child(title(format!("Import {}", plural(i.found.len(), "scan", "scans")))).child(soft(format!("{what}. {when}")))
            .when(i.bad > 0, |d| d.child(soft(format!("{} left out: not finished, or without an address", if i.bad == 1 { "1 more is".into() } else { format!("{} more are", i.bad) })))).children(errors)
            .when(fit, |d| d.child(div().mt_5().mb_2().font_weight(FontWeight::MEDIUM).child("Where were they made?")).child(div().flex().flex_col().gap_2()
                .child(choice("import-here", i.here, format!("On {}", self.site_name(self.target.site())), "They are compared with the scans of this network", true, cx))
                .child(choice("import-else", !i.here, "Somewhere else".into(), "Another network with the same addresses. They get an entry of their own", false, cx))))
            .child(div().mt_6().flex().justify_end().gap_2().child(cancel).child(main("import-yes", "Import").on_click(cx.listener(|this, _, _, cx| this.finish_import(cx))))))
    }
}
