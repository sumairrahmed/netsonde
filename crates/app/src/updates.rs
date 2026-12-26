//! Tells when there is a newer Netsonde, and installs it if the person wants that.
use crate::{icons::icon, theme::{*, px}, view::{Netsonde, text_button, tip}};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_setup::{For, Places, VERSION, update::{self, Release}};
use std::{sync::{Arc, OnceLock, atomic::{AtomicBool, AtomicU64, Ordering}}, time::Duration};

const DAY: Duration = Duration::from_secs(86400);

pub struct Getting { done: Arc<AtomicU64>, all: Arc<AtomicU64>, stop: Arc<AtomicBool> }

#[derive(Default)]
pub struct Updates {
    looking: bool,
    /// Whether it was asked at least once since the window opened.
    looked: bool,
    found: Option<Release>,
    getting: Option<Getting>,
    error: Option<String>,
}

/// Who this copy was installed for. A portable one, or one that was only unpacked, is replaced by hand.
fn installed() -> Option<For> {
    static WHO: OnceLock<Option<For>> = OnceLock::new();
    *WHO.get_or_init(|| {
        let here = std::env::current_exe().ok()?.parent()?.canonicalize().ok()?;
        [For::Me, For::Everyone].into_iter().find(|&w| Places::of(w).ok().and_then(|p| p.installed()).and_then(|i| i.dir.canonicalize().ok()).is_some_and(|d| d == here))
    })
}

impl Netsonde {
    /// Looks shortly after the start, and once a day while the window stays open.
    pub fn watch_updates(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let mut wait = Duration::from_secs(3);
            loop {
                cx.background_executor().timer(wait).await;
                if this.update(cx, |this, cx| if this.settings.updates { this.look_for_update(false, cx) }).is_err() { return }
                wait = DAY;
            }
        }).detach();
    }

    /// `asked` says that the person wants to know, also why it did not work.
    pub fn look_for_update(&mut self, asked: bool, cx: &mut Context<Self>) {
        if self.sample || self.updates.looking || self.updates.getting.is_some() { return }
        self.updates.looking = true;
        self.updates.error = None;
        cx.notify();
        let work = cx.background_executor().spawn(async { update::look() });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |this, cx| {
                let u = &mut this.updates;
                u.looking = false;
                match result { Ok(found) => { u.found = found; u.looked = true; if let Some(r) = &this.updates.found { this.tell_update(&r.version, cx) } } Err(e) => if asked { this.updates.error = Some(e) } }
                cx.notify();
            });
        }).detach();
    }

    fn get_update(&mut self, who: For, cx: &mut Context<Self>) {
        let Some(release) = self.updates.found.clone().filter(|_| self.updates.getting.is_none() && !self.busy()) else { return };
        let (done, all, stop) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
        self.updates.getting = Some(Getting { done: done.clone(), all: all.clone(), stop: stop.clone() });
        self.updates.error = None;
        cx.notify();
        let work = cx.background_executor().spawn(async move { update::fetch(&release, &done, &all, &stop) });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |this, cx| {
                let stopped = this.updates.getting.take().is_some_and(|g| g.stop.load(Ordering::Relaxed));
                match result {
                    // A scan started meanwhile would be lost.
                    Ok(_) if this.busy() => this.updates.error = Some("A scan is running. Update again once it is finished".into()),
                    Ok(setup) if !stopped => match update::hand_over(&setup, who) { Ok(()) => cx.quit(), Err(e) => this.updates.error = Some(e) },
                    Err(e) if !stopped => this.updates.error = Some(e),
                    _ => {}
                }
                cx.notify();
            });
        }).detach();
        // Moves the progress along.
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_millis(150)).await;
            if !this.update(cx, |this, cx| { cx.notify(); this.updates.getting.is_some() }).unwrap_or(false) { return }
        }).detach();
    }

    pub fn update_there(&self) -> bool { self.updates.found.is_some() }

    /// For the list of topics: what it is, and how it stands.
    pub fn update_state(&self) -> (String, String, bool) {
        let u = &self.updates;
        let more = match &u.found {
            Some(r) => format!("{} is available", r.version),
            None if u.looking => "Looking".into(),
            None if u.looked => "Up to date".into(),
            None if !self.settings.updates => "Not looked for".into(),
            None => String::new(),
        };
        (format!("Version {VERSION}"), more, false)
    }

    pub fn update_settings(&self, tick: AnyElement, cx: &mut Context<Self>) -> Div {
        let u = &self.updates;
        let plain = |id: &'static str, name: &'static str| text_button(id, name).flex_none().h(px(36.)).px_3().border_1().border_color(c(EDGE)).rounded(px(8.)).hover(|s| s.bg(c(SELECTED))).child(name);
        let busy = self.busy();
        let card = u.found.as_ref().map(|r| {
            let page = r.page.clone();
            let news = plain("update-page", if installed().is_some() { "What is new" } else { "Open the download page" }).on_click(move |_, _, cx| cx.open_url(&page));
            let mb = |n: u64| format!("{:.1} MB", n as f64 / 1e6);
            let card = div().p_4().rounded(px(8.)).bg(c(SELECTED)).flex().flex_col().gap_3().child(div().text_size(px(16.)).font_weight(FontWeight::SEMIBOLD).child(format!("Netsonde {} is available", r.version)));
            match (&u.getting, installed()) {
                (Some(g), _) => {
                    let (done, all) = (g.done.load(Ordering::Relaxed), g.all.load(Ordering::Relaxed));
                    card.child(div().text_color(c(SOFT)).child(if all == 0 { "Downloading".to_string() } else { format!("Downloading, {} of {}", mb(done), mb(all)) }))
                        .child(div().w_full().h(px(4.)).bg(c(RAISED)).child(div().h_full().w(relative((done as f32 / all.max(1) as f32).min(1.))).bg(c(LIME))))
                        .child(div().flex().child(plain("update-stop", "Cancel").on_click(cx.listener(|this, _, _, cx| { if let Some(g) = &this.updates.getting { g.stop.store(true, Ordering::Relaxed) } cx.notify() }))))
                }
                (None, Some(who)) => card.child(div().text_color(c(SOFT)).child(if who == For::Everyone { "Netsonde closes, Windows asks for administrator rights, and the new version opens. Your scan history stays." } else { "Netsonde closes, and the new version opens. Your scan history stays." }))
                    .child(div().flex().gap_2().child(text_button("update-now", "Update now").flex_none().h(px(36.)).px_4().gap_2().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD)
                        .when(busy, |d| d.bg(c(RAISED)).text_color(c(DIM)).cursor_default().tooltip(tip("Wait for the running scan to finish"))).when(!busy, |d| d.bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f))))
                        .child(icon("download", 16., if busy { DIM } else { GROUND })).child("Update now").on_click(cx.listener(move |this, _, _, cx| this.get_update(who, cx)))).child(news)),
                (None, None) => card.child(div().text_color(c(SOFT)).child("This copy was not installed, so it cannot replace itself. Download the new one, and keep the folder “data” if there is one beside this copy.")).child(div().flex().child(news)),
            }
        });
        div().flex().flex_col().gap_5()
            .child(div().child(div().text_color(c(SOFT)).child("This version")).child(div().mt_1().text_size(px(16.)).font_weight(FontWeight::MEDIUM).child(VERSION)))
            .children(card)
            .when(u.getting.is_none(), |d| d.child(div().flex().items_center().gap_3()
                .child(plain("update-look", "Look now").when(self.sample || u.looking, |d| d.text_color(c(DIM)).cursor_default()).when(self.sample, |d| d.tooltip(tip("Not available with sample data"))).on_click(cx.listener(|this, _, _, cx| this.look_for_update(true, cx))))
                .children(match u { _ if u.looking => Some("Looking"), Updates { looked: true, found: None, error: None, .. } => Some("This is the newest one"), _ => None }.map(|t| div().text_color(c(SOFT)).child(t)))))
            .children(u.error.clone().map(|e| div().text_color(c(HOT)).child(e)))
            .child(tick)
    }
}
