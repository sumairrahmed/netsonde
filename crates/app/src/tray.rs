//! What happens when the window is closed, and what Netsonde tells while nobody looks at it.
use crate::{frame, jobs::Closing, scheduled::news, view::Netsonde};
use gpui_kit::*;
use netsonde_core::{Schedule, Target};
use netsonde_setup::{ICON, notify, tray::{self, Event, Tray}};
use netsonde_store::Store;
use std::path::{Path, PathBuf};

/// What a click on a notification can be about, besides a plan.
pub const DONE: &str = "done";
pub const UPDATE: &str = "update";
pub const STAYS: &str = "open";

/// Links can come from anywhere, so all that is taken from one is a word that Netsonde itself puts into them.
pub fn known_word(link: &str) -> Option<String> {
    let word = link.trim_end_matches('/');
    (Schedule::is_uid(word) || [DONE, UPDATE, STAYS].contains(&word)).then(|| word.to_string())
}

#[derive(Default)]
pub struct Life {
    tray: Option<Tray>,
    main: isize,
    /// The network that the last notification was about.
    about: Option<Target>,
}

/// Shows a notification of Windows. `file` is that of the scan history; the picture goes beside it.
pub fn tell(file: &Path, title: &str, body: &str, word: &str) -> bool {
    let Ok(program) = std::env::current_exe() else { return false };
    let icon = file.with_file_name(ICON);
    if !icon.exists() { let _ = std::fs::write(&icon, include_bytes!("../assets/brand/icon-128.png")); }
    notify::show(&program, &icon, title, body, word).is_ok()
}

impl Netsonde {
    /// Puts the icon beside the clock and listens to it. `which` is what this Netsonde goes by, see `tray::start`.
    pub fn start_tray(&mut self, which: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(main) = frame::handle(window) else { return };
        let (send, events) = async_channel::unbounded();
        self.life.main = main;
        self.life.tray = Tray::start(which, main, self.settings.plain_icon, move |e| { let _ = send.try_send(e); });
        cx.on_app_quit(|this, _| { if let Some(t) = &this.life.tray { t.remove() } async {} }).detach();
        cx.spawn_in(window, async move |this, cx| {
            while let Ok(e) = events.recv().await { if this.update_in(cx, |this, window, cx| this.from_tray(e, window, cx)).is_err() { return } }
        }).detach();
    }

    fn from_tray(&mut self, e: Event, window: &mut Window, cx: &mut Context<Self>) {
        match e {
            Event::Opened => {}
            Event::Settings => self.open_settings(window, cx),
            Event::Quit if self.busy() => { self.jobs.closing = Closing::Asking; self.bring_window(); return cx.notify() }
            Event::Quit => return cx.quit(),
            Event::Again { word, program } => {
                if let Some(w) = known_word(&word) { self.open_link(&w, window, cx) }
                if !program.as_os_str().is_empty() && std::env::current_exe().is_ok_and(|me| me != program) {
                    self.notice = Some("Another copy of Netsonde was started, but only one can be open. Quit this one first to use the other".into());
                }
            }
        }
        notify::take_back(STAYS);
        cx.notify();
    }

    fn bring_window(&self) { if let Some(t) = &self.life.tray { t.open() } }

    /// Opens what a notification was about.
    pub fn open_link(&mut self, word: &str, window: &mut Window, cx: &mut Context<Self>) {
        match word {
            UPDATE => self.open_updates(window, cx),
            DONE => if let Some(t) = self.life.about.clone() { self.choose(t, cx); self.show(self.last_device_view, cx) },
            STAYS => {}
            uid => self.open_plan(uid, cx),
        }
    }

    /// Whether the window may close now, which ends Netsonde. Otherwise it is hidden, or asks about running scans.
    pub fn may_close(&mut self, cx: &mut Context<Self>) -> bool {
        // Without an icon there would be no way back.
        if self.settings.stay && self.life.tray.as_ref().is_some_and(Tray::there) {
            if self.jobs.closing == Closing::Asking { self.jobs.closing = Closing::No }
            tray::hide(self.life.main);
            if self.settings.tell_stays {
                let body = if self.busy() { "The scan goes on. Click the icon beside the clock to see it." } else { "Click the icon beside the clock to open it. Settings has a choice to quit instead." };
                self.tell_later("Netsonde is still running".into(), body.into(), STAYS, cx);
            }
            cx.notify();
            return false
        }
        if !self.busy() { return true }
        self.jobs.closing = Closing::Asking;
        cx.notify();
        false
    }

    /// Puts the window out of the way until the scans are done.
    pub fn step_aside(&self, window: &Window) {
        if self.settings.stay && self.life.tray.as_ref().is_some_and(Tray::there) { tray::hide(self.life.main) } else { window.minimize_window() }
    }

    /// Brings the icon up to date: its colour, and what it says under the pointer.
    pub fn refresh_tray(&self) {
        let Some(t) = &self.life.tray else { return };
        let tip = match &self.jobs.running[..] {
            [] => "Netsonde".into(),
            [r] => format!("Netsonde\n{} {}, {:.0}%", if r.job.is_some() { "Checking" } else { "Scanning" }, self.name_of(&r.plan.target), r.percent),
            all => format!("Netsonde\n{} scans are running", all.len()),
        };
        t.look(self.settings.plain_icon, tip);
    }

    /// Nobody needs a notification about what is in front of them.
    fn unseen(&self) -> bool { !self.sample && self.life.main != 0 && self.jobs.closing != Closing::WhenDone && !tray::in_front(self.life.main) }

    fn file(&self) -> Option<PathBuf> { self.store.as_ref().and_then(|s| s.path()) }

    fn tell_later(&self, title: String, body: String, word: &'static str, cx: &mut Context<Self>) {
        let Some(file) = self.file().filter(|_| !self.sample) else { return };
        cx.background_executor().spawn(async move { tell(&file, &title, &body, word); }).detach();
    }

    /// Says that a scan was saved, and what it found out.
    pub fn tell_done(&mut self, target: &Target, cx: &mut Context<Self>) {
        let Some(file) = self.file().filter(|_| self.settings.tell_scans && self.unseen()) else { return };
        self.life.about = Some(target.clone());
        let (target, settings, name) = (target.clone(), self.settings.clone(), self.name_of(target));
        cx.background_executor().spawn(async move {
            let Some((line, more)) = Store::open(&file).ok().and_then(|s| news(&s, &target, &settings).ok()) else { return };
            tell(&file, &format!("{name}: {line}"), &more.unwrap_or("The scan is finished".into()), DONE);
        }).detach();
    }

    /// Says that a scan ended in another way than it should, or that scripts are through.
    pub fn tell_end(&mut self, target: &Target, title: String, body: String, cx: &mut Context<Self>) {
        if !self.settings.tell_scans || !self.unseen() { return }
        self.life.about = Some(target.clone());
        self.tell_later(title, body, DONE, cx);
    }

    /// Says once that there is a new version.
    pub fn tell_update(&self, version: &str, cx: &mut Context<Self>) {
        const TOLD: &str = "told_version";
        let Some(store) = self.store.as_ref().filter(|_| self.settings.tell_updates && self.unseen()) else { return };
        if store.settings().is_ok_and(|s| s.get(TOLD).is_some_and(|v| v == version)) || store.set_setting(TOLD, Some(version)).is_err() { return }
        self.tell_later(format!("Netsonde {version} is available"), "Click to see what is new and to update".into(), UPDATE, cx);
    }
}

#[cfg(test)]
mod tests {
    #[test] fn only_words_of_netsonde_are_taken_from_links() {
        use super::known_word;
        assert_eq!(["0123456789abcdef/", "done", "update/", "open"].map(|w| known_word(w).is_some()), [true; 4]);
        assert_eq!(["", "--view=new", "done now", "0123456789ABCDEF", "..\\x"].map(known_word), [const { None::<String> }; 5]);
    }
}
