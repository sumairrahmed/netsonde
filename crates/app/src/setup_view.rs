//! The window of the installer and the uninstaller. It has the look of the program because it is the program.
use crate::{icons::{Source, icon}, frame, theme::{self, *, px}, view::{checkbox, text_button}};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_setup::{Fail, For, Installed, Leftover, Package, Places, Task, VERSION, Wishes, open, running, with_rights};
use std::{cell::RefCell, path::PathBuf, rc::Rc};

const SIZE: (f32, f32) = (760., 480.);

enum Step { Ready, Busy, Done }

struct Setup {
    /// What is to be installed. Without it, this uninstalls.
    package: Option<Package>,
    places: Places,
    /// What is there before.
    old: Option<Installed>,
    dir: PathBuf,
    desktop: bool,
    forget: bool,
    nmap: bool,
    step: Step,
    /// Why it did not work the last time, or cannot work at all.
    message: Option<String>,
    hopeless: bool,
    broken: bool,
    reopen: bool,
    left: Rc<RefCell<Option<Leftover>>>,
}

/// Opens the window and stays until it is closed.
pub fn run(task: Task, wishes: Wishes) {
    gpui_kit::application().with_assets(Source).run(move |cx| {
        gpui_kit::init(cx);
        theme::apply(cx);
        // Whatever is left of the program that uninstalls itself goes once its window is closed.
        let left = Rc::new(RefCell::new(None::<Leftover>));
        // An update was downloaded only for this.
        if wishes.update { left.replace(Leftover::downloaded()); }
        let last = left.clone();
        cx.on_window_closed(move |cx, _| if cx.windows().is_empty() { if let Some(l) = last.take() { l.clean() } cx.quit() }).detach();
        let title = if matches!(task, Task::Uninstall) { "Uninstall Netsonde" } else { "Netsonde Setup" };
        let options = WindowOptions {
            titlebar: Some(TitlebarOptions { title: Some(title.into()), appears_transparent: true, ..Default::default() }),
            window_bounds: Some(WindowBounds::centered(None, size(px(SIZE.0), px(SIZE.1)), cx)),
            is_resizable: false,
            ..Default::default()
        };
        gpui_kit::open_window(options, cx, move |window, cx| {
            frame::hide_border(window);
            cx.new(|cx| {
                let mut this = Setup::new(task, &wishes, left);
                if wishes.update && this.package.is_some() && this.old.is_some() { this.update(wishes, window, cx) }
                this
            })
        }).detach_and_log_err(cx);
    });
}

impl Setup {
    fn new(task: Task, wishes: &Wishes, left: Rc<RefCell<Option<Leftover>>>) -> Self {
        let mut message = None;
        let of = |who| Places::of(who).map_err(|e| e.to_string());
        let (me, everyone) = (of(For::Me), of(For::Everyone));
        let there = |p: &Result<Places, String>| p.as_ref().ok().and_then(Places::installed);
        // The one that is there is updated where it is, whoever it is for.
        let who = if there(&me).is_some() && !wishes.all { For::Me } else if there(&everyone).is_some() || wishes.all { For::Everyone } else { For::Me };
        let places = match if who == For::Me { me } else { everyone } { Ok(p) => Some(p), Err(e) => { message = Some(e); None } };
        let old = places.as_ref().and_then(Places::installed);
        let broken = matches!(task, Task::Broken);
        let (package, uninstall) = match task { Task::Install(p) => (Some(p), false), Task::Uninstall => (None, true), Task::Broken => { message = Some("This installer is not complete. Download it again".into()); (None, false) } };
        if uninstall && old.is_none() && message.is_none() { message = Some("Netsonde is not installed on this PC, or was uninstalled already".into()) }
        let places = places.unwrap_or_default();
        Self { dir: old.as_ref().map_or(places.program.clone(), |o| o.dir.clone()), desktop: places.on_desktop(), hopeless: message.is_some(), package, places, old, forget: false, nmap: netsonde_engine::find_nmap().is_some(), step: Step::Ready, message, left, broken, reopen: false }
    }

    /// Asked for in Netsonde already: waits until that is closed, updates it and opens it again.
    fn update(&mut self, wishes: Wishes, window: &mut Window, cx: &mut Context<Self>) {
        self.step = Step::Busy;
        let closed = cx.background_executor().spawn(async move { wishes.wait() });
        cx.spawn_in(window, async move |this, cx| {
            closed.await;
            let _ = this.update(cx, |this, cx| { this.step = Step::Ready; this.reopen = true; this.go(cx) });
            loop {
                cx.background_executor().timer(std::time::Duration::from_millis(100)).await;
                let over = this.update_in(cx, |this, window, cx| { if matches!(this.step, Step::Done) && this.reopen { this.reopen = false; this.start(window, cx) } !matches!(this.step, Step::Busy) });
                if over.unwrap_or(true) { return }
            }
        }).detach();
    }

    fn choose(&mut self, who: For, cx: &mut Context<Self>) {
        match Places::of(who) {
            Ok(p) => { self.dir = p.program.clone(); self.places = p; self.message = None }
            Err(e) => self.message = Some(e.to_string()),
        }
        cx.notify();
    }

    fn change_folder(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions { files: false, directories: true, multiple: false, prompt: None });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = answer.await else { return };
            let _ = this.update(cx, |this, cx| if let Some(p) = paths.into_iter().next() {
                // Never loose among other files.
                this.dir = if p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("Netsonde")) { p } else { p.join("Netsonde") };
                this.message = None;
                cx.notify();
            });
        }).detach();
    }

    fn go(&mut self, cx: &mut Context<Self>) {
        if self.hopeless || !matches!(self.step, Step::Ready) { return }
        (self.step, self.message) = (Step::Busy, None);
        cx.notify();
        let (package, places, dir, desktop, forget) = (self.package.clone(), self.places.clone(), self.dir.clone(), self.desktop, self.forget);
        let work = cx.background_executor().spawn(async move {
            let me = std::process::id();
            let left = match package {
                Some(_) if places.asks() => {
                    if running(&dir.join("netsonde.exe"), &[me]) { return Err(Fail::Open) }
                    with_rights(false, desktop)?;
                    None
                }
                Some(p) => { places.install(&p, &dir, desktop)?; None }
                None if places.asks() => {
                    if running(&dir.join("netsonde.exe"), &[me]) { return Err(Fail::Open) }
                    with_rights(true, false)?;
                    None
                }
                None => Some(places.uninstall(&[me])?),
            };
            // The program is gone by now, so this must not look as if it were not.
            let history = if forget { places.forget().err().map(|e| e.to_string()) } else { None };
            Ok((left, history))
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok((left, history)) => { if left.is_some() { this.left.replace(left); } this.message = history; this.nmap = netsonde_engine::find_nmap().is_some(); this.step = Step::Done }
                    Err(e) => { this.message = Some(e.to_string()); this.step = Step::Ready }
                }
                cx.notify();
            });
        }).detach();
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match open(&self.dir) { Ok(()) => window.remove_window(), Err(e) => { self.message = Some(format!("Netsonde could not be started: {e}")); cx.notify() } }
    }

    fn heading(&self) -> (&'static str, String) {
        let old = self.old.as_ref();
        match (&self.package, &self.step) {
            (None, _) if self.hopeless && !self.broken => ("Nothing to do", String::new()),
            (_, _) if self.hopeless => ("Netsonde cannot be installed", String::new()),
            (Some(_), Step::Done) => (if old.is_some() { "Netsonde is up to date" } else { "Netsonde is installed" }, "You find it in the Start menu".into()),
            (Some(_), _) => match old {
                None => ("Install Netsonde", "See which devices are on your network, and what changed".into()),
                Some(o) if o.version == VERSION => ("Install Netsonde again", format!("Version {VERSION} is installed already. Your scan history stays")),
                Some(o) => ("Update Netsonde", format!("From version {} to {VERSION}. Your scan history stays", o.version)),
            },
            (None, Step::Done) => ("Netsonde is uninstalled", match (self.forget, &self.message) { (true, None) => "Your scan history was deleted too".into(), (true, _) => String::new(), _ => format!("Your scan history is still in {}", self.places.history().display()) }),
            (None, _) => ("Uninstall Netsonde", "Nmap and the reports you saved stay on this PC".into()),
        }
    }

    fn options(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mb = self.package.as_ref().map_or(0, |p| p.size().div_ceil(1 << 20));
        let choice = |id: &'static str, who: For, name: &'static str, about: &'static str, cx: &mut Context<Self>| {
            let on = self.places.who == who;
            text_button(id, format!("{name}. {about}")).role(Role::RadioButton).aria_selected(on).h(px(56.)).px_3().gap_3().rounded(px(8.)).border_1().border_color(c(if on { EDGE } else { LINE })).when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL))))
                .child(div().size(px(16.)).flex_none().rounded_full().border_1().border_color(c(if on { LIME } else { OFF })).flex().items_center().justify_center().when(on, |d| d.child(div().size(px(8.)).rounded_full().bg(c(LIME)))))
                .child(div().flex_1().min_w_0().child(div().font_weight(FontWeight::MEDIUM).child(name)).child(div().text_size(px(13.)).text_color(c(SOFT)).child(about)))
                .on_click(cx.listener(move |this, _, _, cx| this.choose(who, cx)))
        };
        let fresh = self.old.is_none();
        div().mt_5().flex().flex_col().gap_2()
            .when(fresh, |d| d.child(choice("me", For::Me, "Only for me", "Needs no administrator rights", cx)).child(choice("everyone", For::Everyone, "For everyone on this PC", "Windows asks for administrator rights", cx)))
            .child(div().when(fresh, |d| d.mt_3()).h(px(32.)).flex().items_center().gap_3().child(icon("folder", 18., SOFT))
                .child(div().id("folder").flex_1().min_w_0().truncate().text_color(c(SOFT)).tooltip(crate::view::tip(self.dir.display().to_string())).child(self.dir.display().to_string()))
                .when(fresh && self.places.who == For::Me, |d| d.child(text_button("change", "Change the folder").flex_none().h(px(28.)).px_3().rounded(px(6.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(PANEL))).child("Change").on_click(cx.listener(|this, _, _, cx| this.change_folder(cx)))))
                .when(!fresh || self.places.who == For::Everyone, |d| d.child(div().flex_none().text_color(c(DIM)).child(format!("{mb} MB")))))
            .child(checkbox("desktop", "Put an icon on the desktop", self.desktop).h(px(32.)).gap_3().child("Put an icon on the desktop").on_click(cx.listener(|this, _, _, cx| { this.desktop = !this.desktop; cx.notify() })))
    }

    fn body(&self, cx: &mut Context<Self>) -> AnyElement {
        if self.hopeless { return div().into_any_element() }
        match (&self.package, &self.step) {
            (Some(_), Step::Done) if !self.nmap => div().mt_5().p_4().rounded(px(8.)).bg(c(PANEL)).flex().flex_col().gap_3()
                .child(div().font_weight(FontWeight::MEDIUM).child("One more thing: Nmap"))
                .child(div().text_color(c(SOFT)).child("Netsonde uses Nmap to scan, and it was not found on this PC. It is free. Keep Npcap ticked in its installer to be able to recognise operating systems."))
                .child(div().flex().child(text_button("nmap", "Open nmap.org in the browser").h(px(32.)).px_3().gap_2().rounded(px(8.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(SELECTED))).child(icon("globe", 16., SOFT)).child("Open nmap.org").on_click(cx.listener(|_, _, _, cx| cx.open_url("https://nmap.org/download.html"))))).into_any_element(),
            (_, Step::Done) => div().into_any_element(),
            (Some(_), _) => self.options(cx).into_any_element(),
            (None, _) => div().mt_5().flex().flex_col().gap_2()
                .child(div().h(px(32.)).flex().items_center().gap_3().child(icon("folder", 18., SOFT)).child(div().flex_1().min_w_0().truncate().text_color(c(SOFT)).child(self.dir.display().to_string())))
                .child(checkbox("forget", "Delete my scan history, names, notes and settings too", self.forget).h(px(32.)).gap_3().child("Delete my scan history, names, notes and settings too").on_click(cx.listener(|this, _, _, cx| { this.forget = !this.forget; cx.notify() })))
                .when(self.forget, |d| d.child(div().pl(px(28.)).text_color(c(HOT)).child("This cannot be undone"))).into_any_element(),
        }
    }

    fn footer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (busy, done) = (matches!(self.step, Step::Busy), matches!(self.step, Step::Done));
        let asks = !done && !self.hopeless && self.places.asks();
        let close = done || self.hopeless;
        let go = match (&self.package, &self.step, &self.old) {
            _ if self.hopeless => None,
            (Some(_), Step::Done, _) => Some("Start Netsonde"),
            (None, Step::Done, _) => None,
            (Some(_), Step::Busy, _) => Some(if self.old.is_some() { "Updating" } else { "Installing" }),
            (None, Step::Busy, _) => Some("Uninstalling"),
            (Some(_), _, Some(o)) if o.version != VERSION => Some("Update"),
            (Some(_), ..) => Some("Install"),
            (None, ..) => Some("Uninstall"),
        };
        div().h(px(68.)).flex_none().flex().items_center().gap_3()
            .child(div().id("message").role(Role::Status).flex_1().min_w_0().text_color(c(HOT)).children(self.message.clone()))
            .when(!busy, |d| d.child(text_button("leave", if close { "Close" } else { "Cancel" }).flex_none().h(px(36.)).px_4().rounded(px(8.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(PANEL))).child(if close { "Close" } else { "Cancel" }).on_click(|_, window, _| window.remove_window())))
            .children(go.map(|name| text_button("go", name).flex_none().h(px(36.)).px_4().gap_2().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD)
                .when(busy, |d| d.bg(c(RAISED)).text_color(c(DIM)).cursor_default()).when(!busy, |d| d.bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f))))
                .when(asks && !busy, |d| d.child(icon("shield", 16., GROUND))).child(name)
                .on_click(cx.listener(move |this, _, window, cx| if done { this.start(window, cx) } else { this.go(cx) }))))
    }
}

impl Render for Setup {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (title, about) = self.heading();
        div().size_full().flex().bg(c(GROUND)).text_color(c(TEXT)).font_family(FONT).text_size(px(14.)).line_height(px(20.))
            .child(div().id("side").window_control_area(WindowControlArea::Drag).w(px(240.)).h_full().flex_none().bg(c(FRAME)).border_r_1().border_color(c(LINE)).flex().flex_col().items_center().justify_center()
                .child(img("brand/icon-256.png").size(px(112.)))
                .child(div().mt_5().font_family(DISPLAY).text_size(px(24.)).line_height(px(32.)).font_weight(FontWeight::SEMIBOLD).child("Netsonde"))
                .child(div().mt_1().text_color(c(DIM)).child(VERSION)))
            .child(div().flex_1().min_w_0().h_full().flex().flex_col()
                .child(div().h(px(48.)).flex_none().flex().child(div().id("bar").window_control_area(WindowControlArea::Drag).h_full().flex_1()).child(frame::small_controls(window)))
                .child(div().flex_1().min_h_0().px_8().flex().flex_col()
                    .child(div().font_family(DISPLAY).text_size(px(24.)).line_height(px(32.)).font_weight(FontWeight::SEMIBOLD).child(title))
                    .child(div().mt_1().text_color(c(SOFT)).child(about))
                    .child(self.body(cx)).child(div().flex_1()).child(self.footer(cx))))
    }
}
