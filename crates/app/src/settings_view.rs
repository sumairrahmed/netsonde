//! The Settings screen: a line for each topic with what it is set to, and its settings in the panel beside it.
//! A choice counts at once, so there is nothing to save.
use crate::{icons::icon, picker::addresses, scans_view::LISTED, theme::{self, *, px}, view::{Netsonde, View, checkbox, text_button, thousands, tip}};
use gpui_kit::component::{Theme, button::Button, input::{Input, InputEvent, InputState}, menu::{DropdownMenu as _, PopupMenuItem}, scroll::ScrollableElement as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::{COMPARED, Expected, Profile, Scan, Target, Timeline};
use netsonde_engine::{Driver, about_nmap};
use netsonde_model::{Keep, Settings, report::Format, sample};
use netsonde_store::Store;
use std::{path::{Path, PathBuf}, time::Duration};

const NAME_MAX: usize = 40;
/// A larger file is not packed after a deletion: that would take long, and new scans fill the space anyway.
const PACKED: u64 = 200 << 20;
/// The smallest window, which larger text must still fit in.
const SMALLEST: (f32, f32) = (1080., 640.);
const LICENCES: &str = include_str!("../assets/licences.txt");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Topic { Nmap, Scanning, Changes, Networks, Reports, Display, Tray, Updates, About }

impl Topic {
    const ALL: [Topic; 9] = [Topic::Nmap, Topic::Scanning, Topic::Changes, Topic::Networks, Topic::Reports, Topic::Display, Topic::Tray, Topic::Updates, Topic::About];
    /// Icon, name, and what it is about.
    fn words(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Topic::Nmap => ("radar", "Nmap", "The program that does the scanning"),
            Topic::Scanning => ("scan-search", "Scanning", "What a scan does unless you choose otherwise"),
            Topic::Changes => ("history", "Changes", "What is worth telling you about"),
            Topic::Networks => ("network", "Networks and history", "Names, and how long scans are kept"),
            Topic::Reports => ("file-text", "Reports", "Where they are saved, and what is in them"),
            Topic::Display => ("monitor", "Display", "Text size and clock"),
            Topic::Tray => ("bell", "Closing and notifications", "The icon beside the clock, and what you hear about"),
            Topic::Updates => ("download", "Updates", "New versions of Netsonde"),
            Topic::About => ("shield", "About and privacy", "Licences and what leaves this PC"),
        }
    }
}

struct Net { target: Target, scans: usize, input: Entity<InputState>, _typed: Subscription }

pub struct Prefs {
    at: Topic,
    out: Entity<InputState>,
    out_error: Option<String>,
    ports: Entity<InputState>,
    ports_error: Option<String>,
    nets: Vec<Net>,
    /// Asking whether to delete the history of this one.
    asking: Option<Target>,
    /// Bytes that the history takes up.
    size: u64,
    /// The nmap in use, with its version and driver. None while it is being asked.
    nmap: Option<(PathBuf, Result<(String, Driver), String>)>,
    /// Why the folder that was chosen last is not used.
    nmap_error: Option<String>,
    licences: bool,
    licence_scroll: UniformListScrollHandle,
    /// The rule that marks on missing devices were last put in order for.
    gone: usize,
    working: bool,
    request: usize,
    _typed: [Subscription; 2],
}

impl Prefs {
    pub fn new(s: &Settings, window: &mut Window, cx: &mut Context<Netsonde>) -> Self {
        let mut input = |hint: &'static str, value: String| cx.new(|cx| { let mut i = InputState::new(window, cx).placeholder(hint); i.set_value(value, window, cx); i });
        let (out, ports) = (input("Addresses or ranges", s.out.as_ref().map(|t| t.to_string()).unwrap_or_default()), input("Such as 49152-65535", s.ports.replace(',', ", ")));
        let _typed = [
            cx.subscribe(&out, |this, input, e: &InputEvent, cx| if matches!(e, InputEvent::Change) {
                let text = input.read(cx).value();
                let read = if text.trim_matches([' ', ',', '\t']).is_empty() { Ok(None) } else { Target::parse(&text).map(Some) };
                match read { Ok(t) => { this.prefs.out_error = None; this.set(cx, |s| s.out = t) } Err(e) => { this.prefs.out_error = Some(e); cx.notify() } }
            }),
            cx.subscribe(&ports, |this, input, e: &InputEvent, cx| if matches!(e, InputEvent::Change) {
                match Settings::read_ports(&input.read(cx).value()) { Ok(p) => { this.prefs.ports_error = None; this.set(cx, |s| s.ports = p) } Err(e) => { this.prefs.ports_error = Some(e); cx.notify() } }
            }),
        ];
        Self { at: Topic::Nmap, out, out_error: None, ports, ports_error: None, nets: vec![], asking: None, size: 0, nmap: None, nmap_error: None, licences: false, licence_scroll: UniformListScrollHandle::new(), gone: s.gone, working: false, request: 0, _typed }
    }
}

/// When a version came out, as far as this program knows, and whether it is an old one by now.
fn age(version: &str) -> (Option<u16>, bool) {
    const YEARS: [(u32, u16); 8] = [(70, 2018), (80, 2019), (91, 2020), (92, 2021), (93, 2022), (94, 2023), (95, 2024), (97, 2025)];
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    let (Ok(major), Ok(minor)) = (major.parse::<u32>(), minor.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>()) else { return (None, false) };
    (YEARS.iter().find(|y| major == 7 && y.0 == minor).map(|y| y.1), (major, minor) < (7, 94))
}

fn plural(n: usize, one: &str, many: &str) -> String { format!("{} {}", thousands(n), if n == 1 { one } else { many }) }

fn bytes(n: u64) -> String { match n { 0..1_000_000 => "less than 1 MB".into(), ..1_000_000_000 => format!("{} MB", n / 1_000_000), _ => format!("{:.1} GB", n as f64 / 1e9) } }

fn label(name: &'static str) -> Div { div().mb(px(6.)).text_color(c(SOFT)).child(name) }
fn note(text: impl Into<SharedString>) -> Div { div().mt(px(6.)).text_color(c(SOFT)).child(text.into()) }
fn button(id: impl Into<ElementId>, name: impl Into<SharedString>) -> Stateful<Div> {
    let name = name.into();
    text_button(id, name.clone()).flex_none().h(px(36.)).px_3().whitespace_nowrap().border_1().border_color(c(EDGE)).rounded(px(8.)).hover(|s| s.bg(c(SELECTED))).child(name)
}
/// A place on this PC. Too long a one is cut, and shown in full under the pointer.
fn place(id: &'static str, text: String) -> Stateful<Div> {
    div().id(id).flex_1().min_w_0().h(px(36.)).px_3().flex().items_center().border_1().border_color(c(EDGE)).rounded(px(8.)).tooltip(tip(text.clone())).child(div().min_w_0().truncate().child(text))
}

/// Puts marks on missing devices where the rule now finds them, on every network. Those of the latest scans, as many as are ever read.
fn move_marks(path: &Path, rules: &netsonde_core::Rules) -> Result<(), String> {
    let store = Store::open(path).map_err(|e| e.to_string())?;
    for (target, _) in store.targets().map_err(|e| e.to_string())? {
        let (mut ids, mut marks, mut scans): (Vec<i64>, Vec<Expected>, Vec<Scan>) = Default::default();
        for r in store.recent(&target, None, (LISTED + COMPARED) as u32).map_err(|e| e.to_string())? { marks.push(store.expected(r.id).map_err(|e| e.to_string())?); ids.push(r.id); scans.push(r.scan) }
        let moves: Vec<_> = Timeline::with(&scans, rules).moved_marks(&marks).into_iter().map(|(from, a, to)| (ids[from], a, ids[to])).collect();
        if !moves.is_empty() { store.move_gone(&moves).map_err(|e| e.to_string())? }
    }
    Ok(())
}

impl Netsonde {
    pub fn on_settings(&self) -> bool { self.view == View::Settings }

    pub fn open_updates(&mut self, window: &mut Window, cx: &mut Context<Self>) { self.prefs.at = Topic::Updates; self.open_settings(window, cx) }

    pub fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.read_nets(window, cx);
        self.ask_nmap(cx);
        self.show(View::Settings, cx);
    }

    /// Changes something and keeps it. If it cannot be kept, nothing changes, so that the screen never says otherwise.
    fn set(&mut self, cx: &mut Context<Self>, f: impl FnOnce(&mut Settings)) {
        let mut new = self.settings.clone();
        f(&mut new);
        if let Some(store) = &self.store {
            for (name, value) in new.changes(&self.settings) {
                if let Err(e) = store.set_setting(name, value.as_deref()) { self.message = Some(format!("That could not be saved: {e}")); return cx.notify() }
            }
        }
        let old = std::mem::replace(&mut self.settings, new);
        let s = &self.settings;
        if s.kind != old.kind { self.profile = s.scan_type(&self.types) } else if s.speed != old.speed && let Some(p) = Profile::named(&self.profile.name) { self.profile = p.at(s.speed) }
        if s.out != old.out { self.exclude = s.left_out(&self.target, self.left_here.clone()) }
        if s.sheet != old.sheet { self.reports.sheet(s.sheet) }
        netsonde_model::use_24_hours(s.clock24);
        let nmap = s.nmap != old.nmap;
        self.refresh_tray();
        if s.rules() != old.rules() || s.keep != old.keep { self.compare_again(cx) }
        if nmap { self.forget_scripts(); self.ask_nmap(cx); if let Some(n) = self.nmap() { netsonde_engine::load_vendors(&n) } self.compare_again(cx) }
        cx.notify();
    }

    /// Works out all changes anew, once nothing was typed or chosen for a moment.
    fn compare_again(&mut self, cx: &mut Context<Self>) {
        self.prefs.request += 1;
        let request = self.prefs.request;
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(400)).await;
            let _ = this.update(cx, |this, cx| if this.prefs.request == request { this.settle(cx) });
        }).detach();
    }

    fn settle(&mut self, cx: &mut Context<Self>) {
        // The one at work looks again when it is done.
        if self.prefs.working { return }
        if self.sample {
            (self.net, self.scans.list) = (sample::with_rules(self.net.rows.len(), &self.settings.rules()), vec![]);
            self.name_devices();
            self.after_load(cx);
            return self.load_scans(cx);
        }
        let rules = self.settings.rules();
        let path = self.store.as_ref().and_then(|s| s.path()).filter(|_| self.prefs.gone != rules.gone_after);
        let Some(path) = path else { return self.reload(cx) };
        self.prefs.working = true;
        self.prefs.gone = rules.gone_after;
        let work = cx.background_executor().spawn(async move { move_marks(&path, &rules) });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |this, cx| {
                this.prefs.working = false;
                if let Err(e) = result { this.message = Some(format!("What you reviewed before could not all be carried over: {e}")) }
                this.settle(cx);
            });
        }).detach();
    }

    /// Larger text needs room, so it grows no further than the window allows.
    pub fn fit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (view, wanted) = (window.viewport_size(), self.settings.size as f32 / 100.);
        let room = (f32::from(view.width) / SMALLEST.0).min(f32::from(view.height) / SMALLEST.1).max(1.);
        if theme::set_scale(wanted.min(room)) {
            window.set_rem_size(px(16.));
            // Menus and hints are drawn by the kit, which takes its size from here.
            cx.defer(|cx| Theme::update(cx, |t| t.font_size = px(16.)));
        }
    }

    /// Asks nmap about itself, away from the window's thread.
    pub fn ask_nmap(&mut self, cx: &mut Context<Self>) {
        let Some(nmap) = self.nmap() else { self.prefs.nmap = None; return };
        let work = cx.background_executor().spawn(async move { let about = about_nmap(&nmap); (nmap, about) });
        cx.spawn(async move |this, cx| {
            let found = work.await;
            let _ = this.update(cx, |this, cx| if this.nmap().as_ref() == Some(&found.0) { this.prefs.nmap = Some(found); cx.notify() });
        }).detach();
    }

    fn choose_folder(&mut self, cx: &mut Context<Self>, then: impl FnOnce(&mut Self, PathBuf, &mut Context<Self>) + 'static) {
        let answer = cx.prompt_for_paths(PathPromptOptions { files: false, directories: true, multiple: false, prompt: None });
        cx.spawn(async move |this, cx| {
            let result = answer.await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(Ok(Some(paths))) => if let Some(p) = paths.into_iter().next() { then(this, p, cx) },
                Ok(Err(e)) => { this.message = Some(format!("The folder could not be chosen: {e}")); cx.notify() }
                _ => {}
            });
        }).detach();
    }

    /// Uses the nmap in this folder, if it says that it is one.
    fn choose_nmap(&mut self, folder: PathBuf, cx: &mut Context<Self>) {
        let file = folder.join("nmap.exe");
        self.prefs.nmap_error = None;
        if !file.is_file() { self.prefs.nmap_error = Some("There is no nmap.exe in the folder you chose".into()); return cx.notify() }
        let work = cx.background_executor().spawn(async move { about_nmap(&file).map(|_| file) });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |this, cx| match result { Ok(file) => this.set(cx, |s| s.nmap = Some(file)), Err(e) => { this.prefs.nmap_error = Some(e); cx.notify() } });
        }).detach();
    }

    /// Every network with scans or a name, and the one on show.
    fn read_nets(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.prefs.asking = None;
        let Some(store) = &self.store else { return };
        let mut all: Vec<Target> = store.targets().unwrap_or_default().into_iter().map(|t| t.0).collect();
        let mut named: Vec<Target> = self.names.keys().cloned().collect();
        named.sort_by_key(|t| t.to_string());
        for t in std::iter::once(self.target.clone()).chain(named) { if !all.contains(&t) { all.push(t) } }
        self.prefs.nets = all.into_iter().map(|target| {
            let (usual, name) = (self.usual_name(&target), self.name_of(&target));
            let input = cx.new(|cx| { let mut i = InputState::new(window, cx).placeholder(usual); i.set_value(name, window, cx); i });
            let t = target.clone();
            let _typed = cx.subscribe(&input, move |this, input, e: &InputEvent, cx| if matches!(e, InputEvent::Change) { let text = input.read(cx).value().to_string(); this.rename(&t, &text, cx) });
            Net { target, scans: 0, input, _typed }
        }).collect();
        self.count_nets();
    }

    /// Counts again what is kept, while the screen is open.
    pub fn count_nets(&mut self) {
        let Some(store) = &self.store else { return };
        if self.prefs.nets.is_empty() { return }
        for n in &mut self.prefs.nets { n.scans = store.count(&n.target).unwrap_or_default() }
        self.prefs.size = store.size().unwrap_or_default();
    }

    /// Without a name of its own, a network has the one from Windows, or its addresses.
    fn rename(&mut self, t: &Target, text: &str, cx: &mut Context<Self>) {
        let name: String = text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(NAME_MAX).collect();
        let name = Some(name).filter(|n| !n.is_empty() && *n != self.usual_name(t));
        if self.names.get(t) == name.as_ref() { return }
        if let Some(store) = &self.store && let Err(e) = store.set_name(t, name.as_deref()) { self.message = Some(format!("The name could not be saved: {e}")); return cx.notify() }
        match name { Some(n) => { self.names.insert(t.clone(), n); } None => { self.names.remove(t); } }
        cx.notify();
    }

    fn forget_history(&mut self, t: &Target, cx: &mut Context<Self>) {
        let Some(store) = self.store.as_ref().filter(|_| !self.busy()) else { return };
        self.prefs.asking = None;
        if let Err(e) = store.forget(t) { self.message = Some(format!("The history could not be deleted: {e}")); return cx.notify() }
        let path = store.path().filter(|_| store.size().is_ok_and(|s| s < PACKED));
        self.known = store.targets().unwrap_or_default();
        (self.message, self.notice) = (None, Some(format!("The history of {} was deleted", self.name_of(t))));
        if *t == self.target {
            self.showing = None;
            self.picked.clear();
            self.clear_scans();
            self.clear_scripts();
            self.reload(cx);
        }
        self.count_nets();
        // Only saves space, so it does not matter if it fails.
        if let Some(path) = path { cx.background_executor().spawn(async move { let _ = Store::open(&path).and_then(|s| s.shrink()); }).detach() }
        cx.notify();
    }

    /// What a topic is set to, some more about it, and whether it needs attention.
    fn state(&self, t: Topic) -> (String, String, bool) {
        let s = &self.settings;
        match t {
            Topic::Nmap => match (&self.prefs.nmap, self.nmap()) {
                (_, None) => ("Not found".into(), "Install it from nmap.org".into(), true),
                (Some((_, Ok((v, d)))), _) => (format!("Version {v}"), match d { Driver::Works => "Npcap works", Driver::Broken => "Npcap does not work", Driver::Missing => "Npcap is not installed" }.into(), *d == Driver::Broken),
                (Some((_, Err(_))), _) => ("Does not start".into(), String::new(), true),
                (None, _) => ("Looking".into(), String::new(), false),
            },
            Topic::Scanning => (s.scan_type(&self.types).name, format!("{} speed, {}", netsonde_model::speed(s.speed), if self.prefs.out_error.is_some() { "check the addresses".into() } else { match s.out.as_ref().map(|o| o.count()) { None => "nothing left out".into(), Some(n) => format!("{} left out", plural(n as usize, "address", "addresses")) } }), self.prefs.out_error.is_some()),
            Topic::Changes => (format!("Gone after {}", plural(s.gone, "scan", "scans")), if self.prefs.ports_error.is_some() { "Check the ports".into() } else { match s.ignored().count() { 0 => "No ports ignored".into(), n => format!("{} ignored", plural(n, "port", "ports")) } }, self.prefs.ports_error.is_some()),
            Topic::Networks => {
                let (nets, scans) = if self.sample { (1, self.scans.total) } else { (self.prefs.nets.len(), self.prefs.nets.iter().map(|n| n.scans).sum()) };
                (plural(nets, "network", "networks"), format!("{}, {}", plural(scans, "scan", "scans"), match s.keep { Keep::All => "all kept".into(), Keep::Latest(n) => format!("latest {n} kept"), Keep::Year => "kept for a year".into() }), false)
            }
            Topic::Reports => (s.sheet.name().into(), if s.macs { "With hardware addresses" } else { "Without hardware addresses" }.into(), false),
            Topic::Display => (format!("Text at {}%", s.size), if s.clock24 { "24-hour clock" } else { "12-hour clock" }.into(), false),
            Topic::Tray => (if s.stay { "Stays in the tray" } else { "Quits when closed" }.into(), match [s.tell_stays && s.stay, s.tell_scans, s.tell_plans, s.tell_updates].iter().filter(|t| **t).count() { 0 => "No notifications".into(), n => plural(n, "notification on", "notifications on") }, false),
            Topic::Updates => self.update_state(),
            Topic::About => ("No account".into(), "No reports home".into(), false),
        }
    }

    pub fn settings_body(&self, _: &Window, cx: &mut Context<Self>) -> AnyElement {
        div().id("settings").flex_1().min_h_0().overflow_y_scroll().flex().flex_col().child(div().flex_none().flex().flex_col().border_t_1().border_color(c(LINE)).children(Topic::ALL.into_iter().enumerate().map(|(i, t)| {
            let (on, (glyph, name, about), (value, more, hot)) = (self.prefs.at == t, t.words(), self.state(t));
            // What is wrong stands on the second line there.
            let below = matches!(t, Topic::Scanning | Topic::Changes) || (t == Topic::Nmap && self.prefs.nmap.as_ref().is_some_and(|n| n.1.is_ok()));
            text_button(("topic", i), format!("{name}, {value}, {more}")).aria_selected(on).h(px(64.)).flex_none().px_4().gap_4().border_b_1().border_color(c(LINE))
                .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL))))
                .child(icon(glyph, 22., if on { LIME } else { SOFT }))
                .child(div().flex_1().min_w_0().child(div().truncate().text_size(px(15.)).font_weight(FontWeight::MEDIUM).child(name)).child(div().truncate().text_color(c(SOFT)).child(about)))
                .child(div().flex_none().max_w(relative(0.5)).min_w_0().flex().flex_col().items_end().child(div().max_w_full().truncate().text_color(c(if hot && !below { HOT } else { TEXT })).child(value)).child(div().max_w_full().truncate().text_color(c(if hot && below { HOT } else { SOFT })).child(more)))
                .on_click(cx.listener(move |this, _, _, cx| { (this.prefs.at, this.prefs.asking) = (t, None); cx.notify() }))
        }).collect::<Vec<_>>())).into_any_element()
    }

    fn menu<T: Clone + PartialEq + 'static>(&self, id: &'static str, now: T, items: Vec<(T, String)>, cx: &mut Context<Self>, pick: fn(&mut Settings, T)) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let name = items.iter().find(|i| i.0 == now).map(|i| i.1.clone()).unwrap_or_default();
        Button::new(id).outline().w_full().h(px(36.)).label(name).dropdown_caret(true).dropdown_menu(move |menu, _, _| items.iter().cloned().fold(menu, |menu, (value, name)| {
            let view = view.clone();
            menu.item(PopupMenuItem::new(name).checked(value == now).on_click(move |_, _, cx| { let _ = view.update(cx, |this, cx| this.set(cx, |s| pick(s, value.clone()))); }))
        }))
    }

    fn row<T: Copy + PartialEq + 'static>(&self, id: &'static str, now: T, items: Vec<(T, String)>, cx: &mut Context<Self>, pick: fn(&mut Settings, T)) -> impl IntoElement {
        div().p(px(3.)).flex().border_1().border_color(c(EDGE)).rounded(px(8.)).children(items.into_iter().enumerate().map(|(i, (value, name))| {
            let on = value == now;
            text_button((id, i), name.clone()).role(Role::RadioButton).aria_selected(on).flex_1().h(px(28.)).justify_center().rounded(px(5.)).when(on, |d| d.bg(c(RAISED))).when(!on, |d| d.text_color(c(SOFT)).hover(|s| s.bg(c(SELECTED)))).child(name)
                .on_click(cx.listener(move |this, _, _, cx| this.set(cx, |s| pick(s, value))))
        }).collect::<Vec<_>>())
    }

    fn tick(&self, id: &'static str, name: &'static str, about: &'static str, on: bool, cx: &mut Context<Self>, flip: fn(&mut Settings)) -> impl IntoElement {
        checkbox(id, name, on).items_start().gap_3().child(div().flex_1().min_w_0().mt(px(-2.)).child(name).when(!about.is_empty(), |d| d.child(div().text_color(c(SOFT)).child(about))))
            .on_click(cx.listener(move |this, _, _, cx| this.set(cx, flip)))
    }

    fn field(&self, name: &'static str, input: &Entity<InputState>, error: &Option<String>, about: &'static str) -> impl IntoElement {
        div().child(label(name)).child(div().h(px(36.)).px_3().flex().items_center().border_1().border_color(c(EDGE)).rounded(px(8.)).child(Input::new(input).appearance(false).px_0()))
            .child(match error { Some(e) => note(e.clone()).text_color(c(HOT)), None => note(about) })
    }

    pub fn prefs_know_nmap(&self) -> bool { self.prefs.nmap.is_some() }

    /// Why scans that need administrator rights cannot run here, if they cannot.
    pub fn no_rights(&self) -> Option<&'static str> {
        if self.sample { return None }
        let Some(nmap) = self.nmap() else { return Some("Needs Nmap") };
        match &self.prefs.nmap {
            Some((_, Ok((_, Driver::Works)))) if !netsonde_engine::rights::trusts(&nmap) => Some("Needs an Nmap in Program Files"),
            Some((_, Ok((_, Driver::Works)))) => None,
            Some((_, Ok(_))) => Some("Needs Npcap, which comes with Nmap's installer"),
            Some(_) => Some("This Nmap does not start"),
            None => Some("Asking Nmap what it can do"),
        }
    }

    fn nmap_settings(&self, cx: &mut Context<Self>) -> Div {
        let nmap = self.nmap();
        let folder = nmap.as_ref().and_then(|p| p.parent()).map(|p| p.display().to_string());
        let about = self.prefs.nmap.as_ref().map(|n| &n.1);
        let driver = match about { Some(Ok((_, d))) => Some(*d), _ => None };
        let text = match about {
            _ if nmap.is_none() => "Nmap was not found. Install it, or choose the folder it is in".into(),
            Some(Ok((v, _))) => { let (year, old) = age(v); format!("Version {v}{}{}", year.map(|y| format!(", from {y}")).unwrap_or_default(), if old { ". A newer one recognises more services" } else { "" }) }
            Some(Err(e)) => e.clone(),
            None => "Asking it for its version".into(),
        };
        let lost = self.settings.nmap.as_ref().is_some_and(|p| !p.is_file());
        let rights = match driver { Some(Driver::Works) if self.no_rights().is_none() => "Windows asks for administrator rights", Some(Driver::Works) => "Needs an Nmap in Program Files", _ => "Needs Npcap, and then administrator rights" };
        let can = self.no_rights().is_none();
        let works = |name: &'static str, why: &'static str, yes: bool| div().py(px(9.)).flex().gap_3().border_b_1().border_color(c(RAISED)).child(icon(if yes { "check" } else { "x" }, 18., if yes { LIME } else { DIM }))
            .child(div().flex_1().min_w_0().child(name).child(div().text_color(c(SOFT)).child(why)));
        let broken = match driver {
            Some(Driver::Broken) => Some("Npcap, the driver Nmap uses to send packets of its own, is installed but does not work. The Nmap installer includes a new one."),
            Some(Driver::Missing) => Some("Npcap, the driver Nmap uses to send packets of its own, is not installed. The Nmap installer includes it."),
            _ => None,
        };
        div().flex().flex_col().gap_5()
            .child(div().child(label("Folder")).child(div().flex().gap_2().child(place("nmap-folder", folder.unwrap_or("Not found".into())))
                    .child(button("nmap-choose", "Choose").on_click(cx.listener(|this, _, _, cx| this.choose_folder(cx, |this, p, cx| this.choose_nmap(p, cx))))))
                .child(note(text))
                .when_some(self.prefs.nmap_error.clone(), |d, e| d.child(note(e).text_color(c(HOT))))
                .when(lost, |d| d.child(note("The one you chose is not there any more, so this one is used").text_color(c(HOT))))
                .when(self.settings.nmap.is_some(), |d| d.child(div().mt_3().flex().child(button("nmap-usual", "Find it by itself").on_click(cx.listener(|this, _, _, cx| { this.prefs.nmap_error = None; this.set(cx, |s| s.nmap = None) }))))))
            .when(matches!(about, Some(Ok(_))), |d| d.child(div().child(div().font_weight(FontWeight::MEDIUM).child("What works on this PC"))
                .child(works("Open ports", "With full connections", true)).child(works("Services and versions", "What runs behind a port", true)).child(works("Scripts and ready checks", "Those that use TCP", true))
                .child(works("Operating systems", rights, can)).child(works("Half-open scans", rights, can)).child(works("UDP services", rights, can))))
            .when(nmap.is_none() || broken.is_some(), |d| d.child(div().p_3().flex().gap_3().rounded(px(8.)).bg(c(SELECTED)).child(icon("triangle-alert", 18., if driver == Some(Driver::Missing) { SOFT } else { HOT }))
                .child(div().flex_1().min_w_0().child(broken.unwrap_or("Netsonde needs Nmap to scan. It is free, and has an installer for Windows."))
                    .when(broken.is_some(), |d| d.child(div().mt_2().text_color(c(SOFT)).child("Everything else works without it. Only recognising operating systems and half-open scans need it.")))
                    .child(div().mt_2().flex().child(text_button("nmap-site", "Open nmap.org in the browser").underline().child("Open nmap.org").on_click(cx.listener(|_, _, _, cx| cx.open_url("https://nmap.org/download.html"))))))))
    }

    fn net_settings(&self, cx: &mut Context<Self>) -> Div {
        let off = if self.sample { Some("Not available with sample data") } else if self.busy() { Some("Wait for the running scan to finish") } else { None };
        let line = |name: AnyElement, about: String, last: AnyElement| div().py(px(10.)).flex().items_center().gap_3().child(div().flex_1().min_w_0().child(name).child(div().truncate().text_color(c(SOFT)).child(about))).child(last);
        let trash = |i: usize, name: &str, off: Option<&'static str>| text_button(("net-delete", i), format!("Delete the history of {name}")).flex_none().size(px(36.)).justify_center().rounded(px(8.)).tooltip(tip(off.unwrap_or("Delete history"))).child(icon("trash", 18., if off.is_some() { OFF } else { SOFT }))
            .when(off.is_some(), |d| d.cursor_default()).when(off.is_none(), |d| d.hover(|s| s.bg(c(SELECTED))));
        let rows: Vec<AnyElement> = if self.sample {
            vec![div().border_b_1().border_color(c(RAISED)).child(line(div().font_weight(FontWeight::MEDIUM).child("Sample network").into_any_element(), format!("192.168.10.0/24, {}", plural(self.scans.total, "scan", "scans")), trash(0, "Sample network", off).into_any_element())).into_any_element()]
        } else {
            self.prefs.nets.iter().enumerate().map(|(i, n)| {
                let name = self.name_of(&n.target);
                let scans = match n.scans { 0 => "no scans".into(), k => plural(k, "scan", "scans") };
                let (ask, yes) = (n.target.clone(), n.target.clone());
                let off = off.or((n.scans == 0).then_some("There is no history"));
                div().border_b_1().border_color(c(RAISED))
                    .child(line(div().id(("net-name", i)).ml(px(-7.)).px(px(6.)).h(px(24.)).flex().items_center().rounded(px(4.)).border_1().border_color(c(PANEL)).hover(|s| s.border_color(c(EDGE))).font_weight(FontWeight::MEDIUM).child(Input::new(&n.input).appearance(false).px_0().h(px(22.))).into_any_element(),
                        { let place = if n.target.words().count() > 3 { addresses(&n.target) } else { n.target.to_string() }; let place = self.with_site(&n.target, &name, place); if place == name { scans } else { format!("{place}, {scans}") } }, trash(i, &name, off).when(off.is_none(), |d| d.on_click(cx.listener(move |this, _, _, cx| { this.prefs.asking = if this.prefs.asking.as_ref() == Some(&ask) { None } else { Some(ask.clone()) }; cx.notify() }))).into_any_element()))
                    .when(self.prefs.asking.as_ref() == Some(&n.target) && off.is_none(), |d| d.child(div().mb_3().p_3().rounded(px(8.)).bg(c(SELECTED)).child(format!("Delete {}, with their changes and script answers? This cannot be undone. Names and notes of devices stay.", if n.scans == 1 { "1 scan".into() } else { format!("all {} scans", thousands(n.scans)) }))
                        .child(div().mt_3().flex().gap_2()
                            .child(button(("net-yes", i), "Delete history").border_color(c(HOT)).text_color(c(HOT)).hover(|s| s.bg(c(RAISED))).on_click(cx.listener(move |this, _, _, cx| this.forget_history(&yes, cx))))
                            .child(button(("net-no", i), "Keep it").hover(|s| s.bg(c(RAISED))).on_click(cx.listener(|this, _, _, cx| { this.prefs.asking = None; cx.notify() }))))))
                    .into_any_element()
            }).collect()
        };
        let file = self.store.as_ref().and_then(|s| s.path());
        let keep = self.settings.keep;
        let text = match keep {
            Keep::All if self.sample => "Sample data is not kept".into(),
            Keep::All => format!("They take up {}", bytes(self.prefs.size)),
            _ => format!("Older ones are deleted for good after the next scan of their network. Those with changes you have not reviewed stay, and so do the {COMPARED} before the oldest, to compare it with."),
        };
        div().flex().flex_col().gap_5()
            .child(div().when(!self.sample, |d| d.child(div().text_color(c(SOFT)).child("Click a name to change it"))).children(rows))
            .child(div().child(label("Keep scans")).child(self.menu("keep", keep, Keep::CHOICES.into_iter().map(|k| (k, k.name())).collect(), cx, |s, v| s.keep = v)).child(note(text)))
            .when_some(file, |d, file| d.child(div().child(label("Kept in")).child(div().flex().gap_2().child(place("data-folder", file.parent().unwrap_or(&file).display().to_string()))
                .child(button("data-show", "Show").on_click(cx.listener(move |_, _, _, cx| cx.reveal_path(&file)))))))
    }

    fn about(&self, cx: &mut Context<Self>) -> Div {
        let open = self.prefs.licences;
        let lines: Vec<(&str, &str)> = LICENCES.lines().filter_map(|l| { let mut p = l.split('\t'); Some((p.next()?, p.nth(1)?)) }).collect();
        let n = lines.len();
        div().flex().flex_col().gap_4().when(open, |d| d.flex_1().min_h_0())
            .child(img("brand/logo.svg").h(px(44.)).w(px(44. * 5.29)).flex_none().mb_2())
            .child(div().flex_none().child("Netsonde has no account and sends nothing about you or your networks to its makers."))
            .child(div().flex_none().text_color(c(SOFT)).child("Three things can reach others. To find the names of devices, Nmap asks the DNS server this PC uses. And a script marked “Tells an outside service” does what it says, but only after you agree. And unless you turn it off under Updates, GitHub is asked for a newer version."))
            .child(div().flex_none().text_color(c(SOFT)).child("Netsonde is open source, under the Apache License 2.0. Nmap is a separate program with a licence of its own. Netsonde starts the one on this PC and contains nothing of it. The names of hardware vendors are read from its files too, so looking one up sends nothing."))
            .child(div().flex_none().flex().child(button("licences", if open { "Hide licences" } else { "Licences" }).on_click(cx.listener(|this, _, _, cx| { this.prefs.licences = !this.prefs.licences; cx.notify() }))))
            .when(open, |d| d.child(div().flex_1().min_h(px(160.)).relative().border_t_1().border_color(c(RAISED)).child(uniform_list("licence-list", n, move |range, _, _| range.map(|i| {
                let (name, licence) = lines[i];
                div().h(px(28.)).w_full().pr_4().flex().items_center().gap_3().text_size(px(13.)).child(div().flex_1().min_w_0().truncate().child(name)).child(div().max_w(relative(0.6)).truncate().text_color(c(SOFT)).child(licence))
            }).collect::<Vec<_>>()).track_scroll(&self.prefs.licence_scroll).size_full()).vertical_scrollbar(&self.prefs.licence_scroll)))
    }

    pub fn settings_details(&self, cx: &mut Context<Self>) -> AnyElement {
        let (s, at) = (&self.settings, self.prefs.at);
        let group = || div().flex().flex_col().gap_5();
        let body = match at {
            Topic::Nmap => self.nmap_settings(cx),
            Topic::Updates => {
                let tick = self.tick("updates", "Look for new versions", "When Netsonde starts, and once a day while it is open. GitHub is asked and sees your internet address, but nothing about you or your networks is sent", s.updates, cx, |s| s.updates = !s.updates).into_any_element();
                self.update_settings(tick, cx)
            }
            Topic::Scanning => {
                let kinds = self.all_types().into_iter().map(|t| (t.name.clone(), t.name)).collect();
                group().child(div().child(label("The scan button runs")).child(self.menu("kind", s.scan_type(&self.types).name, kinds, cx, |s, v| s.kind = v)))
                    .child(div().child(label("Speed")).child(self.row("speed", s.speed, Settings::SPEEDS.map(|(v, n)| (v, n.to_string())).into(), cx, |s, v| s.speed = v))
                        .when(!self.types.is_empty(), |d| d.child(note("Scan types you saved keep their own speed"))))
                    .child(self.field("Always leave out", &self.prefs.out, &self.prefs.out_error, if s.out.is_some() { "Never scanned, on any network" } else { "For devices that must not be touched, on any network" }))
                    .child(self.tick("ask", "Ask devices what they are", "For their name, model and system, with the messages that phones, printers and TVs find each other with. Without it, only Nmap talks to them", s.ask, cx, |s| s.ask = !s.ask))
                    .child(self.tick("fast", "Find open ports the fast way", "Netsonde tries many ports at once, and Nmap looks at the open ones. Much faster than Nmap alone. Gentle scans never do it", s.fast, cx, |s| s.fast = !s.fast))
            }
            Topic::Changes => group()
                .child(div().child(label("A device counts as gone")).child(self.menu("gone", s.gone, Settings::GONE.map(|n| (n, if n == 1 { "After missing 1 scan".to_string() } else { format!("After missing {n} scans in a row") })).into(), cx, |s, v| s.gone = v))
                    .child(note(if s.gone < 3 { "Phones that are saving power often miss a scan or two" } else { "Phones that are saving power often miss a scan or two, and then do not count" })))
                .child(self.field("Ports to ignore", &self.prefs.ports, &self.prefs.ports_error, "Still scanned and listed, but never reported as a change"))
                .child(self.tick("returning", "Point out devices that come back", "Seen before, but missing from the scan before this one", s.returning, cx, |s| s.returning = !s.returning)),
            Topic::Networks => self.net_settings(cx),
            Topic::Reports => group()
                .child(div().child(label("Save in")).child(div().flex().gap_2().child(place("report-folder", s.folder.as_ref().map(|f| f.display().to_string()).unwrap_or("Documents, or where you saved last".into())))
                    .child(button("report-choose", "Choose").on_click(cx.listener(|this, _, _, cx| this.choose_folder(cx, |this, p, cx| this.set(cx, |s| s.folder = Some(p)))))))
                    .when(s.folder.as_ref().is_some_and(|f| !f.is_dir()), |d| d.child(note("This folder is not there now, so Documents is used").text_color(c(HOT)))))
                .child(div().child(label("Device lists and open ports as")).child(self.menu("sheet", s.sheet, Format::ALL.into_iter().map(|f| (f, f.name().to_string())).collect(), cx, |s, v| s.sheet = v)))
                .child(self.tick("macs", "Include hardware addresses", "They identify a device for as long as it exists", s.macs, cx, |s| s.macs = !s.macs))
                .child(self.tick("notes", "Include your notes about devices", "Names you gave are always in them", s.notes, cx, |s| s.notes = !s.notes)),
            Topic::Display => group()
                .child(div().child(label("Text size")).child(self.row("size", s.size, Settings::SIZES.map(|n| (n, format!("{n}%"))).into(), cx, |s, v| s.size = v))
                    .child(note(if theme::scale() * 100. < s.size as f32 - 0.5 { "This window is too small for that size. Make it larger, and the text grows" } else { "Buttons and lists grow along" })))
                .child(self.tick("clock", "24-hour clock", "", s.clock24, cx, |s| s.clock24 = !s.clock24)),
            Topic::Tray => group()
                .child(div().child(label("When you close the window")).child(self.row("stay", s.stay, vec![(true, "Stay in the tray".into()), (false, "Quit".into())], cx, |s, v| s.stay = v))
                    .child(note(if s.stay { "Netsonde and its scans keep running. To quit, right-click the icon beside the clock" } else { "If a scan is running, Netsonde asks first" })))
                .child(div().child(label("Icon beside the clock")).child(self.row("plain-icon", s.plain_icon, vec![(false, "Colored".into()), (true, "Monotone".into())], cx, |s, v| s.plain_icon = v))
                    .child(note(if s.plain_icon { "White or black, whichever suits the taskbar" } else { "The logo in its own colors" })))
                .child(div().flex().flex_col().gap_4().child(label("Notify me").mb_0())
                    .when(s.stay, |d| d.child(self.tick("tell-stays", "When Netsonde stays in the tray", "Each time you close the window", s.tell_stays, cx, |s| s.tell_stays = !s.tell_stays)))
                    .child(self.tick("tell-scans", "When a scan ends", "With what changed, or why it failed. Only while Netsonde is not in front", s.tell_scans, cx, |s| s.tell_scans = !s.tell_scans))
                    .child(self.tick("tell-plans", "When a planned scan finds a change", "Or fails. Also when Netsonde is closed", s.tell_plans, cx, |s| s.tell_plans = !s.tell_plans))
                    .child(self.tick("tell-updates", "When there is a new version", if s.updates { "Once for each version" } else { "Looking for new versions is turned off under Updates" }, s.tell_updates, cx, |s| s.tell_updates = !s.tell_updates))),
            Topic::About => self.about(cx),
        };
        div().id("settings-details").w(px(400.)).flex_none().h_full().bg(c(PANEL)).p_6().pt_5().overflow_y_scroll().flex().flex_col().gap_4()
            .child(div().flex_none().text_size(px(20.)).line_height(px(26.)).font_weight(FontWeight::MEDIUM).child(at.words().1)).child(if at == Topic::About { body } else { body.flex_none() }).into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{LICENCES, age, bytes};

    #[test] fn knows_old_versions_of_nmap() {
        assert_eq!([age("7.80"), age("7.95"), age("7.94SVN"), age("8.01"), age("?")], [(Some(2019), true), (Some(2024), false), (Some(2023), false), (None, false), (None, false)]);
        assert_eq!([bytes(4_200_000), bytes(900), bytes(2_340_000_000)], ["4 MB", "less than 1 MB", "2.3 GB"]);
        assert!(LICENCES.lines().all(|l| l.split('\t').count() == 3));
    }
}
