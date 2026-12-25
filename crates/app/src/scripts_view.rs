//! The Scripts screen: nine ready checks with answers in plain words, and every script the installed Nmap has.
//! Nothing runs until the button is pressed, and what may do harm has to be agreed to first.
use crate::{icons::icon, theme::{*, px}, view::{Netsonde, View, checkbox, text_button, thousands, tip}};
use gpui_kit::component::{button::Button, input::{Input, InputEvent, InputState}, menu::{DropdownMenu as _, PopupMenuItem}, scroll::ScrollableElement as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::{Effect, Fits, Script, ScriptRun, is_secret, parse_xml, Target};
use netsonde_engine::{Finished, scripts};
use netsonde_model::{checks::{Answer, Asked, Check, Level, Tally}, now, sample, when};
use netsonde_store::ScriptRecord;
use std::{collections::{BTreeSet, HashMap, HashSet}, net::{IpAddr, Ipv4Addr}, ops::Range};

/// Nmap's groups under the names used here, in the order of the menu.
const KINDS: [(&str, &str); 9] = [("default", "Standard checks"), ("vuln", "Known holes"), ("auth", "Sign-in"), ("discovery", "Information"), ("version", "Versions"), ("brute", "Password guessing"), ("dos", "Crash tests"), ("broadcast", "Whole network"), ("safe", "Safe")];
/// Devices whose answers are written out, and those named in the menu.
const WRITTEN: usize = 40;
const NAMED: usize = 100;

fn glyph(check: Check) -> &'static str {
    match check { Check::Certificates => "file-badge", Check::Encryption => "lock-keyhole", Check::FileSharing => "folder-lock", Check::EternalBlue => "bug", Check::RemoteDesktop => "screen-share", Check::Ssh => "terminal", Check::WebPages => "globe", Check::FactoryPasswords => "key-round", Check::MySql => "database" }
}

fn group_name(group: &str) -> String {
    KINDS.iter().find(|k| k.0 == group).map(|k| k.1.to_string()).unwrap_or_else(|| match group { "external" => "Outside services".into(), "intrusive" => "May disturb".into(), "exploit" => "Exploits".into(), "fuzzer" => "Random input".into(), "malware" => "Malware".into(), g => g.into() })
}

/// "port 443", "port 80, 443 or 8080", or in general when there are more.
fn ports_named(ports: &BTreeSet<u16>) -> String {
    let p: Vec<String> = ports.iter().map(u16::to_string).collect();
    match p.as_slice() { [] => "a port it looks at".into(), [one] => format!("port {one}"), [first @ .., last] if p.len() < 5 => format!("port {} or {last}", first.join(", ")), _ => "a port it looks at".into() }
}

fn devices(n: usize) -> String { if n == 1 { "1 device".into() } else { format!("{} devices", thousands(n)) } }

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunOn { All, Ticked, One(IpAddr) }

struct Setting { name: String, about: String, input: Entity<InputState>, _changed: Subscription }

/// What the screen shows, worked out when something changes and not each time it is drawn.
#[derive(Default)]
struct Made {
    /// For each check: the devices it fits, those with a problem first, and the answers.
    fitting: Vec<Vec<IpAddr>>,
    answers: Vec<HashMap<IpAddr, (i64, Answer)>>,
    tallies: Vec<Tally>,
    /// Devices that each script fits.
    counts: Vec<usize>,
    shown: Vec<usize>,
    /// Devices the picked script fits.
    mine: Vec<IpAddr>,
}

pub struct Scripts {
    all: bool,
    check: Check,
    name: Option<String>,
    /// Limited to one device, when opened from its details.
    only: Option<IpAddr>,
    /// Devices taken out of the run.
    off: HashSet<IpAddr>,
    on: RunOn,
    agreed: bool,
    copied: bool,
    settings: Vec<Setting>,
    list: Option<Result<Vec<Script>, String>>,
    reading: bool,
    find: Entity<InputState>,
    _find: Subscription,
    kind: Option<&'static str>,
    fitting: bool,
    /// The newest first.
    runs: Vec<Asked>,
    request: usize,
    made: Made,
    list_scroll: UniformListScrollHandle,
    device_scroll: UniformListScrollHandle,
}

impl Scripts {
    pub fn new(window: &mut Window, cx: &mut Context<Netsonde>) -> Self {
        let find = cx.new(|cx| InputState::new(window, cx).placeholder("Name or service"));
        let _find = cx.subscribe(&find, |this: &mut Netsonde, _, event: &InputEvent, cx| if matches!(event, InputEvent::Change) { this.make_scripts(cx); this.scripts.list_scroll.scroll_to_item(0, ScrollStrategy::Top); cx.notify() });
        Self { all: false, check: Check::Certificates, name: None, only: None, off: HashSet::new(), on: RunOn::All, agreed: false, copied: false, settings: vec![], list: None, reading: false, find, _find, kind: None, fitting: false,
            runs: vec![], request: 0, made: Made::default(), list_scroll: UniformListScrollHandle::new(), device_scroll: UniformListScrollHandle::new() }
    }

    fn picked(&self) -> Option<&Script> { let name = self.name.as_deref()?; self.list.as_ref()?.as_ref().ok()?.iter().find(|s| s.name == name) }
    /// A choice about one selection says nothing about the next.
    fn start_over(&mut self) { (self.agreed, self.copied, self.on) = (false, false, RunOn::All); self.off.clear() }
}

/// The scripts that are running, and what they are called on the screen.
pub struct ScriptJob { run: ScriptRun, name: String }
impl ScriptJob {
    pub fn label(&self) -> &str { &self.name }
    pub fn run(&self) -> &ScriptRun { &self.run }
}

impl Netsonde {
    pub fn on_scripts(&self) -> bool { self.view == View::Scripts }

    /// Opens the screen for every device, or for one.
    pub fn open_scripts(&mut self, only: Option<IpAddr>, cx: &mut Context<Self>) {
        if self.scripts.only != only { self.scripts.start_over() }
        self.scripts.only = only;
        self.show(View::Scripts, cx);
        // One device seldom has something for every check, so start with one that fits it.
        let fits = |s: &Scripts, c: Check| s.made.fitting.get(c as usize).is_some_and(|f| !f.is_empty());
        if only.is_some() && !fits(&self.scripts, self.scripts.check) && let Some(c) = Check::ALL.into_iter().find(|&c| fits(&self.scripts, c)) { self.scripts.start_over(); self.scripts.check = c }
    }

    /// Reads what scripts reported before, and once the list of scripts, away from the window's thread.
    pub fn load_scripts(&mut self, cx: &mut Context<Self>) {
        if self.scripts.list.is_none() && !self.scripts.reading {
            self.scripts.reading = true;
            let nmap = self.nmap();
            let read = cx.background_executor().spawn(async move { nmap.ok_or_else(|| "Nmap was not found. Install it from nmap.org to see its scripts".to_string()).and_then(|n| scripts(&n)) });
            cx.spawn(async move |this, cx| {
                let list = read.await;
                let _ = this.update(cx, |this, cx| {
                    this.scripts.reading = false;
                    this.scripts.list = Some(list);
                    this.make_scripts(cx);
                    cx.notify();
                });
            }).detach();
        }
        if self.sample { if self.scripts.runs.is_empty() { self.scripts.runs = sample::script_runs(&self.net) } return }
        let Some(store) = &self.store else { return };
        let records = match store.script_runs(&self.target) {
            Ok(r) => r,
            Err(e) => { self.message = Some(format!("Earlier answers could not be read: {e}")); return }
        };
        self.scripts.request += 1;
        let request = self.scripts.request;
        let read = cx.background_executor().spawn(async move {
            records.into_iter().filter_map(|r| Some(Asked { at: r.at, scan: parse_xml(&r.xml).ok()?, scripts: r.scripts, args: r.args, hosts: r.hosts.into_iter().collect() })).collect::<Vec<_>>()
        });
        cx.spawn(async move |this, cx| {
            let runs = read.await;
            let _ = this.update(cx, |this, cx| if this.scripts.request == request { this.scripts.runs = runs; this.make_scripts(cx); cx.notify() });
        }).detach();
    }

    /// For another nmap, which may have other scripts.
    pub fn forget_scripts(&mut self) { self.scripts.list = None }

    /// For another target: nothing chosen or answered for the last one applies.
    pub fn clear_scripts(&mut self) {
        let s = &mut self.scripts;
        s.start_over();
        (s.only, s.runs, s.request) = (None, vec![], s.request + 1);
    }

    /// Devices that may be asked: found by the scan on show, and not left out since.
    fn askable(&self) -> impl Iterator<Item = &netsonde_model::Row> {
        self.net.rows.iter().filter(|r| match r.host.addr { IpAddr::V4(a) => !self.exclude.as_ref().is_some_and(|e| e.contains(a)), _ => false }).filter(|r| self.scripts.only.is_none_or(|a| a == r.host.addr))
    }

    fn fitting(&self, fits: &Fits) -> Vec<IpAddr> { self.askable().filter(|r| *fits == Fits::Device || r.host.open_ports().any(|p| fits.takes(p))).map(|r| r.host.addr).collect() }

    pub fn make_scripts(&mut self, cx: &App) {
        let mut made = Made::default();
        for check in Check::ALL {
            let answers = check.answers(&self.scripts.runs);
            let mut fitting = self.fitting(&check.fits());
            made.tallies.push(Tally::of(&fitting, &answers));
            fitting.sort_by_key(|a| answers.get(a).map_or(Level::Said, |x| x.1.level));
            made.fitting.push(fitting);
            made.answers.push(answers);
        }
        if let Some(Ok(list)) = &self.scripts.list {
            // Many devices have the same open ports, so each kind is looked at once.
            let mut kinds: HashMap<Vec<(u16, &str)>, (&netsonde_core::Host, usize)> = HashMap::new();
            for r in self.askable() { kinds.entry(r.host.open_ports().map(|p| (p.number, p.service.as_str())).collect()).or_insert((&r.host, 0)).1 += 1 }
            made.counts = list.iter().map(|s| kinds.values().filter(|(h, _)| s.fits == Fits::Device || h.open_ports().any(|p| s.fits.takes(p))).map(|k| k.1).sum()).collect();
            let words = self.scripts.find.read(cx).value().to_lowercase();
            let has = |s: &Script| words.split_whitespace().all(|w| s.name.contains(w) || s.about.to_lowercase().contains(w) || matches!(&s.fits, Fits::Ports { services, numbers } if services.iter().any(|x| x.contains(w)) || numbers.iter().any(|n| n.to_string() == w)));
            made.shown = (0..list.len()).filter(|&i| self.scripts.kind.is_none_or(|k| list[i].groups.iter().any(|g| g == k)) && (!self.scripts.fitting || made.counts[i] > 0 || list[i].fits == Fits::Network) && has(&list[i])).collect();
            // A name that matches comes before a description that does.
            if !words.is_empty() { made.shown.sort_by_key(|&i| !words.split_whitespace().all(|w| list[i].name.contains(w))) }
            made.mine = self.scripts.picked().map(|s| self.fitting(&s.fits)).unwrap_or_default();
        }
        self.scripts.made = made;
    }

    fn change_scripts(&mut self, cx: &mut Context<Self>, f: impl FnOnce(&mut Scripts)) {
        f(&mut self.scripts);
        self.make_scripts(cx);
        cx.notify();
    }

    fn pick_script(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.scripts.name.as_ref() == Some(&name) { return }
        self.scripts.start_over();
        self.scripts.name = Some(name);
        let args = self.scripts.picked().map(|s| s.args.clone()).unwrap_or_default();
        self.scripts.settings = args.into_iter().map(|(name, about)| {
            let input = cx.new(|cx| InputState::new(window, cx).placeholder("Not set").masked(is_secret(&name)));
            let _changed = cx.subscribe(&input, |this: &mut Netsonde, _, event: &InputEvent, cx| if matches!(event, InputEvent::Change) { this.scripts.copied = false; cx.notify() });
            Setting { name, about, input, _changed }
        }).collect();
        self.make_scripts(cx);
        cx.notify();
    }

    /// The devices the run is for.
    fn chosen(&self) -> Vec<IpAddr> {
        let s = &self.scripts;
        if !s.all { return s.made.fitting.get(s.check as usize).map(|f| f.iter().copied().filter(|a| !s.off.contains(a)).collect()).unwrap_or_default() }
        s.made.mine.iter().copied().filter(|a| match s.on { RunOn::All => true, RunOn::Ticked => self.picked.contains(a), RunOn::One(x) => x == *a }).collect()
    }

    /// What pressing the button would run.
    fn script_run(&self, cx: &App) -> Option<ScriptRun> {
        let s = &self.scripts;
        let (names, args, fits, versions) = if s.all {
            let p = s.picked()?;
            let args = s.settings.iter().map(|x| (x.name.clone(), x.input.read(cx).value().trim().to_string())).filter(|x| !x.1.is_empty()).collect();
            (vec![p.name.clone()], args, p.fits.clone(), p.versions)
        } else {
            (s.check.scripts().iter().map(|x| x.to_string()).collect(), s.check.args().iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), s.check.fits(), false)
        };
        let chosen: HashSet<IpAddr> = self.chosen().into_iter().collect();
        let mut hosts: Vec<Ipv4Addr> = chosen.iter().filter_map(|a| match a { IpAddr::V4(a) => Some(*a), _ => None }).collect();
        hosts.sort();
        let mut ports: BTreeSet<u16> = BTreeSet::new();
        let mut unusual = false;
        for r in self.net.rows.iter().filter(|r| chosen.contains(&r.host.addr)) { for p in r.host.open_ports().filter(|p| p.protocol != "udp" && fits.takes(p)) { ports.insert(p.number); unusual |= fits.by_service(p.number) } }
        Some(ScriptRun { scripts: names, args, hosts, ports: ports.into_iter().collect(), versions: versions || unusual })
    }

    fn script_risk(&self) -> Option<&'static str> {
        if self.scripts.all { self.scripts.picked().and_then(|s| s.effect().risk()) } else { self.scripts.check.risk() }
    }

    /// Why the button cannot be used now.
    fn script_blocked(&self, run: &ScriptRun) -> Option<String> {
        let fits = if self.scripts.all { self.scripts.picked().map(|s| &s.fits) } else { None };
        if self.sample { return Some("Start Netsonde without --sample to run this".into()) }
        if self.running.is_some() { return Some("Wait for what is running to finish, or cancel it".into()) }
        if self.showing.is_some() { return Some("Go back to the latest scan to run this".into()) }
        if fits == Some(&Fits::Udp) { return Some("It works over UDP, which Netsonde cannot check yet".into()) }
        if fits != Some(&Fits::Network) && run.hosts.is_empty() {
            let any = if self.scripts.all { !self.scripts.made.mine.is_empty() } else { !self.scripts.made.fitting.get(self.scripts.check as usize).is_none_or(Vec::is_empty) };
            return Some(if any { "Choose a device first" } else { "No device here has a port it looks at" }.into());
        }
        if self.script_risk().is_some() && !self.scripts.agreed { return Some("Tick the box above first".into()) }
        run.problem().map(Into::into)
    }

    fn run_scripts(&mut self, cx: &mut Context<Self>) {
        let Some(run) = self.script_run(cx) else { return };
        if self.script_blocked(&run).is_some() { return }
        let name = if self.scripts.all { run.scripts.join(", ") } else { self.scripts.check.name().to_string() };
        self.begin_scripts(ScriptJob { name, run }, cx);
    }

    /// Takes in what the scripts reported. It is kept apart from the scans, so it never counts as a change.
    pub fn finish_scripts(&mut self, job: ScriptJob, target: &Target, result: Result<Finished, String>, stopped: bool, cx: &mut Context<Self>) {
        let f = match result {
            Ok(f) if f.scan.complete => f,
            _ if stopped => { self.message = Some(format!("{} cancelled. Nothing was saved", job.name)); return }
            Ok(_) => { self.message = Some("Nmap stopped before it was finished. Open the output to see why".into()); return }
            Err(e) => { self.message = Some(format!("{} could not be run: {e}", job.name)); return }
        };
        let hosts: Vec<IpAddr> = job.run.hosts.iter().map(|&a| a.into()).collect();
        self.notice = Some(if hosts.is_empty() { format!("{} finished", job.name) } else { format!("{} finished on {}", job.name, devices(hosts.len())) });
        let record = ScriptRecord { at: f.scan.started, scripts: job.run.scripts.clone(), args: job.run.told(), hosts, xml: f.xml };
        if let Some(store) = &self.store && let Err(e) = store.add_script_run(target, &record) { self.message = Some(format!("The answers could not be saved: {e}")) }
        // Another network may have been opened meanwhile, which these answers are not about.
        if *target != self.target { return }
        // Whatever is still being read from before is older than this.
        self.scripts.request += 1;
        self.scripts.runs.insert(0, Asked { at: record.at, scripts: record.scripts, args: record.args, hosts: record.hosts.into_iter().collect(), scan: f.scan });
        self.make_scripts(cx);
    }

    /// The switch between the ready checks and all scripts.
    pub fn scripts_controls(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tab = |id: &'static str, name: &'static str, all: bool, cx: &mut Context<Self>| {
            let on = self.scripts.all == all;
            text_button(id, name).aria_selected(on).h(px(28.)).px_3().rounded(px(5.)).when(on, |d| d.bg(c(RAISED))).when(!on, |d| d.text_color(c(SOFT))).child(name)
                .on_click(cx.listener(move |this, _, _, cx| if this.scripts.all != all { this.change_scripts(cx, |s| { s.start_over(); s.all = all }) }))
        };
        div().flex_none().p(px(3.)).flex().border_1().border_color(c(EDGE)).rounded(px(8.)).child(tab("ready", "Ready checks", false, cx)).child(tab("every", "All scripts", true, cx))
    }

    pub fn scripts_body(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let only = self.scripts.only.map(|a| {
            let name = self.net.find(a).map(|r| r.host.display_name()).unwrap_or(a.to_string());
            div().flex_none().h(px(44.)).pl_4().pr_2().flex().items_center().gap_3().rounded(px(8.)).bg(c(SELECTED)).child(icon("monitor", 18., TEXT)).child(div().flex_1().min_w_0().truncate().child(format!("Only {name}")))
                .child(text_button("every-device", "Use all devices").flex_none().h(px(28.)).px_3().rounded(px(6.)).bg(c(RAISED)).hover(|s| s.bg(c(EDGE))).child("All devices").on_click(cx.listener(|this, _, _, cx| this.open_scripts(None, cx))))
        });
        let body = if self.scripts.all { self.script_table(window, cx) } else { self.check_rows(cx) };
        div().flex_1().min_h_0().flex().flex_col().gap_4().children(only).child(body).into_any_element()
    }

    fn check_rows(&self, cx: &mut Context<Self>) -> AnyElement {
        let made = &self.scripts.made;
        let rows = Check::ALL.into_iter().zip(&made.tallies).enumerate().map(|(i, (check, t))| {
            let on = self.scripts.check == check;
            let (head, color) = if t.devices == 0 { ("No matching port".into(), DIM) } else { (t.text(), if t.attention > 0 { HOT } else if t.answered == 0 { SOFT } else { TEXT }) };
            let sub = match t.at {
                Some(at) if t.answered > 0 => format!("{}, {}", if t.answered < t.devices { format!("{} of {}", thousands(t.answered), devices(t.devices)) } else { devices(t.devices) }, when(at, now())),
                _ if t.devices == 0 => String::new(),
                _ => devices(t.devices),
            };
            text_button(("check", i), format!("{}, {head}", check.name())).aria_selected(on).h(px(64.)).flex_none().px_4().gap_4().border_b_1().border_color(c(LINE))
                .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL))))
                .child(icon(glyph(check), 22., if on { LIME } else { SOFT }))
                .child(div().flex_1().min_w_0().child(div().truncate().text_size(px(15.)).font_weight(FontWeight::MEDIUM).child(check.name())).child(div().truncate().text_color(c(SOFT)).child(check.about())))
                .child(div().flex_none().flex().flex_col().items_end().child(div().text_color(c(color)).when(t.attention > 0, |d| d.font_weight(FontWeight::MEDIUM)).child(head)).when(!sub.is_empty(), |d| d.child(div().text_size(px(13.)).text_color(c(SOFT)).child(sub))))
                .on_click(cx.listener(move |this, _, _, cx| if this.scripts.check != check { this.change_scripts(cx, |s| { s.start_over(); s.check = check; s.device_scroll.scroll_to_item(0, ScrollStrategy::Top) }) }))
        }).collect::<Vec<_>>();
        div().id("checks").flex_1().min_h_0().overflow_y_scroll().flex().flex_col().border_t_1().border_color(c(LINE)).children(rows).into_any_element()
    }

    fn script_table(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let list = match &self.scripts.list {
            None => return div().flex_1().text_color(c(SOFT)).child("Reading Nmap's scripts").into_any_element(),
            Some(Err(e)) => return div().flex_1().child(e.clone()).into_any_element(),
            Some(Ok(list)) => list,
        };
        let (view, kind) = (cx.entity().downgrade(), self.scripts.kind);
        let names: Vec<(Option<&'static str>, String)> = std::iter::once((None, format!("All kinds, {}", list.len()))).chain(KINDS.iter().map(|&(id, name)| (Some(id), format!("{name}, {}", list.iter().filter(|s| s.groups.iter().any(|g| g == id)).count())))).collect();
        let menu = Button::new("kind").outline().h(px(36.)).label(kind.map(group_name).unwrap_or("All kinds".into())).dropdown_caret(true).dropdown_menu(move |menu, _, _| names.iter().cloned().fold(menu, |menu, (id, name)| {
            let view = view.clone();
            menu.item(PopupMenuItem::new(name).checked(id == kind).on_click(move |_, _, cx| { let _ = view.update(cx, |this, cx| this.change_scripts(cx, |s| { s.kind = id; s.list_scroll.scroll_to_item(0, ScrollStrategy::Top) })); }))
        }));
        let wide = window.viewport_size().width >= px(1300.);
        let shown = &self.scripts.made.shown;
        let cell = |w: f32| div().w(px(w)).flex_none();
        let head = div().flex_none().h(px(36.)).px_4().flex().items_center().gap_4().border_b_1().border_color(c(LINE)).text_size(px(13.)).text_color(c(SOFT))
            .child(div().min_w_0().truncate().map(|d| if wide { d.w(px(232.)).flex_none() } else { d.flex_1() }).child(if shown.len() == list.len() { format!("{} scripts", list.len()) } else { format!("{} of {} scripts", shown.len(), list.len()) }))
            .when(wide, |d| d.child(div().flex_1().child("What it does"))).child(cell(64.).child("Devices")).child(cell(if wide { 152. } else { 120. }).child("Effect"));
        let rows = uniform_list("scripts", shown.len(), cx.processor(move |this, range: Range<usize>, _, cx| {
            let Some(Ok(list)) = &this.scripts.list else { return vec![] };
            range.filter_map(|at| {
                let &i = this.scripts.made.shown.get(at)?;
                let s = &list[i];
                let (on, effect, n) = (this.scripts.name.as_ref() == Some(&s.name), s.effect(), this.scripts.made.counts[i]);
                let count = match s.fits { Fits::Network => "Network".into(), Fits::Udp => "UDP".into(), _ => thousands(n) };
                let name = s.name.clone();
                Some(text_button(("script", i), format!("{}, {}", s.name, effect.label())).aria_selected(on).w_full().h(px(44.)).px_4().gap_4().border_b_1().border_color(c(LINE)).when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL))))
                    .child(div().min_w_0().truncate().font_weight(FontWeight::MEDIUM).map(|d| if wide { d.w(px(232.)).flex_none() } else { d.flex_1() }).child(s.name.clone()))
                    .when(wide, |d| d.child(div().flex_1().min_w_0().truncate().text_color(c(SOFT)).child(s.short().to_string())))
                    .child(div().w(px(64.)).flex_none().text_color(c(if n > 0 { TEXT } else { DIM })).child(count))
                    .child(div().w(px(if wide { 152. } else { 120. })).flex_none().truncate().text_color(c(if effect.risk().is_some() { HOT } else { SOFT })).child(effect.label()))
                    .on_click(cx.listener(move |this, _, window, cx| this.pick_script(name.clone(), window, cx))))
            }).collect::<Vec<_>>()
        })).track_scroll(&self.scripts.list_scroll).size_full();
        div().flex_1().min_h_0().flex().flex_col().gap_3()
            .child(div().flex_none().flex().items_center().gap_3()
                .child(div().flex_1().min_w_0().max_w(px(320.)).h(px(36.)).px_3().flex().items_center().gap_2().border_1().border_color(c(EDGE)).rounded(px(8.)).child(icon("search", 18., SOFT)).child(div().flex_1().min_w_0().child(Input::new(&self.scripts.find).appearance(false).cleanable(true).px_0())))
                .child(menu)
                .child(checkbox("fits", "Fits this network", self.scripts.fitting).flex_none().gap_2().child("Fits this network").on_click(cx.listener(|this, _, _, cx| this.change_scripts(cx, |s| { s.fitting = !s.fitting; s.list_scroll.scroll_to_item(0, ScrollStrategy::Top) })))))
            .child(div().flex_1().min_h_0().flex().flex_col().child(head)
                .child(if shown.is_empty() { div().p_4().text_color(c(SOFT)).child("No scripts match").into_any_element() } else { div().flex_1().min_h_0().relative().child(rows).vertical_scrollbar(&self.scripts.list_scroll).into_any_element() }))
            .into_any_element()
    }

    pub fn script_details(&self, cx: &mut Context<Self>) -> AnyElement {
        let panel = div().w(px(400.)).flex_none().h_full().bg(c(PANEL)).p_6().pt_5().flex().flex_col().gap_4();
        if self.net.rows.is_empty() { return panel.text_color(c(SOFT)).child("Checks run on the devices a scan has found").into_any_element() }
        let Some(run) = self.script_run(cx) else { return panel.text_color(c(SOFT)).child("Choose a script to see what it does and what it answered").into_any_element() };
        let top = if self.scripts.all { self.script_about(cx) } else { self.check_devices(cx) };
        let blocked = self.script_blocked(&run);
        let mine = self.running.as_ref().is_some_and(|r| r.job.as_ref().is_some_and(|j| j.run.scripts == run.scripts));
        let again = if self.scripts.all { self.scripts.runs.iter().any(|r| r.scripts == run.scripts) } else { self.scripts.made.tallies.get(self.scripts.check as usize).is_some_and(|t| t.answered > 0) };
        let label = if mine { "Checking".to_string() } else if run.hosts.is_empty() { if self.scripts.picked().filter(|_| self.scripts.all).is_some_and(|s| s.fits == Fits::Network) { "Run".into() } else { "No devices to run on".into() } } else { format!("{} on {}", if again { "Run again" } else { "Run" }, devices(run.hosts.len())) };
        let outside = self.scripts.all && self.scripts.picked().is_some_and(|s| s.effect() == Effect::Outside);
        let agree = if outside { "I may share this with that service" } else { "I may test these devices this way" };
        let command = run.command();
        let useful = !run.hosts.is_empty() || (self.scripts.all && self.scripts.picked().is_some_and(|s| s.fits == Fits::Network));
        let shown = command.clone();
        panel.child(top)
            .when_some(self.script_risk().filter(|_| useful), |d, risk| d.child(div().flex_none().p_3().rounded(px(8.)).border_1().border_color(c(EDGE)).flex().gap_3()
                .child(icon("triangle-alert", 18., HOT)).child(div().flex_1().min_w_0().child(risk)
                    .child(checkbox("agree", agree, self.scripts.agreed).mt_2().gap_2().child(agree).on_click(cx.listener(|this, _, _, cx| { this.scripts.agreed = !this.scripts.agreed; cx.notify() }))))))
            .when(useful, |d| d.child(div().flex_none().pl_3().pr_1().py_1().rounded(px(8.)).bg(c(FRAME)).flex().gap_2()
                .child(div().flex_1().min_w_0().py_1().font_family(MONO).text_size(px(12.)).line_height(px(18.)).text_color(c(SOFT)).line_clamp(3).child(shown))
                .child(text_button("copy-script", "Copy command").flex_none().size(px(28.)).justify_center().rounded(px(6.)).hover(|s| s.bg(c(SELECTED))).tooltip(tip(if self.scripts.copied { "Copied" } else { "Copy command" })).child(icon(if self.scripts.copied { "check" } else { "copy" }, 16., SOFT))
                    .on_click(cx.listener(move |this, _, _, cx| { cx.write_to_clipboard(ClipboardItem::new_string(command.clone())); this.scripts.copied = true; cx.notify() })))))
            .child(text_button("run-script", label.clone()).flex_none().h(px(40.)).justify_center().gap_2().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD)
                .when_some(blocked.clone(), |d, why| d.bg(c(RAISED)).text_color(c(DIM)).cursor_default().tooltip(tip(why)))
                .when(blocked.is_none(), |d| d.bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f))).on_click(cx.listener(|this, _, _, cx| this.run_scripts(cx))))
                .child(icon("terminal", 18., if blocked.is_some() { DIM } else { GROUND })).child(label))
            .into_any_element()
    }

    fn check_devices(&self, cx: &mut Context<Self>) -> AnyElement {
        let (s, check) = (&self.scripts, self.scripts.check);
        let empty = vec![];
        let list = s.made.fitting.get(check as usize).unwrap_or(&empty);
        let fits = check.fits();
        let here: HashSet<IpAddr> = list.iter().copied().collect();
        let ports: BTreeSet<u16> = self.net.rows.iter().filter(|r| here.contains(&r.host.addr)).flat_map(|r| r.host.open_ports().filter(|p| fits.takes(p)).map(|p| p.number)).collect();
        let on = list.iter().filter(|a| !s.off.contains(a)).count();
        let title = format!("{} with {} open", devices(list.len()), ports_named(&ports));
        let rows = uniform_list("check-devices", list.len(), cx.processor(|this, range: Range<usize>, _, cx| {
            let (at, s) = (this.scripts.check as usize, &this.scripts);
            range.filter_map(|i| {
                let &addr = s.made.fitting.get(at)?.get(i)?;
                let row = this.net.find(addr)?;
                let answer = s.made.answers[at].get(&addr);
                let (text, color) = match answer { Some((_, a)) => (a.text.clone(), match a.level { Level::Attention => HOT, Level::Unclear => DIM, _ => SOFT }), None => ("Not checked yet".into(), DIM) };
                let name = row.host.display_name();
                let ip = (name != addr.to_string()).then(|| addr.to_string());
                Some(checkbox(("on", i), format!("{name}, {text}"), !s.off.contains(&addr)).w_full().h(px(56.)).pr_3().gap_3().border_b_1().border_color(c(RAISED)).tooltip(tip(match answer { Some((t, a)) => format!("{}. Checked {}", a.text, when(*t, now())), None => "Not checked yet".into() }))
                    .child(div().flex_1().min_w_0()
                        .child(div().flex().gap_3().child(div().flex_1().min_w_0().truncate().font_weight(FontWeight::MEDIUM).child(name)).children(ip.map(|a| div().flex_none().text_color(c(SOFT)).child(a))))
                        .child(div().truncate().text_color(c(color)).child(text)))
                    .on_click(cx.listener(move |this, _, _, cx| { this.scripts.copied = false; if !this.scripts.off.remove(&addr) { this.scripts.off.insert(addr); } cx.notify() })))
            }).collect::<Vec<_>>()
        })).track_scroll(&s.device_scroll).size_full();
        div().flex_1().min_h(px(96.)).flex().flex_col().gap_4()
            .child(div().flex_none().child(div().text_size(px(20.)).line_height(px(26.)).font_weight(FontWeight::MEDIUM).child(check.name())).child(div().mt_1().text_color(c(SOFT)).child(check.how())))
            .child(if list.is_empty() { div().flex_1().text_color(c(SOFT)).child("No device here has a port this check looks at").into_any_element() } else {
                div().flex_1().min_h_0().flex().flex_col()
                    .child(checkbox("all-devices", title.clone(), on == list.len()).flex_none().h(px(36.)).gap_3().border_b_1().border_color(c(RAISED)).child(div().flex_1().min_w_0().truncate().text_color(c(SOFT)).child(title))
                        .on_click(cx.listener(|this, _, _, cx| { let s = &mut this.scripts; s.copied = false; let list = &s.made.fitting[s.check as usize]; if list.iter().any(|a| s.off.contains(a)) { s.off.clear() } else { s.off = list.iter().copied().collect() } cx.notify() })))
                    .child(div().flex_1().min_h_0().relative().child(rows).vertical_scrollbar(&s.device_scroll)).into_any_element()
            }).into_any_element()
    }

    /// What the latest run of the picked script said: whose words, when, and the words if there were any.
    fn outputs(&self, name: &str) -> Vec<(String, i64, Option<String>)> {
        let text = |list: &[(String, String)]| list.iter().filter(|s| s.0 == name).map(|s| s.1.trim_matches('\n').to_string()).collect::<Vec<_>>();
        let mut seen = HashSet::new();
        let mut out = vec![];
        for (i, run) in self.scripts.runs.iter().filter(|r| r.scripts.iter().any(|s| s == name)).enumerate() {
            let whole = text(&run.scan.scripts);
            if i == 0 && (run.hosts.is_empty() || !whole.is_empty()) { out.push(("The network".to_string(), run.at, (!whole.is_empty()).then(|| whole.join("\n")))) }
            let mut hosts: Vec<&IpAddr> = run.hosts.iter().filter(|a| self.scripts.only.is_none_or(|o| o == **a)).collect();
            hosts.sort();
            for &a in hosts {
                if !seen.insert(a) { continue }
                let said = run.scan.hosts.iter().find(|h| h.addr == a).map(|h| {
                    let many = h.ports.iter().filter(|p| p.scripts.iter().any(|s| s.0 == name)).count() > 1;
                    h.ports.iter().flat_map(|p| text(&p.scripts).into_iter().map(move |t| if many { format!("Port {}\n{t}", p.number) } else { t })).chain(text(&h.scripts)).collect::<Vec<_>>().join("\n")
                }).filter(|t| !t.is_empty());
                out.push((self.net.find(a).map(|r| r.host.display_name()).unwrap_or(a.to_string()), run.at, said));
            }
        }
        out.sort_by_key(|o| o.2.is_none());
        out
    }

    fn script_about(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(s) = self.scripts.picked() else { return div().into_any_element() };
        let effect = s.effect();
        let fact = |name: &'static str, value: String, color: u32| div().flex().gap_3().child(div().w(px(72.)).flex_none().text_color(c(SOFT)).child(name)).child(div().flex_1().min_w_0().text_color(c(color)).child(value));
        let looks = match &s.fits {
            Fits::Network => "The network this PC is on, not single devices".into(), Fits::Device => "Any device".into(), Fits::Udp => "Ports over UDP".into(), Fits::AnyPort => "Any open port it recognises".into(),
            Fits::Ports { numbers, services } => if numbers.is_empty() { services.join(", ") } else { let n: Vec<String> = numbers.iter().take(8).map(u16::to_string).collect(); format!("Port {}{}", n.join(", "), if numbers.len() > 8 { " and others" } else { "" }) },
        };
        let label = |name: &'static str| div().mb(px(6.)).text_color(c(SOFT)).child(name);
        let mine = &self.scripts.made.mine;
        let menu = (!mine.is_empty()).then(|| {
            let (view, on) = (cx.entity().downgrade(), self.scripts.on);
            let ticked = mine.iter().filter(|a| self.picked.contains(a)).count();
            let name = |a: &IpAddr| self.net.find(*a).map(|r| r.host.display_name()).unwrap_or(a.to_string());
            let mut items = vec![(RunOn::All, if mine.len() == 1 { name(&mine[0]) } else { format!("All {} it fits", devices(mine.len())) })];
            if ticked > 0 { items.push((RunOn::Ticked, format!("The {} ticked in Devices", if ticked == 1 { "one".into() } else { thousands(ticked) }))) }
            if mine.len() > 1 { items.extend(mine.iter().take(NAMED).map(|a| (RunOn::One(*a), name(a)))) }
            let current = items.iter().find(|i| i.0 == on).map(|i| i.1.clone()).unwrap_or_default();
            div().flex_none().child(label("Run on")).child(Button::new("run-on").outline().w_full().h(px(36.)).label(current).dropdown_caret(true).dropdown_menu(move |menu, _, _| items.iter().cloned().fold(menu.scrollable(true).max_h(px(360.)), |menu, (to, name)| {
                let view = view.clone();
                menu.item(PopupMenuItem::new(name).checked(to == on).on_click(move |_, _, cx| { let _ = view.update(cx, |this, cx| { this.scripts.on = to; this.scripts.copied = false; cx.notify() }); }))
            })))
        });
        let settings = self.scripts.settings.iter().enumerate().map(|(i, x)| div().flex_none().child(div().id(("setting", i)).mb(px(6.)).text_color(c(SOFT)).truncate().when(!x.about.is_empty(), |d| d.tooltip(tip(x.about.clone()))).child(x.name.clone()))
            .child(div().h(px(36.)).px_3().flex().items_center().border_1().border_color(c(EDGE)).rounded(px(8.)).child(Input::new(&x.input).appearance(false).px_0()))).collect::<Vec<_>>();
        let said = self.outputs(&s.name);
        let more = said.len().saturating_sub(WRITTEN);
        let answers = (!said.is_empty()).then(|| div().flex_none().child(label("Answers")).children(said.into_iter().take(WRITTEN).map(|(who, at, text)| div().mb_3()
            .child(div().flex().gap_3().child(div().flex_1().min_w_0().truncate().font_weight(FontWeight::MEDIUM).child(who)).child(div().flex_none().text_size(px(13.)).text_color(c(SOFT)).child(when(at, now()))))
            .child(match text {
                None => div().text_color(c(DIM)).child("Nothing to report"),
                Some(t) => div().mt_1().p_3().rounded(px(8.)).bg(c(FRAME)).font_family(MONO).text_size(px(12.)).line_height(px(18.)).children(t.lines().take(200).map(|l| div().min_h(px(18.)).child(l.to_string()))),
            }))).when(more > 0, |d| d.child(div().text_color(c(SOFT)).child(format!("and {} more", thousands(more))))));
        div().id("about-script").flex_1().min_h(px(96.)).overflow_y_scroll().flex().flex_col().gap_4()
            .child(div().flex_none().child(div().text_size(px(20.)).line_height(px(26.)).font_weight(FontWeight::MEDIUM).child(s.name.clone())).child(div().mt_1().text_color(c(SOFT)).child(s.short().to_string())))
            .child(div().flex_none().flex().flex_col().gap_1().child(fact("Effect", effect.label().into(), if effect.risk().is_some() { HOT } else { TEXT })).child(fact("Looks at", looks, TEXT)).child(fact("Groups", s.groups.iter().map(|g| group_name(g)).collect::<Vec<_>>().join(", "), TEXT)))
            .children(menu).children(answers).children(settings)
            .when(s.about.len() > s.short().len() + 1, |d| d.child(div().flex_none().child(label("In Nmap's own words")).children(s.about.lines().map(|l| div().mb_2().text_color(c(SOFT)).child(l.to_string())))))
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{group_name, ports_named};

    #[test] fn ports_read_as_words() {
        let p = |l: &[u16]| ports_named(&l.iter().copied().collect());
        assert_eq!((p(&[443]), p(&[8080, 80, 443]), p(&[1, 2, 3, 4, 5])), ("port 443".into(), "port 80, 443 or 8080".into(), "a port it looks at".into()));
        assert_eq!((group_name("vuln"), group_name("external"), group_name("odd")), ("Known holes".into(), "Outside services".into(), "odd".into()));
    }
}
