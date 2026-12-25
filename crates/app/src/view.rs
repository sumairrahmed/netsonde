use crate::{changes_view::Changes, frame, new_scan_view::Draft, picker, reports_view::Reports, scans_view::Scans, scripts_view::{ScriptJob, Scripts}, settings_view::Prefs, icons::{icon, kind_icon}, label_view::Writing, map_view::Map, networks::recognise, theme::{*, px}};
use gpui_kit::component::{button::Button, input::{Input, InputEvent, InputState}, menu::{DropdownMenu as _, PopupMenuItem}, scroll::ScrollableElement as _, tooltip::Tooltip};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::{COMPARED, Change, Expected, Labels, Plan, Profile, Scan, ScanType, Target, display_command};
use netsonde_engine::{Event, LocalNet, ScanHandle, find_nmap, load_vendors, local_networks, start, start_scripts, sweepable};
use netsonde_model::{GROUPS, Network, SHOWN, Settings, SocketState, duration, now, sample, since_label, when};
use netsonde_store::{Site, Store};
use std::{collections::{HashMap, HashSet}, net::IpAddr, ops::Range, path::PathBuf, sync::mpsc::Receiver, time::Duration};

/// Scans loaded: those in the chart, and enough before them for the oldest to be compared with.
const HISTORY: u32 = (SHOWN + COMPARED) as u32;
const MAX_LINES: usize = 5000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum View { List, Services, Map, Changes, Scans, Scripts, Reports, New, Settings }

pub struct Running { _handle: ScanHandle, events: Receiver<Event>, pub plan: Plan, name: String, phase: String, percent: f32, found: usize, devices: HashSet<IpAddr>, command: Option<String>, cancelling: bool,
    /// The PC changed to another network, so what was found is worth nothing.
    pub strayed: bool,
    /// What it found by now, and whether that is shown in place of the last results.
    so_far: Option<Scan>,
    show: bool,
    /// Set when scripts are running and not a scan.
    pub job: Option<ScriptJob>,
}

impl Running { pub fn stop(&mut self) { self._handle.cancel(); self.cancelling = true } }

pub struct Netsonde {
    pub store: Option<Store>,
    pub sample: bool,
    /// What is shown and what the scan button scans.
    pub target: Target,
    /// Addresses its scans leave out, with those that Settings leaves out everywhere.
    pub exclude: Option<Target>,
    /// Those left out of this target only.
    pub left_here: Option<Target>,
    pub settings: Settings,
    pub prefs: Prefs,
    /// Names the person gave to networks.
    pub names: HashMap<Target, String>,
    /// Names and notes the person gave to devices, and the one being written.
    pub labels: Labels,
    pub writing: Option<Writing>,
    pub details_scroll: ScrollHandle,
    /// The networks this PC is on now, and every network it knows, by number.
    pub nets: Vec<LocalNet>,
    pub sites: HashMap<u32, Site>,
    pub known: Vec<(Target, i64)>,
    pub picking: bool,
    pub entry: Entity<InputState>,
    /// The person said they may scan the public addresses they typed.
    pub allowed: bool,
    pub net: Network,
    scan_id: Option<i64>,
    /// An earlier scan being looked at, instead of the latest.
    pub showing: Option<i64>,
    pub scans: Scans,
    pub changes: Changes,
    pub reports: Reports,
    pub scripts: Scripts,
    /// Changes still to review, from every scan that is kept.
    pub left: usize,
    last_type: ScanType,
    /// The scan being put together on the New scan screen.
    pub draft: Draft,
    /// Scan types the person saved.
    pub types: Vec<ScanType>,
    pub view: View,
    pub last_device_view: View,
    query: Entity<InputState>,
    pub search: String,
    pub group: Option<&'static str>,
    pub changed_only: bool,
    shown: Vec<usize>,
    pub selected: Option<IpAddr>,
    pub port: Option<u16>,
    pub picked: HashSet<IpAddr>,
    /// What the scan button does.
    pub profile: ScanType,
    pub running: Option<Running>,
    pub updates: crate::updates::Updates,
    /// The devices on show are those of the scan that is running.
    pub live: bool,
    pub message: Option<String>,
    /// Something that went well, said in the bar below.
    pub notice: Option<String>,
    pub lines: Vec<SharedString>,
    output_open: bool,
    pub map: Map,
    /// Only these, after coming from a group on the map.
    pub only: Option<(String, HashSet<IpAddr>)>,
    list_scroll: UniformListScrollHandle,
    line_scroll: UniformListScrollHandle,
    _search: Subscription,
    _entry: Subscription,
}

pub fn text_button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    div().id(id).role(Role::Button).aria_label(label).tab_index(0).cursor_pointer().flex().items_center()
        .focus_visible(|s| s.shadow(vec![BoxShadow { color: c(LIME), offset: point(px(0.), px(0.)), blur_radius: px(0.), spread_radius: px(2.), inset: false }]))
}

pub fn tip(text: impl Into<SharedString>) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text = text.into();
    move |w, cx| Tooltip::new(text.clone()).build(w, cx)
}

const LATER: &str = "Not built yet";

impl Netsonde {
    pub fn new(store: Option<Store>, sample: Option<usize>, view: View, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let query = cx.new(|cx| InputState::new(window, cx).placeholder("Name, address or port:445"));
        let _search = cx.subscribe(&query, |this, input, event: &InputEvent, cx| if matches!(event, InputEvent::Change) {
            this.search = input.read(cx).value().to_string();
            // The search is for devices, so it shows them.
            if matches!(this.view, View::Scans | View::Scripts | View::Reports) && !this.search.is_empty() { this.show(this.last_device_view, cx) } else { this.refilter(cx) }
        });
        let entry = cx.new(|cx| InputState::new(window, cx).placeholder("10.0.0.0/24, 10.0.0.5-20 or 10.0.0.5"));
        let _entry = cx.subscribe(&entry, |this, _, event: &InputEvent, cx| match event {
            InputEvent::Change => { this.allowed = false; cx.notify() }
            InputEvent::PressEnter { .. } => this.choose_typed(cx),
            _ => {}
        });
        // Start where the last scan was.
        let mut nets = if sample.is_some() { vec![] } else { local_networks(false) };
        let old = store.as_ref().and_then(|s| { let e = s.place_old_scans().err(); recognise(s, &mut nets); e });
        let sites = store.as_ref().and_then(|s| s.sites().ok()).unwrap_or_default();
        let known = store.as_ref().and_then(|s| s.targets().ok()).unwrap_or_default();
        let last = known.first().map(|k| k.0.clone()).unwrap_or(Target::this_pc());
        // Away from there, on the network this PC is on now.
        let here = nets.iter().find(|n| n.site != 0).and_then(|n| n.target());
        let target = if last.site() != 0 && !nets.iter().any(|n| n.site == last.site()) { here.unwrap_or(last) } else { last };
        let types = store.as_ref().and_then(|s| s.scan_types().ok()).unwrap_or_default();
        let (settings, names) = store.as_ref().map(|s| (s.settings().unwrap_or_default(), s.names().unwrap_or_default())).unwrap_or_default();
        let settings = Settings::read(&settings);
        let labels = store.as_ref().and_then(|s| s.labels().ok()).unwrap_or_default();
        netsonde_model::use_24_hours(settings.clock24);
        if let Some(nmap) = settings.nmap.clone().filter(|p| p.is_file()).or_else(find_nmap) { load_vendors(&nmap) }
        let profile = settings.scan_type(&types);
        let mut reports = Reports::default();
        reports.sheet(settings.sheet);
        let prefs = Prefs::new(&settings, window, cx);
        let mut this = Self {
            target, exclude: None, left_here: None, settings, prefs, names, labels, writing: None, details_scroll: ScrollHandle::new(), types, draft: Draft::new(window, cx), nets, sites, known, picking: false, entry, allowed: false, _entry,
            message: (store.is_none() && sample.is_none()).then(|| "The file for scan history could not be opened or made, so nothing will be kept".into()).or(old.map(|e| format!("Older scans could not be sorted by network: {e}"))),
            store, sample: sample.is_some(), net: Network::empty(), scan_id: None, showing: None, scans: Scans::default(), changes: Changes::default(), reports, scripts: Scripts::new(window, cx), left: 0, notice: None, last_type: Profile::Services.into(), view,
            last_device_view: if view == View::Services { view } else { View::List },
            query, search: String::new(), group: None, changed_only: false, shown: vec![], selected: None, port: None, picked: HashSet::new(),
            profile, running: None, updates: Default::default(), live: false, lines: vec![], output_open: false, map: Map::default(), only: None,
            list_scroll: UniformListScrollHandle::new(), line_scroll: UniformListScrollHandle::new(), _search,
        };
        match sample {
            Some(n) => { this.net = sample::network(n); this.after_load(cx); this.load_scans(cx) }
            None => { this.load_places(); this.reload(cx) }
        }
        if sample.is_none() { Self::watch_nets(cx); Self::watch_updates(cx) }
        if view == View::Reports { this.load_reports(cx) }
        if view == View::Scripts { this.load_scripts(cx); this.make_scripts(cx) }
        if view == View::New { this.new_scan(window, cx) }
        if view == View::Settings { this.open_settings(window, cx) }
        this
    }

    pub fn reload(&mut self, cx: &mut Context<Self>) {
        let Some(store) = &self.store else { return };
        match store.recent(&self.target, self.showing, HISTORY) {
            Ok(records) => {
                self.scan_id = records.last().map(|r| r.id);
                if let Some(r) = records.last() { self.last_type = ScanType { name: r.profile.clone(), options: r.options.clone() } }
                let expected = self.scan_id.and_then(|id| store.expected(id).ok()).unwrap_or_default();
                let scans: Vec<Scan> = records.into_iter().map(|r| r.scan).collect();
                self.net = Network::from_scans(&scans, &expected, &self.settings.rules());
            }
            Err(e) => self.message = Some(format!("Scan history could not be read: {e}")),
        }
        match store.left_out(&self.target) {
            Ok(e) => { self.exclude = self.settings.left_out(&self.target, e.clone()); self.left_here = e }
            Err(e) => self.message = Some(format!("What to leave out could not be read: {e}")),
        }
        self.scans.total = store.count(&self.target).unwrap_or_default();
        self.live = false;
        self.count_nets();
        // What is left to review comes from all of them, whatever is on screen.
        self.load_scans(cx);
        self.after_load(cx);
        if self.wants_live() { self.load_live(cx) }
    }

    pub fn after_load(&mut self, cx: &mut Context<Self>) {
        if self.showing.is_none() { self.net.wait(&self.changes.log) }
        if self.selected.is_none_or(|a| self.net.find(a).is_none()) {
            self.selected = self.net.rows.iter().find(|r| r.hot()).or(self.net.rows.first()).map(|r| r.host.addr);
            self.port = None;
        }
        if self.writing.as_ref().is_some_and(|w| Some(w.host.addr) != self.selected) { self.keep_label(cx) }
        self.refilter(cx);
    }

    /// Lists and the map follow a running scan. Reports and scripts need results that are complete.
    fn wants_live(&self) -> bool {
        self.showing.is_none() && matches!(self.view, View::List | View::Services | View::Map) && self.running.as_ref().is_some_and(|r| r.job.is_none() && r.show && r.so_far.is_some() && r.plan.target == self.target)
    }

    fn load_live(&mut self, cx: &mut Context<Self>) {
        let Some(scan) = self.running.as_ref().and_then(|r| r.so_far.as_ref()) else { return };
        let last = std::mem::replace(&mut self.net, Network::empty());
        self.net = Network::live(scan, &self.settings.rules(), last);
        self.live = true;
        self.name_devices();
        self.net.wait(&self.changes.log);
        // The one selected may only not have been found yet.
        if self.selected.is_none() { self.selected = self.net.rows.first().map(|r| r.host.addr) }
        self.refilter(cx);
    }

    /// Changes between what the running scan found and the last results that are complete.
    fn follow(&mut self, yes: bool, cx: &mut Context<Self>) {
        if let Some(r) = &mut self.running { r.show = yes }
        self.reload(cx);
    }

    /// Whether the scan that is running is one of the network on show.
    pub fn scans_this(&self) -> bool { self.running.as_ref().is_some_and(|r| r.plan.target == self.target) }

    /// Says what is on show while a scan runs, if there is something else to see.
    fn live_notice(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let r = self.running.as_ref().filter(|r| r.job.is_none() && r.so_far.is_some() && self.scans_this() && self.showing.is_none() && matches!(self.view, View::List | View::Services | View::Map))?;
        let (text, button) = if r.show { ("Results of the running scan. Changes are worked out at the end".to_string(), "Show last results") } else { ("The last results. A new scan is running".to_string(), "Follow the scan") };
        let (follow, earlier) = (!r.show, self.scans.total > 0);
        Some(div().flex_none().h(px(44.)).pl_4().pr_2().flex().items_center().gap_3().rounded(px(8.)).bg(c(SELECTED))
            .child(icon("radar", 18., LIME)).child(div().flex_1().min_w_0().truncate().child(text))
            .when(earlier, |d| d.child(text_button("follow", button).flex_none().h(px(28.)).px_3().rounded(px(6.)).bg(c(RAISED)).hover(|s| s.bg(c(EDGE))).child(button).on_click(cx.listener(move |this, _, _, cx| this.follow(follow, cx))))))
    }

    pub fn refilter(&mut self, cx: &mut Context<Self>) {
        self.shown = self.net.filter(&self.search, self.group, self.changed_only);
        if let Some((_, only)) = &self.only { self.shown.retain(|&i| only.contains(&self.net.rows[i].host.addr)) }
        if self.view != View::Services { self.shown.sort_by_key(|&i| { let r = &self.net.rows[i]; r.changes.is_empty() && !r.hot() }) }
        if self.on_reports() { self.make_reports() }
        if self.on_scripts() { self.make_scripts(cx) }
        cx.notify();
    }

    pub fn select(&mut self, addr: IpAddr, cx: &mut Context<Self>) {
        if self.writing.as_ref().is_some_and(|w| w.host.addr != addr) { self.keep_label(cx) }
        if self.selected != Some(addr) { self.details_scroll.set_offset(point(px(0.), px(0.))) }
        self.selected = Some(addr);
        self.port = None;
        cx.notify();
    }

    /// Screens where neither the device search nor the scan button has a use.
    fn own_controls(&self) -> bool { self.on_new_scan() || self.on_scripts() || self.on_reports() || self.on_settings() }
    fn on_devices(&self) -> bool { matches!(self.view, View::List | View::Services) }

    pub fn show(&mut self, view: View, cx: &mut Context<Self>) {
        self.view = view;
        if matches!(view, View::List | View::Services) { self.last_device_view = view }
        if !matches!(view, View::List | View::Services | View::Map) { self.keep_label(cx) }
        if matches!(view, View::Scans | View::Changes) { self.load_scans(cx) }
        if view == View::Reports { self.load_reports(cx) }
        if view == View::Scripts { self.load_scripts(cx) }
        if self.wants_live() != self.live { return self.reload(cx) }
        self.refilter(cx);
    }

    /// Goes to an earlier scan, or back to the latest with `None`.
    pub fn show_scan(&mut self, id: Option<i64>, cx: &mut Context<Self>) {
        (self.showing, self.notice) = (id, None);
        self.reload(cx);
    }

    /// Shows these devices in the list, until that is taken back.
    pub fn show_only(&mut self, name: String, list: Vec<IpAddr>, cx: &mut Context<Self>) {
        self.only = Some((name, list.into_iter().collect()));
        (self.group, self.changed_only) = (None, false);
        self.show(View::List, cx);
    }

    fn accept(&mut self, cx: &mut Context<Self>) {
        let Some(addr) = self.selected else { return };
        let Some(row) = self.net.find(addr) else { return };
        let on = !row.expected();
        let mut marks = vec![];
        if !row.changes.is_empty() {
            let mut changes = if on { row.changes.clone() } else { vec![] };
            // Another device may have left this address, and a mark on that stays.
            if self.net.gone_hosts.iter().any(|h| h.addr == addr) && !self.net.gone_left.contains(&addr) { changes.push(Change::Gone) }
            marks.push((self.scan_id, addr, changes));
        }
        if on && row.waiting > 0 {
            // What earlier scans found about the device goes along.
            let log = &self.changes.log;
            let waiting: Vec<usize> = (0..log.events.len()).filter(|&i| { let e = &log.events[i]; e.scan != log.latest() && !e.expected && log.tracks[e.track].now == Some(addr) }).collect();
            marks.extend(self.marks_for(&waiting, true));
        }
        self.mark(marks, cx);
    }

    /// Saves which changes are expected, for a scan and a device at a time, and shows it everywhere.
    pub fn mark(&mut self, marks: Vec<(Option<i64>, IpAddr, Vec<Change>)>, cx: &mut Context<Self>) {
        let saved: Vec<(i64, IpAddr, Vec<Change>)> = marks.iter().filter_map(|m| Some((m.0?, m.1, m.2.clone()))).collect();
        if let Some(store) = &self.store && let Err(e) = store.set_expected(&saved) {
            self.message = Some(format!("That could not be saved: {e}"));
            return cx.notify();
        }
        let latest = self.changes.log.scans.last().map(|s| s.0);
        for (id, addr, expected) in &marks {
            // The sample's own network has no id; it is the latest scan of its history.
            let id = id.or(latest.filter(|_| self.sample));
            if id == self.scan_id || (self.sample && id == latest) {
                if let Some(row) = self.net.rows.iter_mut().find(|r| r.host.addr == *addr) { row.marked = row.changes.iter().copied().filter(|ch| expected.contains(ch)).collect() }
                self.net.gone_left.retain(|a| a != addr);
                if self.net.gone_hosts.iter().any(|h| h.addr == *addr) && !expected.contains(&Change::Gone) { self.net.gone_left.push(*addr) }
            }
            let log = &mut self.changes.log;
            if let Some(at) = log.scans.iter().position(|s| Some(s.0) == id) { for e in log.events.iter_mut().filter(|e| e.scan == at && e.addr == *addr) { e.expected = expected.contains(&e.change) } }
        }
        // A list being read right now may have missed these marks.
        if self.scans.loading { self.load_scans(cx) }
        self.count_left(cx);
    }

    /// The nmap chosen in Settings, or the one found in the usual places.
    pub fn nmap(&self) -> Option<PathBuf> { self.settings.nmap.clone().filter(|p| p.is_file()).or_else(find_nmap) }

    pub fn scan(&mut self, kind: ScanType, cx: &mut Context<Self>) {
        if self.running.is_some() || self.sample { return }
        let Some(nmap) = self.nmap() else {
            self.message = Some("Nmap was not found. Install it from nmap.org, then try again".into());
            return cx.notify();
        };
        // It may have changed since the last look.
        self.take_nets(local_networks(false), cx);
        if let Some(why) = self.away(&self.target) { self.message = Some(why); return cx.notify() }
        if kind.options.needs_rights() && self.prefs_know_nmap() && let Some(why) = self.no_rights() { self.message = Some(why.into()); return cx.notify() }
        self.lines.clear();
        (self.message, self.notice) = (None, None);
        let plan = Plan { target: self.target.clone(), exclude: self.exclude.clone(), options: kind.options };
        match start(&nmap, &plan, self.settings.ask, self.settings.fast) {
            Err(e) => self.message = Some(e),
            Ok((handle, events)) => {
                self.running = Some(Running { _handle: handle, events, plan, name: kind.name, phase: "Starting".into(), percent: 0., found: 0, devices: HashSet::new(), command: None, cancelling: false, strayed: false, so_far: None, show: true, job: None });
                Self::watch(cx);
            }
        }
        cx.notify();
    }

    /// Looks at what nmap reports until it is over.
    fn watch(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_millis(100)).await;
            if !this.update(cx, |this, cx| this.drain(cx)).unwrap_or(false) { break }
        }).detach();
    }

    /// Runs scripts in place of a scan. Only one of either runs at a time.
    pub fn begin_scripts(&mut self, job: ScriptJob, cx: &mut Context<Self>) {
        if self.running.is_some() || self.sample { return }
        self.take_nets(local_networks(false), cx);
        if let Some(why) = self.away(&self.target) { self.message = Some(why); return cx.notify() }
        self.lines.clear();
        (self.message, self.notice) = (None, None);
        match self.nmap().ok_or_else(|| "Nmap was not found. Install it from nmap.org, then try again".to_string()).and_then(|nmap| start_scripts(&nmap, job.run())) {
            Err(e) => self.message = Some(e),
            Ok((handle, events)) => {
                let plan = Plan { target: self.target.clone(), exclude: None, options: self.profile.options.clone() };
                self.running = Some(Running { _handle: handle, events, plan, name: job.label().into(), phase: "Starting".into(), percent: 0., found: 0, devices: HashSet::new(), command: Some(job.run().command()), cancelling: false, strayed: false, so_far: None, show: true, job: Some(job) });
                Self::watch(cx);
            }
        }
        cx.notify();
    }

    fn cancel(&mut self, cx: &mut Context<Self>) {
        if let Some(run) = &mut self.running { run.stop(); cx.notify() }
    }

    /// Takes in whatever the scan reported since the last look. Returns false once the scan is over.
    fn drain(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(run) = &mut self.running else { return false };
        let (mut changed, mut fresh) = (false, false);
        while let Ok(event) = run.events.try_recv() {
            changed = true;
            match event {
                Event::Line(line) => if self.lines.len() < MAX_LINES { self.lines.push(line.into()) },
                Event::Command(command) => run.command = Some(command),
                Event::SoFar(scan) => { run.so_far = Some(*scan); fresh = true }
                Event::OpenPort(addr, _) => { run.found += 1; run.devices.insert(addr); }
                Event::Progress { phase, percent } => {
                    run.phase = match phase.as_str() { "Connect Scan" => "Checking ports".into(), "Service scan" => "Identifying services".into(), "NSE" => "Running checks".into(), "Ping Scan" => "Looking for devices".into(), p if p.contains("DNS") => "Looking up names".into(), _ => phase };
                    run.percent = percent.clamp(0., 100.);
                }
                Event::Finished(result) => {
                    if !self.lines.is_empty() { self.line_scroll.scroll_to_item(self.lines.len() - 1, ScrollStrategy::Bottom) }
                    // The last look may be some seconds old.
                    self.take_nets(local_networks(false), cx);
                    let Some(run) = &self.running else { return false };
                    if run.strayed {
                        self.running = None;
                        if self.live { self.reload(cx) }
                        self.message = Some("This PC changed to another network, so the scan was stopped and nothing was saved".into());
                        cx.notify();
                        return false;
                    }
                    let (plan, name, stopped) = (run.plan.clone(), run.name.clone(), run.cancelling);
                    if let Some(job) = self.running.take().and_then(|r| r.job) {
                        self.finish_scripts(job, &plan.target, result, stopped, cx);
                        cx.notify();
                        return false;
                    }
                    // Whatever became of it, what it had so far is not to stay.
                    let (here, stale) = (plan.target == self.target, std::mem::take(&mut self.live));
                    match result {
                        Ok(f) if f.scan.complete && !here => {
                            match self.store.as_ref().map(|s| s.save(&plan, &f.scan, &name, &f.xml, &f.neighbors)) {
                                Some(Err(e)) => self.message = Some(format!("The scan could not be saved: {e}")),
                                _ => self.notice = Some(format!("The scan of {} is finished. Click the network at the top to open it", self.name_of(&plan.target))),
                            }
                            self.known = self.store.as_ref().and_then(|s| s.targets().ok()).unwrap_or_default();
                            self.count_nets();
                        }
                        Ok(f) if f.scan.complete => {
                            if let Some(store) = &self.store {
                                if let Err(e) = store.save(&plan, &f.scan, &name, &f.xml, &f.neighbors) { self.message = Some(format!("The scan could not be saved: {e}")) }
                                self.showing = None;
                                self.scans.tidy = true;
                                self.scans.picked = None;
                                self.reload(cx);
                            } else {
                                self.net = Network::from_scans(&[f.scan], &Expected::default(), &self.settings.rules());
                                self.name_devices();
                                self.after_load(cx);
                            }
                            self.last_type = ScanType { name, options: plan.options };
                        }
                        _ if stale => { self.reload(cx); self.message = Some(match result { Err(e) if !stopped => format!("The scan failed: {e}"), Ok(ref f) if !f.cancelled && !stopped => "Nmap stopped before the scan was finished. Open the output to see why".into(), _ => "Scan cancelled. Nothing was saved".into() }) }
                        Ok(f) if f.cancelled || stopped => self.message = Some("Scan cancelled. Nothing was saved".into()),
                        Ok(_) => self.message = Some("Nmap stopped before the scan was finished. Open the output to see why".into()),
                        Err(_) if stopped => self.message = Some("Scan cancelled. Nothing was saved".into()),
                        Err(e) => self.message = Some(format!("The scan failed: {e}")),
                    }
                    cx.notify();
                    return false;
                }
            }
        }
        if fresh && self.wants_live() { self.load_live(cx) }
        if changed {
            if !self.lines.is_empty() { self.line_scroll.scroll_to_item(self.lines.len() - 1, ScrollStrategy::Bottom) }
            cx.notify();
        }
        true
    }

    fn scan_label(&self) -> &'static str {
        if self.sample { "Scan network" } else if self.target.is_this_pc() { "Scan this PC" } else if self.target.count() == 1 { "Scan device" } else { "Scan network" }
    }

    /// Checks every port of one device, opened as a scan of its own so that it does not replace the network's results.
    fn scan_deeper(&mut self, cx: &mut Context<Self>) {
        let Some(IpAddr::V4(addr)) = self.selected else { return };
        self.choose(Target::single(addr).at(self.target.site()), cx);
        self.scan(Profile::AllPorts.at(self.settings.speed), cx);
    }


    fn header(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let name = if self.sample { "Sample network".into() } else { self.name_of(&self.target) };
        let range = if self.sample { "192.168.10.0/24".into() } else if name == self.target.to_string() { picker::addresses(&self.target) } else { self.target.to_string() };
        let scanned = if self.live { "scanning now".into() } else { self.net.started.map(|t| format!("scanned {}", when(t, now()))).unwrap_or("not scanned yet".into()) };
        let off = self.sample || self.running.is_some();
        let away = self.away(&self.target);
        let idle = off || away.is_some();
        let wifi = self.nets.iter().any(|n| n.wireless && n.target().as_ref() == Some(&self.target));
        let active = window.is_window_active();
        div().id("header").window_control_area(WindowControlArea::Drag).h(px(64.)).flex_none().pl_5().flex().items_center().gap_5().bg(c(FRAME)).border_b_1().border_color(c(LINE))
            .child(img("brand/icon-128.png").size(px(26.)).flex_none())
            .child(text_button("network", format!("{name}, choose what to scan")).occlude().min_w_0().max_w(px(320.)).h(px(36.)).ml(px(-12.)).px_3().gap_3().rounded(px(8.)).text_size(px(16.)).font_weight(FontWeight::SEMIBOLD).when(!active, |d| d.text_color(c(DIM)))
                .when(self.picking, |d| d.bg(c(SELECTED))).when(!self.sample, |d| d.hover(|s| s.bg(c(SELECTED)))).when(self.sample, |d| d.cursor_default())
                .child(icon(if !self.sample && self.target.is_this_pc() { "monitor" } else if wifi { "wifi" } else { "network" }, 20., SOFT)).child(div().min_w_0().truncate().child(name))
                .when(!self.sample, |d| d.child(icon("chevron-down", 16., SOFT)))
                .on_click(cx.listener(|this, _, window, cx| this.toggle_picker(window, cx))))
            .child(div().flex_1().min_w_0().truncate().text_color(c(if active { SOFT } else { DIM })).child(format!("{range}, {scanned}{}{}", if away.is_some() && !self.nets.iter().any(|n| n.site == self.target.site()) { ", not connected" } else { "" }, match self.exclude.as_ref().map(|e| self.target.shared(e)) { None | Some(0) => String::new(), Some(1) => ", 1 address left out".into(), Some(n) => format!(", {} addresses left out", thousands(n as usize)) })))
            .when(!self.own_controls(), |d| d.child(div().occlude().w(px(260.)).flex_none().h(px(36.)).px_3().flex().items_center().gap_2().border_1().border_color(c(EDGE)).rounded(px(8.))
                .child(icon("search", 18., SOFT)).child(div().flex_1().min_w_0().child(Input::new(&self.query).appearance(false).cleanable(true).px_0()))))
            .when(!self.own_controls(), |d| d.child(text_button("scan", self.scan_label()).occlude().flex_none().h(px(36.)).px_4().gap_2().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD)
                .when(idle, |d| d.bg(c(RAISED)).text_color(c(DIM)).cursor_default())
                .when_some(away.clone().filter(|_| !off), |d, why| d.tooltip(tip(why)))
                .when(!idle, |d| d.bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f))))
                .when(self.sample, |d| d.tooltip(tip("Start Netsonde without --sample to scan this PC")))
                .when(self.running.is_some(), |d| d.tooltip(tip("Only one scan runs at a time for now")))
                .on_click(cx.listener(|this, _, _, cx| this.scan(this.profile.clone(), cx)))
                .child(icon("radar", 18., if idle { DIM } else { GROUND })).child(self.scan_label())))
            .child(frame::controls(window))
    }

    fn nav(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let on_map = self.view == View::Map;
        let item = |id: &'static str, name: &'static str, glyph: &'static str, on: bool, count: Option<usize>| {
            text_button(id, name).h(px(36.)).px_3().gap_3().rounded(px(8.)).when(on, |d| d.bg(c(SELECTED)).font_weight(FontWeight::MEDIUM)).when(!on, |d| d.text_color(c(SOFT)).hover(|s| s.bg(c(PANEL))))
                .child(icon(glyph, 18., if on { LIME } else { SOFT })).child(div().flex_1().child(name)).children(count.map(thousands))
        };
        div().w(px(208.)).flex_none().px_3().py_4().bg(c(FRAME)).flex().flex_col().gap_1()
            .child(item("nav-devices", "Devices", "monitor", self.on_devices(), Some(self.net.rows.len())).on_click(cx.listener(|this, _, _, cx| this.show(this.last_device_view, cx))))
            .child(item("nav-map", "Map", "map", on_map, None).on_click(cx.listener(|this, _, _, cx| this.show(View::Map, cx))))
            .child(item("nav-changes", "Changes", "history", self.on_changes(), (self.left > 0).then_some(self.left)).on_click(cx.listener(|this, _, _, cx| this.show(View::Changes, cx))))
            .child(item("nav-scans", "Scans", "radar", self.on_scans() || self.on_new_scan(), (self.scans.total > 0).then_some(self.scans.total)).on_click(cx.listener(|this, _, _, cx| this.show(View::Scans, cx))))
            .child(item("nav-scripts", "Scripts", "terminal", self.on_scripts(), None).on_click(cx.listener(|this, _, _, cx| this.open_scripts(None, cx))))
            .child(item("nav-reports", "Reports", "file-text", self.on_reports(), None).on_click(cx.listener(|this, _, _, cx| { this.reports.chosen(false); this.show(View::Reports, cx) })))
            .child(div().flex_1()).when(self.update_there(), |d| d.child(item("nav-update", "Update available", "download", false, None).text_color(c(TEXT)).on_click(cx.listener(|this, _, window, cx| this.open_updates(window, cx)))))
            .child(item("nav-settings", "Settings", "settings", self.on_settings(), None).on_click(cx.listener(|this, _, window, cx| this.open_settings(window, cx))))
    }

    fn profile_menu(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (view, current) = (cx.entity().downgrade(), self.profile.clone());
        // Settings of one's own have no other place to be chosen from, so they are listed while in use.
        let mut types = self.all_types();
        if !types.contains(&current) { types.push(current.clone()) }
        Button::new("profile").outline().h(px(36.)).label(current.name.clone()).dropdown_caret(true).tooltip("What the next scan looks at").dropdown_menu(move |menu, _, _| {
            types.iter().cloned().fold(menu, |menu, t| {
                let view = view.clone();
                menu.item(PopupMenuItem::new(t.name.clone()).checked(t == current).on_click(move |_, _, cx| { let _ = view.update(cx, |this, cx| { this.profile = t.clone(); cx.notify() }); }))
            })
        })
    }

    fn type_menu(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (view, current) = (cx.entity().downgrade(), self.group);
        Button::new("types").outline().h(px(36.)).label(current.unwrap_or("All types")).dropdown_caret(true).dropdown_menu(move |menu, _, _| {
            std::iter::once(None).chain(GROUPS.into_iter().map(Some)).fold(menu, |menu, g| {
                let view = view.clone();
                menu.item(PopupMenuItem::new(g.unwrap_or("All types")).checked(g == current).on_click(move |_, _, cx| { let _ = view.update(cx, |this, cx| { this.group = g; this.refilter(cx) }); }))
            })
        })
    }

    fn title(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let on_map = self.view == View::Map;
        div().flex_none().h(px(36.)).flex().items_center().gap_2()
            .child(div().flex_1().font_family(DISPLAY).text_size(px(28.)).line_height(px(36.)).font_weight(FontWeight::MEDIUM).child(match self.view { View::Map => "Map", View::Changes => "Changes", View::Scans => "Scans", View::Scripts => "Scripts", View::Reports => "Reports", View::New => "New scan", View::Settings => "Settings", _ => "Devices" }))
            .when(on_map && self.net.rows.len() > 1, |d| d.child(self.map_controls(cx)))
            .when(self.on_changes(), |d| d.child(self.changes_controls(window, cx)))
            .when(self.on_scripts(), |d| d.child(self.scripts_controls(cx)))
            .when((self.on_devices() || on_map) && !self.net.rows.is_empty(), |d| { let n = self.ticked().len(); d.child(text_button("export", "Export").h(px(36.)).px_3().gap_2().border_1().border_color(c(EDGE)).rounded(px(8.)).hover(|s| s.bg(c(PANEL)))
                .tooltip(tip(match n { 0 => "Make a report of these results".into(), 1 => "Make a report of the ticked device".into(), n => format!("Make a report of the {n} ticked devices") })).child(icon("download", 18., TEXT)).child(if n > 0 { format!("Export {n}") } else { "Export".into() }).on_click(cx.listener(|this, _, _, cx| this.export(cx)))) })
            .when(!self.own_controls() && !self.on_changes(), |d| d.child(self.profile_menu(cx))
                .child(text_button("new-scan", "New scan").h(px(36.)).px_3().gap_2().border_1().border_color(c(EDGE)).rounded(px(8.)).hover(|s| s.bg(c(PANEL))).tooltip(tip("Choose what to scan, what to leave out and how")).child(icon("plus", 18., TEXT)).child("New scan")
                    .on_click(cx.listener(|this, _, window, cx| this.new_scan(window, cx)))))
    }

    fn summary(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let hist = &self.net.history[self.net.history.len().saturating_sub(SHOWN)..];
        let peak = hist.iter().map(|h| h.1).max().unwrap_or(0).max(1) as f32;
        let last = hist.len().saturating_sub(1);
        let caption = match hist { [.., (_, n)] => format!("{n} in {} scan", if self.showing.is_some() { "this" } else { "the latest" }), [] => String::new() };
        let bars = hist.iter().enumerate().map(|(i, &(t, n))| {
            div().id(("bar", i)).flex_1().h_full().flex().items_end().tooltip(tip(format!("{}: {n} {}", when(t, now()), if n == 1 { "change" } else { "changes" })))
                .child(div().w_full().h(if n == 0 { px(2.) } else { px(76. * n as f32 / peak) }).bg(c(if i == last { LIME } else { EDGE })))
        });
        let line = |name: &'static str, n: usize| div().flex().justify_between().child(div().text_color(c(SOFT)).child(name)).child(n.to_string());
        let left = if self.showing.is_some() { self.net.changes_left() } else { self.left };
        let head: SharedString = if self.net.before.is_none() { "Nothing to compare yet".into() } else if left == 0 { "Nothing to review".into() } else { format!("{left} {} to review", if left == 1 { "change" } else { "changes" }).into() };
        let earlier = self.showing.is_none() && left > self.net.changes_left();
        div().flex_none().flex().gap_3()
            .child(div().flex_grow(1.).flex_basis(relative(0.62)).min_w_0().h(px(172.)).px_5().py_4().rounded(px(12.)).bg(c(PANEL)).flex().flex_col()
                .child(div().flex().gap_3().justify_between().child(div().flex_1().min_w_0().truncate().text_size(px(15.)).font_weight(FontWeight::MEDIUM).child("Changes found in each scan")).child(div().text_size(px(13.)).text_color(c(SOFT)).child(caption)))
                .child(if hist.is_empty() {
                    div().flex_1().flex().items_center().text_color(c(SOFT)).child("Shown from the second scan on").into_any_element()
                } else { div().mt_4().h(px(76.)).flex().gap_2().children((hist.len()..SHOWN).map(|_| div().flex_1())).children(bars).into_any_element() })
                .when_some(hist.first().zip(hist.last()), |d, (a, b)| d.child(div().mt_2().flex().justify_between().text_size(px(13.)).text_color(c(SOFT))
                    .child(if hist.len() > 1 { since_label(a.0, now()) } else { String::new() }).child(since_label(b.0, now())))))
            .child(div().flex_grow(1.).flex_basis(relative(0.34)).min_w_0().h(px(172.)).px_5().py_4().rounded(px(12.)).bg(c(PANEL)).flex().flex_col().gap_2()
                .child(div().mb_1().flex().justify_between().child(if left == 0 { div().text_size(px(15.)).font_weight(FontWeight::MEDIUM).child(head).into_any_element() } else {
                        text_button("review", format!("{head}, show them")).text_size(px(15.)).font_weight(FontWeight::MEDIUM).text_color(c(HOT)).hover(|s| s.text_color(c(TEXT))).tooltip(tip("Show them in Changes")).child(head).on_click(cx.listener(|this, _, _, cx| this.show(View::Changes, cx))).into_any_element()
                    }).when(earlier, |d| d.child(div().text_size(px(13.)).text_color(c(SOFT)).child("Latest scan"))))
                .child(line("Ports opened", self.net.opened)).child(line("Ports closed", self.net.closed)).child(line("New devices", self.net.new_devices)).child(line("Devices gone", self.net.gone).id("gone").tooltip(tip(if self.settings.gone == 1 { "Counted when a scan does not find a device".to_string() } else { format!("Counted once a device has been missing for {} scans in a row", self.settings.gone) }))))
    }

    fn filters(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tab = |id: &'static str, name: &'static str, glyph: &'static str, view: View, cx: &mut Context<Self>| {
            let on = self.view == view;
            text_button(id, name).aria_selected(on).h(px(28.)).px_3().gap_2().rounded(px(5.)).when(on, |d| d.bg(c(RAISED))).when(!on, |d| d.text_color(c(SOFT)))
                .child(icon(glyph, 16., if on { TEXT } else { SOFT })).child(name).on_click(cx.listener(move |this, _, _, cx| this.show(view, cx)))
        };
        div().flex_none().flex().items_center().gap_3().child(self.type_menu(cx))
            .child(checkbox("changed-only", "Changed only", self.changed_only).gap_2().child("Changed only").on_click(cx.listener(|this, _, _, cx| { this.changed_only = !this.changed_only; this.refilter(cx) })))
            .when_some(self.only.as_ref(), |d, (name, _)| d.child(text_button("only", format!("Only {name}, show all again")).min_w_0().h(px(36.)).pl_3().pr_2().gap_2().rounded(px(8.)).bg(c(SELECTED)).hover(|s| s.bg(c(RAISED))).tooltip(tip("Show all devices again"))
                .child(div().min_w_0().truncate().child(format!("Only {name}"))).child(icon("x", 14., SOFT)).on_click(cx.listener(|this, _, _, cx| { this.only = None; this.refilter(cx) }))))
            .child(div().flex_1())
            .child(div().p(px(3.)).flex().border_1().border_color(c(EDGE)).rounded(px(8.)).child(tab("tab-list", "List", "list", View::List, cx)).child(tab("tab-services", "Services", "grid-3x3", View::Services, cx)))
    }

    fn list(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let head = |w: f32, name: String| div().w(relative(w)).flex_none().pr_2().truncate().child(name);
        div().flex_1().min_h_0().flex().flex_col()
            .child(div().flex_none().h(px(36.)).pr_4().flex().items_center().text_color(c(SOFT)).border_b_1().border_color(c(LINE)).child(div().w(px(44.)).flex_none())
                .child(div().flex_1().min_w_0().flex().child(head(0.27, "Device".into())).child(head(0.20, "System".into())).child(head(0.27, "Open ports".into())).child(head(0.26, "Changes".into()))))
            .child(div().flex_1().min_h_0().relative().child(uniform_list("devices", self.shown.len(), cx.processor(|this, range: Range<usize>, _, cx| range.map(|n| this.list_row(n, cx)).collect::<Vec<_>>())).track_scroll(&self.list_scroll).size_full())
                .vertical_scrollbar(&self.list_scroll))
    }

    fn list_row(&self, n: usize, cx: &mut Context<Self>) -> AnyElement {
        let i = self.shown[n];
        let r = &self.net.rows[i];
        let (addr, hot, on) = (r.host.addr, r.hot(), self.selected == Some(r.host.addr));
        let picked = self.picked.contains(&addr);
        // Changed ports are always among the few shown.
        let mut ports: Vec<_> = r.sockets.iter().collect();
        ports.sort_by_key(|s| s.state == SocketState::Open);
        ports.truncate(5);
        // Long numbers take the room of others; "2 more" has to fit as well.
        while ports.len() > 1 && ports.iter().map(|s| s.port.to_string().len() * 8 + 12).sum::<usize>() + if r.sockets.len() > ports.len() { 50 } else { 0 } > 222 { ports.pop(); }
        ports.sort_by_key(|s| s.port);
        let more = r.sockets.len() - ports.len();
        div().id(("row", i)).role(Role::Row).aria_label(format!("{}, {}, {}", r.host.table_name(), addr, r.note())).aria_selected(on).tab_index(0)
            .h(px(49.)).w_full().pr_4().flex().items_center().border_b_1().border_color(c(LINE)).cursor_pointer()
            .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL)))).focus_visible(|s| s.bg(c(RAISED)))
            .on_click(cx.listener(move |this, _, _, cx| this.select(addr, cx)))
            .child(checkbox(("pick", i), format!("Select {}", r.host.table_name()), picked).w(px(44.)).h_full().flex_none().justify_center()
                .on_click(cx.listener(move |this, _, _, cx| { cx.stop_propagation(); if !this.picked.remove(&addr) { this.picked.insert(addr); } cx.notify() })))
            .child(div().flex_1().min_w_0().flex().items_center()
                .child(div().w(relative(0.27)).flex_none().pr_3().flex().items_center().gap_3().child(icon(kind_icon(r.host.kind), 20., if hot { HOT } else { SOFT }))
                    .child(div().min_w_0().child(div().truncate().font_weight(FontWeight::MEDIUM).child(r.host.table_name())).child(div().text_size(px(13.)).line_height(px(16.)).text_color(c(SOFT)).truncate().child(match r.host.table_extra() { Some(e) => format!("{addr}, {e}"), None => addr.to_string() }))))
                .child(div().w(relative(0.20)).flex_none().pr_3().truncate().text_color(c(SOFT)).child(r.host.os.clone().unwrap_or("Not identified".into())))
                .child(div().w(relative(0.27)).flex_none().pr_2().flex().gap_3().overflow_hidden().whitespace_nowrap()
                    .children(ports.into_iter().map(|s| div().text_color(c(match s.state { SocketState::Open => TEXT, SocketState::New => HOT, SocketState::Closed => DIM })).when(s.state == SocketState::Closed, |d| d.line_through()).child(s.port.to_string())))
                    .when(r.host.quiet || self.net.ports_checked == 0, |d| d.child(div().text_color(c(SOFT)).child(if self.live { "Checking" } else { "Not checked" })))
                    .when(!r.host.quiet && self.net.ports_checked > 0 && r.sockets.is_empty(), |d| d.child(div().text_color(c(SOFT)).child("None found")))
                    .when(more > 0, |d| d.child(div().text_color(c(SOFT)).child(format!("{more} more")))))
                .child(div().w(relative(0.26)).flex_none().truncate().text_color(c(if hot { HOT } else { SOFT })).child(r.note())))
            .into_any_element()
    }

    fn services(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (cols, total) = self.net.columns(&self.shown, 10);
        let hidden = total - cols.len();
        let ports: Vec<u16> = cols.iter().map(|c| c.0).collect();
        div().flex_1().min_h_0().flex().flex_col()
            .child(div().flex_none().h(px(56.)).pr_4().flex().items_end().pb_2().border_b_1().border_color(c(LINE)).child(div().w(px(174.)).flex_none().text_color(c(SOFT)).child("Device"))
                .children(cols.into_iter().map(|(p, name)| div().flex_1().min_w_0().text_center().child(div().font_weight(FontWeight::MEDIUM).child(p.to_string())).child(div().truncate().text_size(px(13.)).text_color(c(SOFT)).child(if name.is_empty() { "unknown".into() } else { name })))))
            .child(div().flex_1().min_h_0().relative().child(uniform_list("services", self.shown.len(), cx.processor(move |this, range: Range<usize>, _, cx| range.map(|n| this.service_row(n, &ports, cx)).collect::<Vec<_>>())).track_scroll(&self.list_scroll).size_full())
                .vertical_scrollbar(&self.list_scroll))
            .when(hidden > 0, |d| d.child(div().flex_none().py_2().text_color(c(SOFT)).child(format!("{hidden} more ports are not shown here. Select a device to see all of its ports"))))
    }

    fn service_row(&self, n: usize, ports: &[u16], cx: &mut Context<Self>) -> AnyElement {
        let i = self.shown[n];
        let r = &self.net.rows[i];
        let (addr, on) = (r.host.addr, self.selected == Some(r.host.addr));
        div().id(("service", i)).role(Role::Row).aria_label(r.host.table_name()).aria_selected(on).tab_index(0).h(px(33.)).w_full().pr_4().flex().items_center().border_b_1().border_color(c(LINE)).cursor_pointer()
            .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL)))).focus_visible(|s| s.bg(c(RAISED)))
            .on_click(cx.listener(move |this, _, _, cx| this.select(addr, cx)))
            .child(div().w(px(174.)).flex_none().pl_2().pr_2().flex().items_center().gap_3().child(icon(kind_icon(r.host.kind), 18., if r.hot() { HOT } else { SOFT })).child(div().min_w_0().truncate().child(r.host.table_name())))
            .children(ports.iter().map(|&p| {
                let cell = div().flex_1().min_w_0().h_full().mx(px(1.)).flex().items_center().justify_center().text_size(px(13.)).font_weight(FontWeight::SEMIBOLD);
                match r.sockets.iter().find(|s| s.port == p).map(|s| s.state) {
                    Some(SocketState::Open) => cell.bg(c(OPEN_CELL)),
                    Some(SocketState::New) => cell.bg(c(HOT)).text_color(c(GROUND)).child("New"),
                    Some(SocketState::Closed) => cell.border_1().border_color(c(HOT)).text_color(c(HOT)).child("Closed"),
                    None => cell,
                }
            }))
            .into_any_element()
    }

    fn empty(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let running = self.scans_this();
        let other = self.running.as_ref().filter(|_| !running).map(|r| format!("It can start once the scan of {} is finished", self.name_of(&r.plan.target)));
        let away = self.away(&self.target).filter(|_| !running).or(other);
        let (local, name) = (self.target.is_this_pc(), self.name_of(&self.target));
        let headline = if running { format!("Scanning {}", if local { "this PC".into() } else { name }) } else if self.net.started.is_some() { "No devices answered".into() } else { format!("{name} has not been scanned yet") };
        let text = if !running && self.net.started.is_some() { "They may be switched off, or on a network this PC cannot reach" }
            else if local { "Nmap checks which ports on this computer answer, and what is behind them" }
            else { "Nmap looks for devices, then checks which of their ports answer" };
        div().flex_1().flex().flex_col().items_center().justify_center().gap_2()
            .child(icon("radar", 40., if running { LIME } else { SOFT }))
            .child(div().mt_2().text_size(px(20.)).line_height(px(28.)).font_weight(FontWeight::MEDIUM).child(headline))
            .child(div().text_color(c(SOFT)).child(away.clone().unwrap_or(text.into())))
            .when(!running && away.is_none(), |d| d.child(text_button("first-scan", self.scan_label()).mt_4().h(px(40.)).px_5().gap_2().rounded(px(8.)).bg(c(LIME)).text_color(c(GROUND)).font_weight(FontWeight::SEMIBOLD).hover(|s| s.bg(c(0xc4f03f)))
                .child(icon("radar", 18., GROUND)).child(self.scan_label()).on_click(cx.listener(|this, _, _, cx| this.scan(this.profile.clone(), cx)))))
    }

    fn details(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let panel = div().id("details").w(px(304.)).flex_none().h_full().bg(c(PANEL)).overflow_y_scroll().track_scroll(&self.details_scroll);
        let Some(r) = self.selected.and_then(|a| self.net.find(a)) else {
            return panel.p_6().text_color(c(SOFT)).child(if self.net.rows.is_empty() { "Device details appear here after a scan" } else { "Select a device to see its details" });
        };
        let (h, hot) = (&r.host, r.hot());
        let writing = self.writing.as_ref().filter(|w| w.host.addr == h.addr);
        let color = if hot { HOT } else { LIME };
        let current = r.sockets.iter().find(|s| Some(s.port) == self.port).or_else(|| r.sockets.iter().find(|s| s.state != SocketState::Open)).or(r.sockets.first());
        let title = h.display_name();
        let kind = if h.is_this_pc() { format!("Seen from the inside, at {}", h.addr) } else if h.private() && (h.kind == netsonde_core::Kind::Unknown || h.name.is_none() && h.given.is_none()) { "Uses a private address".into() } else { h.kind.label().to_string() };
        let fact = |name: &'static str, value: Option<String>| value.map(|v| div().flex().gap_3().child(div().w(px(72.)).flex_none().text_color(c(SOFT)).child(name)).child(div().flex_1().min_w_0().child(v)));
        let action = |id: &'static str, name: String, glyph: &'static str| text_button(id, name.clone()).h(px(40.)).gap_3().rounded(px(6.)).child(icon(glyph, 18., SOFT)).child(name);
        let later = |id: &'static str, name: &'static str, glyph: &'static str| div().id(id).h(px(40.)).flex().items_center().gap_3().text_color(c(OFF)).tooltip(tip(LATER)).child(icon(glyph, 18., OFF)).child(name);
        let rule = || div().mt_5().border_t_1().border_color(c(RAISED));

        panel.child(div().p_6().pt_5().flex().flex_col()
            .child(div().flex().items_center().gap_4().child(icon(kind_icon(h.kind), 36., color))
                .child(div().min_w_0().child(div().text_size(px(20.)).line_height(px(24.)).font_weight(FontWeight::MEDIUM).child(title)).child(div().text_color(c(SOFT)).child(kind))))
            .children(writing.map(|w| self.label_form(w, cx)))
            .children(h.note.as_ref().filter(|_| writing.is_none()).map(|n| div().mt_4().flex().gap_3().child(div().pt(px(2.)).flex_none().child(icon("pencil", 16., SOFT))).child(div().flex_1().min_w_0().children(n.lines().map(|l| div().min_h(px(10.)).child(l.to_string()))))))
            .child(div().mt_4().text_size(px(15.)).line_height(px(22.)).text_color(c(if hot { HOT } else { SOFT })).child(r.sentence(now())))
            .when(r.sockets.is_empty(), |d| d.child(div().mt_5().text_color(c(SOFT)).child(if self.live && (h.quiet || self.net.ports_checked == 0) { "Its ports are still being checked" } else if self.net.ports_checked == 0 { "This scan only looked for devices, so no ports were checked" } else if h.quiet { "It is on the network but did not answer Nmap, so its ports were not checked" } else { "No open ports found" })))
            .child(div().mt_5().flex().flex_wrap().gap_2().children(r.sockets.iter().map(|s| {
                let (p, on) = (s.port, current.is_some_and(|c| c.port == s.port));
                let tone = match s.state { SocketState::Open => LIME, SocketState::New => HOT, SocketState::Closed => OFF };
                text_button(("socket", p as usize), format!("Port {p} {}", s.service)).aria_selected(on).flex_col().justify_center().w(px(58.)).h(px(74.)).border_1().rounded(px(8.)).border_color(c(if on { 0x5b626b } else { PANEL })).when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(SELECTED))))
                    .child(icon("ethernet-port", 32., tone)).child(div().mt_1().font_weight(FontWeight::MEDIUM).text_color(c(match s.state { SocketState::Open => TEXT, SocketState::New => HOT, SocketState::Closed => DIM })).child(p.to_string()))
                    .on_click(cx.listener(move |this, _, _, cx| { this.port = Some(p); cx.notify() }))
            })))
            .when_some(current, |d, s| d.child(div().mt_3().child(div().font_weight(FontWeight::MEDIUM).child(format!("{}{}, {}", s.port, if s.service.is_empty() { if self.live { String::new() } else { " unknown".into() } } else { format!(" {}", s.service) }, match s.state { SocketState::Open => "open", SocketState::New => "new", SocketState::Closed => "closed" })))
                .child(div().text_color(c(SOFT)).child(s.detail.clone())).children(s.scripts.iter().map(report))))
            .when(!h.scripts.is_empty(), |d| d.child(div().mt_4().child(div().font_weight(FontWeight::MEDIUM).child("Checks on the device")).children(h.scripts.iter().map(report))))
            .child(rule().pt_4().flex().flex_col().gap_2()
                .children(fact("Address", Some(h.addr.to_string()))).children(fact("Hostname", h.hostname.clone())).children(fact("Own name", h.name.clone().filter(|n| h.given.is_some() && Some(n) != h.hostname.as_ref()))).children(fact("MAC", h.mac.clone()))
                .children(fact("Vendor", h.vendor.clone().or(h.private().then(|| "Hidden by a private address".into())).or(h.mac.as_ref().filter(|_| !self.sample).map(|_| "Not in this Nmap's list".into()))))
                .children(fact("Made by", h.maker.clone().filter(|m| Some(m) != h.vendor.as_ref()))).children(fact("Model", h.model.clone()))
                .children(fact("System", Some(h.os.clone().unwrap_or("Not identified".into()))))
                .children(fact("Offers", Some(h.offers().join(", ")).filter(|o| !o.is_empty()).map(|o| o[..1].to_uppercase() + &o[1..]))).children(fact("Web page", h.clue(netsonde_core::About::Title).map(String::from))).children(fact("Group", h.clue(netsonde_core::About::Group).map(String::from)))
                    .children(fact("Told by", Some(h.told_by().join(", ")).filter(|t| !t.is_empty())))
                    .when(h.private(), |d| d.child(div().mt_1().text_color(c(SOFT)).child("Phones and laptops make up an address so that nobody can follow them. When it changes, the same device shows up as a new one.")))
                    .when(h.vendor.as_deref().is_some_and(netsonde_core::makes_chips), |d| d.child(div().mt_1().text_color(c(SOFT)).child("The vendor made the network chip, not necessarily the device."))))
            .child(rule().pt_2().flex().flex_col()
                .when(!r.changes.is_empty() || r.waiting > 0, |d| d.child(action("accept", if r.expected() { "Marked as expected".into() } else { "Mark as expected".into() }, "check").when(r.expected(), |d| d.text_color(c(LIME))).on_click(cx.listener(|this, _, _, cx| this.accept(cx)))))
                .child(if matches!((h.addr, &self.exclude), (IpAddr::V4(a), Some(e)) if e.contains(a)) {
                    div().id("deeper").h(px(40.)).flex().items_center().gap_3().text_color(c(OFF)).tooltip(tip("This address is left out of scans")).child(icon("scan-search", 18., OFF)).child("Scan in depth").into_any_element()
                } else if let Some(why) = self.away(&self.target) {
                    div().id("deeper").h(px(40.)).flex().items_center().gap_3().text_color(c(OFF)).tooltip(tip(why)).child(icon("scan-search", 18., OFF)).child("Scan in depth").into_any_element()
                } else if self.sample || self.running.is_some() { later("deeper", "Scan in depth", "scan-search").into_any_element() } else {
                    action("deeper", "Scan in depth".into(), "scan-search").tooltip(tip(if h.addr.is_loopback() { "Checks all 65,535 ports. That usually takes a minute or two" } else { "Checks all 65,535 ports of this device, as a scan of its own. Usually a few minutes; a device that keeps silent takes longer, and so does gentle speed" })).on_click(cx.listener(|this, _, _, cx| this.scan_deeper(cx))).into_any_element()
                })
                .child(action("script", "Run a script".into(), "terminal").on_click(cx.listener(|this, _, _, cx| this.open_scripts(this.selected, cx)))).child(later("trace", "Trace the route", "route"))
                .when(writing.is_none(), |d| d.child(action("note", if h.given.is_some() || h.note.is_some() { "Change name and note" } else { "Add a name or note" }.into(), "pencil").on_click(cx.listener(|this, _, window, cx| this.write_label(window, cx)))))))
    }

    fn output(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div().flex_none().h(px(200.)).px_5().py_2().bg(c(FRAME)).border_t_1().border_color(c(LINE)).font_family(MONO).text_size(px(13.)).text_color(c(SOFT)).relative()
            .child(if self.lines.is_empty() { div().child("Nmap's output appears here while a scan runs").into_any_element() } else {
                uniform_list("output", self.lines.len(), cx.processor(|this, range: Range<usize>, _, _| range.map(|i| div().h(px(20.)).whitespace_nowrap().child(this.lines[i].clone())).collect::<Vec<_>>())).track_scroll(&self.line_scroll).size_full().into_any_element()
            })
            .vertical_scrollbar(&self.line_scroll)
    }

    fn scan_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        // A scan of another network says which one it is.
        let elsewhere = self.running.as_ref().filter(|_| !self.scans_this()).map(|r| r.plan.target.clone());
        let (text, color) = match (&self.running, &self.message) {
            (Some(r), _) if r.cancelling => (if r.job.is_some() { "Stopping".into() } else { "Stopping the scan".into() }, TEXT),
            (Some(r), _) if r.job.is_some() => (format!("{}: {}", r.name, r.phase.to_lowercase()), TEXT),
            (Some(r), _) => (if r.found == 0 { r.phase.clone() } else {
                let ports = format!("{}, {} open {}", r.phase, r.found, if r.found == 1 { "port" } else { "ports" });
                if r.plan.target.count() == 1 { format!("{ports} so far") } else { format!("{ports} on {} {} so far", r.devices.len(), if r.devices.len() == 1 { "device" } else { "devices" }) }
            }, TEXT),
            (None, Some(m)) => (m.clone(), HOT),
            (None, None) if self.notice.is_some() => (self.notice.clone().unwrap_or_default(), TEXT),
            (None, None) if self.sample => ("Sample data, nothing was scanned".into(), SOFT),
            (None, None) => (match self.net.took { Some(s) => format!("{} scan took {}", if self.showing.is_some() { "This" } else { "Last" }, duration(s)), None => "Ready".into() }, SOFT),
        };
        let text = match &elsewhere { Some(t) if self.running.is_some() => format!("{}: {}", self.name_of(t), text), _ => text };
        let planned = |options: &netsonde_core::Options| display_command(&Plan { target: self.target.clone(), exclude: self.exclude.clone(), options: options.clone() }, sweepable(&self.target, &self.nets).is_some(), self.settings.fast && options.ports_first());
        let command = match &self.running {
            Some(r) => r.command.clone().unwrap_or_else(|| planned(&r.plan.options)),
            None => self.net.command.clone().unwrap_or_else(|| planned(if self.net.started.is_some() { &self.last_type.options } else { &self.profile.options })),
        };
        div().h(px(45.)).flex_none().px_5().flex().items_center().gap_4().bg(c(FRAME)).border_t_1().border_color(c(LINE))
            .child(icon("radar", 18., if self.running.is_some() { LIME } else { SOFT })).child(div().id("status").role(Role::Status).aria_label(text.clone()).font_weight(FontWeight::MEDIUM).text_color(c(color)).child(text))
            .when_some(self.running.as_ref(), |d, r| d.child(div().w(px(144.)).h(px(4.)).bg(c(RAISED)).child(div().h_full().w(relative(r.percent / 100.)).bg(c(LIME)))))
            .child(div().flex_1().min_w_0().truncate().font_family(MONO).text_size(px(13.)).text_color(c(SOFT)).when(!self.sample && (self.running.is_some() || (!self.on_scripts() && self.notice.is_none())), |d| d.child(command)))
            .when(!self.sample, |d| d.child(text_button("output", "Show Nmap output").h(px(28.)).px_3().gap_2().rounded(px(8.)).text_color(c(SOFT)).hover(|s| s.bg(c(PANEL))).child(icon("terminal", 16., SOFT)).child(if self.output_open { "Hide output" } else { "Show output" })
                .on_click(cx.listener(|this, _, _, cx| { this.output_open = !this.output_open; cx.notify() }))))
            .when_some(elsewhere, |d, t| d.child(text_button("go-there", "Open the network being scanned").h(px(28.)).px_3().gap_2().border_1().border_color(c(EDGE)).rounded(px(8.)).hover(|s| s.bg(c(PANEL))).child("Open it").on_click(cx.listener(move |this, _, _, cx| this.choose(t.clone(), cx)))))
            .when(self.running.is_some(), |d| d.child(text_button("cancel", "Cancel").h(px(28.)).px_3().gap_2().border_1().border_color(c(EDGE)).rounded(px(8.)).hover(|s| s.bg(c(PANEL))).child(icon("x", 16., TEXT)).child("Cancel")
                .on_click(cx.listener(|this, _, _, cx| this.cancel(cx)))))
    }
}

/// What one of nmap's scripts said.
fn report((name, text): &(String, String)) -> Div {
    div().mt_2().text_size(px(13.)).line_height(px(18.)).child(div().text_color(c(SOFT)).child(name.clone())).children(text.lines().map(|l| div().child(l.to_string())))
}

pub fn thousands(n: usize) -> String {
    let s = n.to_string();
    s.char_indices().flat_map(|(i, ch)| (i > 0 && (s.len() - i) % 3 == 0).then_some(',').into_iter().chain([ch])).collect()
}

pub fn checkbox(id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool) -> Stateful<Div> {
    text_button(id, label).role(Role::CheckBox).aria_toggled(if on { Toggled::True } else { Toggled::False })
        .child(div().size(px(16.)).flex().items_center().justify_center().rounded(px(4.)).border_1().border_color(c(if on { LIME } else { OFF })).when(on, |d| d.bg(c(LIME)).child(icon("check", 14., GROUND))))
}


impl Render for Netsonde {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.fit(window, cx);
        let main = div().flex_1().min_w_0().h_full().px_6().pt_4().pb_2().flex().flex_col().gap_4().child(self.title(window, cx)).when(!self.on_scans() && !self.on_new_scan() && !self.on_changes() && !self.on_settings(), |d| d.children(self.earlier_notice(cx)).children(self.live_notice(cx)));
        let main = if self.on_new_scan() {
            main.child(self.new_scan_form(cx))
        } else if self.on_settings() {
            main.child(self.settings_body(window, cx))
        } else if self.on_changes() && (self.sample || self.scans.total > 0 || !self.net.rows.is_empty()) {
            main.child(self.changes_body(window, cx))
        } else if self.on_scans() && (self.sample || self.scans.total > 0) {
            main.child(self.scans_table(cx))
        } else if self.on_scripts() && !self.net.rows.is_empty() {
            main.child(self.scripts_body(window, cx))
        } else if self.on_reports() && (!self.net.rows.is_empty() || self.reports.any_saved()) {
            main.child(self.reports_body(window, cx))
        } else if self.net.rows.is_empty() {
            main.child(self.empty(cx))
        } else if self.view == View::Map {
            main.child(self.map_view(cx))
        } else {
            let none = self.shown.is_empty();
            main.child(self.summary(cx)).child(self.filters(cx)).child(if none {
                div().flex_1().text_color(c(SOFT)).child("No devices match. Try part of a name, or a port such as port:22").into_any_element()
            } else if self.view == View::List { self.list(cx).into_any_element() } else { self.services(cx).into_any_element() })
        };
        div().size_full().flex().flex_col().bg(c(GROUND)).text_color(c(TEXT)).font_family(FONT).text_size(px(14.)).line_height(px(20.))
            .child(self.header(window, cx))
            .child(div().flex_1().min_h_0().flex().child(self.nav(cx)).child(main).child(if self.on_new_scan() { self.new_scan_summary(cx) } else if self.on_settings() { self.settings_details(cx) } else if self.on_changes() { self.change_details(cx) } else if self.on_scans() { self.scan_details(cx) } else if self.on_scripts() { self.script_details(cx) } else if self.on_reports() { self.report_details(cx) } else { self.details(cx).into_any_element() }))
            .when(self.output_open && !self.sample, |d| d.child(self.output(cx)))
            .child(self.scan_bar(cx))
            .when(self.picking, |d| d.child(self.picker(cx)))
    }
}
