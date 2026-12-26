//! The New scan screen: where to scan, what to leave out and how, with the command it comes down to.
//! Nothing is sent until Start is pressed.
use crate::{icons::icon, picker::addresses, theme::{*, px}, view::{Netsonde, View, checkbox, text_button, thousands, tip}};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::{Every, Schedule, UDP_PORTS, Options, Part, Plan, Ports, Profile, ScanType, Scripts, Speed, Target, command_parts};
use netsonde_engine::sweepable;
use netsonde_model::{duration, now, plans::rhythm, when};
use netsonde_store::Run;

const OWN: &str = "Your own settings";
const NAME_MAX: usize = 40;

/// The scan being put together.
pub struct Draft {
    /// Addresses, networks and ranges, each checked when it was added.
    scan: Vec<String>,
    out: Vec<String>,
    options: Options,
    /// Earlier scans of what is entered now, the latest of each kind.
    runs: Vec<Run>,
    scan_input: Entity<InputState>,
    out_input: Entity<InputState>,
    list_input: Entity<InputState>,
    name_input: Entity<InputState>,
    scan_error: Option<String>,
    out_error: Option<String>,
    list_error: Option<String>,
    name_error: Option<String>,
    allowed: bool,
    copied: bool,
    naming: bool,
    /// Set if it is to start by itself, with the time and the day of the week.
    every: Option<Every>,
    time_input: Entity<InputState>,
    /// The parts of the command that belong to the setting under the pointer.
    lit: &'static [Part],
    _events: Vec<Subscription>,
}

impl Draft {
    pub fn new(window: &mut Window, cx: &mut Context<Netsonde>) -> Self {
        let mut input = |hint: &'static str| cx.new(|cx| InputState::new(window, cx).placeholder(hint));
        let (scan_input, out_input, list_input, name_input, time_input) = (input("Add address or range"), input("Add address"), input("22, 80, 8000-8100"), input("Name"), input("12:00"));
        let _events = vec![
            cx.subscribe_in(&scan_input, window, |this, _, e: &InputEvent, window, cx| match e {
                InputEvent::Change => { (this.draft.scan_error, this.draft.allowed, this.draft.copied) = (None, false, false); cx.notify() }
                InputEvent::PressEnter { .. } => { this.add_typed(true, window, cx); }
                _ => {}
            }),
            cx.subscribe_in(&out_input, window, |this, _, e: &InputEvent, window, cx| match e {
                InputEvent::Change => { (this.draft.out_error, this.draft.copied) = (None, false); cx.notify() }
                InputEvent::PressEnter { .. } => { this.add_typed(false, window, cx); }
                _ => {}
            }),
            cx.subscribe_in(&list_input, window, |this, _, e: &InputEvent, _, cx| if matches!(e, InputEvent::Change) { this.read_list(cx) }),
            cx.subscribe_in(&time_input, window, |_, _, e: &InputEvent, _, cx| if matches!(e, InputEvent::Change) { cx.notify() }),
            cx.subscribe_in(&name_input, window, |this, _, e: &InputEvent, _, cx| match e {
                InputEvent::Change => { this.draft.name_error = None; cx.notify() }
                InputEvent::PressEnter { .. } => this.save_type(cx),
                _ => {}
            }),
        ];
        Self {
            scan: vec![], out: vec![], options: Profile::Services.options(), runs: vec![], scan_input, out_input, list_input, name_input,
            scan_error: None, out_error: None, list_error: None, name_error: None, allowed: false, copied: false, naming: false, every: None, time_input, lit: &[], _events,
        }
    }
}

/// Everything entered in one field: what was added, and what is typed but not added yet.
fn entered(added: &[String], input: &Entity<InputState>, cx: &App) -> Result<Option<Target>, String> {
    let text = format!("{} {}", added.join(" "), input.read(cx).value());
    if text.trim_matches([' ', ',', '\t']).is_empty() { Ok(None) } else { Target::parse(&text).map(Some) }
}

fn day(ts: i64) -> String {
    let text = when(ts, now());
    match text.split(" at ").next() { Some("today") | None => "today".into(), Some(d) => format!("on {d}") }
}

fn about(o: &Options) -> String {
    let ports = match &o.ports {
        Ports::None => return "Who is on the network, without checking ports".into(),
        Ports::Common100 => "The 100 most common ports".into(),
        Ports::Common1000 => "1,000 ports".into(),
        Ports::All => "All 65,535 ports".into(),
        Ports::List(l) => format!("{} {}", if l.contains([',', '-']) { "Ports" } else { "Port" }, l.replace(',', ", ")),
    };
    let more = [o.udp.then_some("UDP services"), o.versions.then_some("what is running behind them"), match o.scripts { Scripts::None => None, Scripts::Standard => Some("standard checks"), Scripts::Weaknesses => Some("known weaknesses") },
        match o.speed { Speed::Gentle => Some("gentle"), Speed::Normal => Some("normal speed"), Speed::Fast => None }];
    std::iter::once(ports).chain(more.into_iter().flatten().map(String::from)).collect::<Vec<_>>().join(", ")
}

/// Hard to guess: the keys of each hasher are random.
fn new_uid() -> String { use std::hash::{BuildHasher, Hasher}; format!("{:016x}", std::hash::RandomState::new().build_hasher().finish()) }

type Pick = Box<dyn Fn(&mut Netsonde, &mut Window, &mut Context<Netsonde>)>;

impl Netsonde {
    /// Opens the screen with the network on show, what is left out of it, and the chosen scan type.
    pub fn new_scan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for input in [&self.draft.scan_input, &self.draft.out_input] { input.clone().update(cx, |i, cx| i.set_value("", window, cx)) }
        let options = self.profile.options.clone();
        self.fill_draft(cx);
        self.set_options(options, window, cx);
        // Whether nmap's driver works decides what can be chosen here.
        if !self.sample { self.ask_nmap(cx) }
        self.show(View::New, cx);
    }

    /// Opens the screen for one device, with nothing sent yet.
    pub fn new_scan_of(&mut self, addr: std::net::Ipv4Addr, window: &mut Window, cx: &mut Context<Self>) {
        self.new_scan(window, cx);
        (self.draft.scan, self.draft.out) = (vec![addr.to_string()], vec![]);
        self.targets_changed(cx);
    }

    pub fn fill_draft(&mut self, cx: &mut Context<Self>) {
        let words = |t: &Target| t.words().map(String::from).collect::<Vec<_>>();
        let (scan, out) = if self.sample { (vec!["192.168.10.0/24".into()], vec!["192.168.10.30-32".into()]) } else { (words(&self.target), self.left_here.as_ref().map(words).unwrap_or_default()) };
        let d = &mut self.draft;
        (d.scan, d.out, d.scan_error, d.out_error, d.allowed, d.naming, d.every, d.lit) = (scan, out, None, None, false, false, None, &[]);
        self.targets_changed(cx);
    }

    /// Looks up what is known about the addresses now entered. What was left out of them before is left out again,
    /// so that nobody has to remember it.
    fn targets_changed(&mut self, cx: &mut Context<Self>) {
        let d = &mut self.draft;
        (d.allowed, d.copied) = (false, false);
        d.runs.clear();
        if self.sample { d.runs.push(Run { options: Profile::Services.options(), started: now() - 600, took: Some(41) }) }
        let target = Target::parse(&self.draft.scan.join(" ")).map(|t| self.placed(t));
        let d = &mut self.draft;
        if let (Some(store), Ok(target)) = (&self.store, target) {
            d.runs = store.runs(&target).unwrap_or_default();
            if let Ok(Some(saved)) = store.left_out(&target) { for w in saved.words() { if !d.out.iter().any(|o| o == w) { d.out.push(w.into()) } } }
        }
        cx.notify();
    }

    /// Adds what is typed in a field. Returns false if it cannot be understood.
    fn add_typed(&mut self, scan: bool, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let d = &mut self.draft;
        let (list, input, error) = if scan { (&mut d.scan, d.scan_input.clone(), &mut d.scan_error) } else { (&mut d.out, d.out_input.clone(), &mut d.out_error) };
        let text = input.read(cx).value();
        if text.trim().is_empty() { return true }
        // Checked together with the rest, because the whole has a size limit.
        match Target::parse(&text).and_then(|t| Target::parse(&format!("{} {t}", list.join(" "))).map(|_| t)) {
            Err(e) => { *error = Some(e); cx.notify(); false }
            Ok(t) => {
                for w in t.words() { if !list.iter().any(|l| l == w) { list.push(w.into()) } }
                input.update(cx, |i, cx| i.set_value("", window, cx));
                if scan { self.targets_changed(cx) } else { cx.notify() }
                true
            }
        }
    }

    fn set_options(&mut self, options: Options, window: &mut Window, cx: &mut Context<Self>) {
        if let Ports::List(l) = &options.ports { let text = l.replace(',', ", "); self.draft.list_input.update(cx, |i, cx| i.set_value(text, window, cx)); }
        (self.draft.options, self.draft.list_error, self.draft.copied, self.draft.naming) = (options, None, false, false);
        cx.notify();
    }

    fn read_list(&mut self, cx: &mut Context<Self>) {
        let read = Ports::parse(&self.draft.list_input.read(cx).value());
        self.draft.copied = false;
        match read { Ok(p) => (self.draft.options.ports, self.draft.list_error) = (p, None), Err(e) => self.draft.list_error = Some(e) }
        cx.notify();
    }

    pub fn all_types(&self) -> Vec<ScanType> { self.settings.types(&self.types) }

    fn draft_type(&self) -> ScanType {
        let options = self.draft.options.clone();
        let name = if self.draft.list_error.is_some() { None } else { self.all_types().into_iter().find(|t| t.options == options).map(|t| t.name) };
        ScanType { name: name.unwrap_or(OWN.into()), options }
    }

    /// The scan as entered, or why it cannot start.
    fn draft_plan(&self, cx: &App) -> Result<Plan, String> {
        let d = &self.draft;
        let target = entered(&d.scan, &d.scan_input, cx).map_err(|_| "Check the address you are adding")?.ok_or("Add something to scan")?;
        let target = self.placed(target);
        let exclude = entered(&d.out, &d.out_input, cx).map_err(|_| "Check the address you are leaving out")?;
        if d.list_error.is_some() && matches!(d.options.ports, Ports::List(_)) { return Err("Check the list of ports".into()) }
        // What Settings leaves out everywhere cannot be brought back here.
        let exclude = self.settings.left_out(&target, exclude);
        Ok(Plan { target, exclude, options: d.options.clone() })
    }

    /// Public addresses that are not the ones already opened, which were asked about then.
    fn must_ask(&self, t: &Target) -> bool { t.is_public() && (self.sample || *t != self.target) }

    /// Minutes after midnight. Hourly scans start on the hour.
    fn draft_time(&self, cx: &App) -> Option<u16> {
        let text = self.draft.time_input.read(cx).value();
        if matches!(self.draft.every, Some(Every::Hours(_))) { Some(0) } else { Schedule::read_time(if text.trim().is_empty() { "12:00" } else { &text }) }
    }

    fn blocked(&self, plan: &Result<Plan, String>, cx: &App) -> Option<String> {
        match plan {
            Err(e) => Some(e.clone()),
            Ok(p) if p.count() == 0 => Some("Every address is left out".into()),
            Ok(p) if self.must_ask(&p.target) && !self.draft.allowed => Some("Confirm that you have permission first".into()),
            Ok(_) if self.sample => Some("Start Netsonde without --sample to scan".into()),
            Ok(p) if self.draft.every.is_some() && p.options.needs_rights() => Some("This cannot start by itself, because Windows asks for administrator rights each time".into()),
            Ok(p) if p.options.needs_rights() && self.no_rights().is_some() => self.no_rights().map(Into::into),
            Ok(_) if self.draft.every.is_some() => self.draft_time(cx).is_none().then(|| "Type a time, such as 7:30 or 19:30".into()),
            Ok(p) => self.away(&p.target),
        }
    }

    fn start_draft(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let plan = self.draft_plan(cx);
        if self.blocked(&plan, cx).is_some() { return cx.notify() }
        // Adding what is still typed may bring back addresses left out before, so the plan is read again.
        let allowed = self.draft.allowed;
        if !self.add_typed(true, window, cx) || !self.add_typed(false, window, cx) { return }
        self.draft.allowed = allowed;
        let plan = self.draft_plan(cx);
        if self.blocked(&plan, cx).is_some() { return cx.notify() }
        let Ok(plan) = plan else { return };
        let own = Target::parse(&self.draft.out.join(" ")).ok();
        if let Some(store) = &self.store && let Err(e) = store.set_left_out(&plan.target, own.as_ref()) {
            self.message = Some(format!("What to leave out could not be saved, so nothing was scanned: {e}"));
            return cx.notify();
        }
        if let (Some(every), Some(at)) = (self.draft.every, self.draft_time(cx)) {
            let kind = self.draft_type();
            let done = self.set_plan(Schedule { uid: new_uid(), target: plan.target.clone(), name: kind.name, options: kind.options, every, at, paused: false, last: None, result: String::new() });
            match done { Ok(()) => { self.show(View::Scans, cx); (self.message, self.notice) = (None, Some(format!("{} is scanned {} from now on", self.name_of(&plan.target), rhythm(every, at)))) } Err(e) => self.message = Some(format!("The scan could not be planned. {e}")) }
            return cx.notify();
        }
        self.profile = self.draft_type();
        self.choose(plan.target, cx);
        (self.exclude, self.left_here) = (plan.exclude, own);
        if self.showing.is_some() { self.show_scan(None, cx) }
        self.scan(self.profile.clone(), cx);
        if self.here().is_some() || self.waits() { self.show(self.last_device_view, cx) }
    }

    fn save_type(&mut self, cx: &mut Context<Self>) {
        let name = self.draft.name_input.read(cx).value().trim().to_string();
        let taken = name.eq_ignore_ascii_case(OWN) || self.all_types().iter().any(|t| t.name.to_lowercase() == name.to_lowercase());
        let error = if name.is_empty() { Some("Type a name".into()) } else if name.chars().count() > NAME_MAX { Some(format!("Use at most {NAME_MAX} letters")) } else if taken { Some("There is already a scan type with that name".into()) } else { None };
        if error.is_some() { self.draft.name_error = error; return cx.notify() }
        let new = ScanType { name, options: self.draft.options.clone() };
        match self.store.as_ref().map(|s| s.add_scan_type(&new)) {
            Some(Err(e)) => self.draft.name_error = Some(format!("It could not be saved: {e}")),
            _ => { self.types.push(new); self.types.sort_by_key(|t| t.name.to_lowercase()); self.draft.naming = false }
        }
        cx.notify();
    }

    /// Its settings stay on the screen, so a type deleted by mistake can be saved again.
    fn delete_type(&mut self, t: &ScanType, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(Err(e)) = self.store.as_ref().map(|s| s.delete_scan_type(&t.name)) { self.message = Some(format!("The scan type could not be deleted: {e}")); return cx.notify() }
        self.types.retain(|x| x.name != t.name);
        if self.profile.name == t.name { self.profile.name = OWN.into() }
        self.set_options(t.options.clone(), window, cx);
    }

    /// Lights up the parts of the command a setting stands for while the pointer is on it.
    fn lights(&self, parts: &'static [Part], cx: &mut Context<Self>) -> impl Fn(&bool, &mut Window, &mut App) + 'static {
        cx.listener(move |this, over: &bool, _, cx| {
            if *over { this.draft.lit = parts } else if this.draft.lit == parts { this.draft.lit = &[] } else { return }
            cx.notify()
        })
    }

    fn section(&self, name: &'static str, parts: &'static [Part], first: bool, body: impl IntoElement, cx: &mut Context<Self>) -> Stateful<Div> {
        div().id(name).py_4().flex().flex_wrap().gap_x_6().gap_y_2().when(!first, |d| d.border_t_1().border_color(c(LINE)))
            .when(!parts.is_empty(), |d| d.on_hover(self.lights(parts, cx)))
            .child(div().flex_none().w(px(112.)).when(!first, |d| d.pt_2()).font_weight(FontWeight::MEDIUM).child(name))
            .child(div().flex_grow(1.).flex_shrink(1.).flex_basis(px(420.)).min_w_0().child(body))
    }

    /// A row of choices. The third field says why a choice cannot be used.
    fn choices(&self, id: &'static str, items: Vec<(&'static str, bool, Option<&'static str>, Pick)>, cx: &mut Context<Self>) -> impl IntoElement {
        div().p(px(3.)).flex_none().flex().border_1().border_color(c(EDGE)).rounded(px(8.)).children(items.into_iter().enumerate().map(|(i, (name, on, off, pick))| {
            text_button((id, i), name).role(Role::RadioButton).aria_selected(on).h(px(28.)).px_3().rounded(px(5.)).child(name)
                .when(on, |d| d.bg(c(RAISED))).when(!on && off.is_none(), |d| d.text_color(c(SOFT)).hover(|s| s.bg(c(SELECTED))))
                .when_some(off, |d, why| d.text_color(c(OFF)).cursor_default().tooltip(tip(why)))
                .when(off.is_none(), |d| d.on_click(cx.listener(move |this, _, window, cx| pick(this, window, cx))))
        }).collect::<Vec<_>>())
    }

    fn address_field(&self, scan: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let d = &self.draft;
        let (id, title, list, input, error) = if scan { ("where-scan", "Scan", &d.scan, &d.scan_input, &d.scan_error) } else { ("where-out", "Leave out", &d.out, &d.out_input, &d.out_error) };
        let typing = !input.read(cx).value().trim().is_empty();
        let all = entered(list, input, cx);
        let hint = match (&all, error) {
            (_, Some(e)) => e.clone(),
            (Err(_), _) => "Press Enter to add it".into(),
            (Ok(None), _) if scan => "Such as 10.0.0.0/24, 10.0.0.5-20 or 10.0.0.5".into(),
            (Ok(None), _) => "Nothing is left out".into(),
            (Ok(Some(t)), _) if scan => {
                let place = if t.is_this_pc() { "" } else if t.is_public() { ", some on the public internet" } else if sweepable(&self.placed(t.clone()), &self.nets).is_some() || self.sample { ", on your own network" } else { "" };
                format!("{}{place}", addresses(t))
            }
            (Ok(Some(t)), _) => match entered(&d.scan, &d.scan_input, cx) {
                Ok(Some(all)) if all.shared(t) == 0 => "Not among the addresses to scan".into(),
                Ok(Some(all)) => match all.shared(t) { 1 => "1 address is left out".into(), n => format!("{} addresses are left out", thousands(n as usize)) },
                _ => String::new(),
            },
        };
        let chips: Vec<_> = list.iter().enumerate().map(|(i, w)| {
            let name = if *w == Target::this_pc().to_string() { "This PC".to_string() } else { w.clone() };
            div().flex_none().h(px(28.)).pl(px(10.)).flex().items_center().rounded(px(6.)).bg(c(RAISED)).child(name.clone())
                .child(text_button((id, i), format!("Remove {name}")).size(px(28.)).justify_center().rounded(px(6.)).hover(|s| s.bg(c(EDGE))).child(icon("x", 14., SOFT)).on_click(cx.listener(move |this, _, _, cx| {
                    let list = if scan { &mut this.draft.scan } else { &mut this.draft.out };
                    if i < list.len() { list.remove(i); }
                    if scan { this.targets_changed(cx) } else { this.draft.copied = false; cx.notify() }
                })))
        }).collect();
        let (grow, basis) = if scan { (3., 240.) } else { (2., 200.) };
        div().id(id).flex_grow(grow).flex_shrink(1.).flex_basis(px(basis)).min_w_0().flex().flex_col().gap(px(6.))
            .on_hover(self.lights(if scan { &[Part::Targets] } else { &[Part::Exclude] }, cx))
            .child(div().text_color(c(SOFT)).child(title))
            .child(div().min_h(px(40.)).p(px(5.)).flex().flex_wrap().items_center().gap_1().border_1().border_color(c(EDGE)).rounded(px(8.)).children(chips)
                .child(div().flex_grow(1.).flex_shrink(1.).flex_basis(px(if scan { 148. } else { 96. })).min_w_0().h(px(28.)).px(px(6.)).flex().items_center().child(Input::new(input).appearance(false).px_0())))
            .child(div().text_size(px(13.)).line_height(px(18.)).text_color(c(if error.is_some() { HOT } else if typing { TEXT } else { SOFT })).child(hint))
            .children((!scan).then(|| self.settings.left_out(&entered(&d.scan, &d.scan_input, cx).ok()??, None)).flatten().map(|t| div().text_size(px(13.)).line_height(px(18.)).text_color(c(SOFT)).child(format!("Settings also leaves out {t}"))))
    }

    fn type_rows(&self, cx: &mut Context<Self>) -> Div {
        let current = self.draft_type().name;
        div().flex().flex_col().gap(px(2.)).children(self.all_types().into_iter().enumerate().map(|(i, t)| {
            let on = t.name == current;
            let last = self.draft.runs.iter().find(|r| r.options == t.options).map(|r| match r.took { Some(s) => format!("{} {}", duration(s), day(r.started)), None => format!("Run {}", day(r.started)) }).unwrap_or("Not run here yet".into());
            let text = match Profile::named(&t.name) { Some(Profile::Services) => "1,000 ports, and what is running behind them".into(), Some(Profile::AllPorts) => "All 65,535 ports, and what is running behind them".into(), _ => about(&t.options) };
            let own = i >= Profile::ALL.len();
            let (picked, gone) = (t.options.clone(), t.clone());
            text_button(("type", i), format!("{}, {text}, {last}", t.name)).role(Role::RadioButton).aria_selected(on).min_h(px(52.)).px_3().py(px(6.)).gap_3().rounded(px(8.))
                .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL))))
                .on_click(cx.listener(move |this, _, window, cx| this.set_options(picked.clone(), window, cx)))
                .child(div().size(px(16.)).flex_none().flex().items_center().justify_center().rounded_full().border_1().border_color(c(if on { LIME } else { OFF })).when(on, |d| d.child(div().size(px(8.)).rounded_full().bg(c(LIME)))))
                .child(div().flex_1().min_w_0().child(div().truncate().font_weight(FontWeight::MEDIUM).child(t.name.clone())).child(div().truncate().text_size(px(13.)).line_height(px(18.)).text_color(c(SOFT)).child(text)))
                .child(div().flex_none().text_size(px(13.)).text_color(c(SOFT)).child(last))
                .when(own, |d| d.child(text_button(("type-delete", i), format!("Delete {}", t.name)).size(px(28.)).flex_none().justify_center().rounded(px(6.)).hover(|s| s.bg(c(RAISED))).tooltip(tip("Delete this scan type. Its settings stay on this screen")).child(icon("trash", 16., SOFT))
                    .on_click(cx.listener(move |this, _, window, cx| { cx.stop_propagation(); this.delete_type(&gone, window, cx) }))))
        }).collect::<Vec<_>>())
    }

    pub fn new_scan_form(&self, cx: &mut Context<Self>) -> AnyElement {
        let o = &self.draft.options;
        fn pick(f: impl Fn(&mut Options) + 'static) -> Pick { Box::new(move |this, _, cx| { f(&mut this.draft.options); (this.draft.copied, this.draft.naming) = (false, false); cx.notify() }) }
        let line = |d: AnyElement, text: &'static str, tone: u32| div().flex().flex_wrap().items_center().gap_x_4().gap_y_2().child(d).child(div().flex_grow(1.).flex_shrink(1.).flex_basis(px(180.)).min_w_0().text_size(px(13.)).line_height(px(18.)).text_color(c(tone)).child(text));

        let when = self.when_rows(cx).into_any_element();
        let mut form = div().flex().flex_col()
            .child(self.section("Where", &[], true, div().flex().flex_wrap().gap_4().child(self.address_field(true, cx)).child(self.address_field(false, cx)), cx))
            .child(self.section("When", &[], false, when, cx))
            .child(self.section("Scan type", &[Part::Method, Part::Ports, Part::Versions], false, self.type_rows(cx), cx));
        if !o.finds_only() {
            let listed = matches!(o.ports, Ports::List(_));
            let ports = self.choices("ports", vec![
                ("100 common", o.ports == Ports::Common100, None, pick(|o| o.ports = Ports::Common100)), ("1,000 common", o.ports == Ports::Common1000, None, pick(|o| o.ports = Ports::Common1000)),
                ("All", o.ports == Ports::All, None, pick(|o| o.ports = Ports::All)),
                ("Choose", listed, None, Box::new(|this, window, cx| {
                    let input = this.draft.list_input.clone();
                    input.update(cx, |i, cx| { if Ports::parse(&i.value()).is_err() { i.set_value("22, 80, 443", window, cx) } i.focus(window, cx) });
                    this.draft.naming = false;
                    this.read_list(cx)
                }))], cx).into_any_element();
            let ports = div().flex().flex_col().gap(px(6.)).child(div().flex().flex_wrap().items_center().gap_3().child(ports)
                    .when(listed, |d| d.child(div().flex_grow(1.).flex_shrink(1.).flex_basis(px(180.)).min_w_0().h(px(36.)).px_3().flex().items_center().border_1().border_color(c(EDGE)).rounded(px(8.)).child(Input::new(&self.draft.list_input).appearance(false).px_0()))))
                .when_some(self.draft.list_error.clone().filter(|_| listed), |d, e| d.child(div().text_size(px(13.)).text_color(c(HOT)).child(e)));
            let udp = checkbox("udp", "UDP services, asks for administrator rights", o.udp).gap(px(10.)).child("UDP services too").child(icon("shield", 16., if self.no_rights().is_some() { OFF } else { SOFT }))
                .map(|d| match self.no_rights().filter(|_| !o.udp) {
                    Some(why) => d.text_color(c(OFF)).cursor_default().tooltip(tip(why)),
                    None => d.tooltip(tip(format!("Asks {} UDP ports, such as DNS, DHCP, SNMP and VPN. Takes some minutes on a larger network, and Windows asks for administrator rights", UDP_PORTS.len()))).on_click(cx.listener(|this, _, _, cx| { this.draft.options.udp = !this.draft.options.udp; (this.draft.copied, this.draft.naming) = (false, false); cx.notify() })),
                });
            let ports = ports.child(div().pt_2().flex().child(udp));
            let identify = div().pt_2().flex().flex_wrap().gap_x_8().gap_y_2()
                .child(checkbox("versions", "Services and versions", o.versions).gap(px(10.)).child("Services and versions").on_click(cx.listener(|this, _, _, cx| { this.draft.options.versions = !this.draft.options.versions; (this.draft.copied, this.draft.naming) = (false, false); cx.notify() })))
                .child(checkbox("system", "Operating system, asks for administrator rights", o.system).gap(px(10.)).child("Operating system").child(icon("shield", 16., if self.no_rights().is_some() { OFF } else { SOFT }))
                    .map(|d| match self.no_rights().filter(|_| !o.system) {
                        Some(why) => d.text_color(c(OFF)).cursor_default().tooltip(tip(why)),
                        None => d.tooltip(tip("Windows asks for administrator rights when the scan starts")).on_click(cx.listener(|this, _, _, cx| { this.draft.options.system = !this.draft.options.system; (this.draft.copied, this.draft.naming) = (false, false); cx.notify() })),
                    }));
            let rights = self.no_rights();
            let scripts = self.choices("scripts", vec![("No scripts", o.scripts == Scripts::None, None, pick(|o| o.scripts = Scripts::None)), ("Standard checks", o.scripts == Scripts::Standard, None, pick(|o| o.scripts = Scripts::Standard)),
                ("Known weaknesses", o.scripts == Scripts::Weaknesses, None, pick(|o| o.scripts = Scripts::Weaknesses))], cx).into_any_element();
            let (text, tone) = match o.scripts { Scripts::None => ("Only ports and services", SOFT), Scripts::Standard => ("Page titles, certificates, host keys and similar", SOFT), Scripts::Weaknesses => ("Tests for published flaws. Can upset fragile devices", HOT) };
            let method = self.choices("method", vec![("Full connection", !o.half_open, None, pick(|o| o.half_open = false)), ("Half-open", o.half_open, rights.filter(|_| !o.half_open), pick(|o| o.half_open = true))], cx).into_any_element();
            form = form.child(self.section("Ports", &[Part::Ports], false, ports, cx)).child(self.section("Identify", &[Part::Versions], false, identify, cx))
                .child(self.section("Scripts", &[Part::Scripts], false, line(scripts, text, tone), cx))
                .child(self.section("Method", &[Part::Method], false, line(method, match rights { Some(why) => why, None if o.half_open => "Asks for administrator rights. Fewer services take note of it", None => "Works without administrator rights" }, SOFT), cx));
        }
        let speeds = self.choices("speed", vec![("Gentle", o.speed == Speed::Gentle, None, pick(|o| o.speed = Speed::Gentle)), ("Normal", o.speed == Speed::Normal, None, pick(|o| o.speed = Speed::Normal)),
            ("Fast", o.speed == Speed::Fast, None, pick(|o| o.speed = Speed::Fast))], cx).into_any_element();
        let text = match o.speed { Speed::Gentle => "One probe at a time. For old or fragile equipment, and very slow", Speed::Normal => "Careful on busy or unreliable networks", Speed::Fast => "Right for a healthy office network" };
        form = form.child(self.section("Speed", &[Part::Speed], false, line(speeds, text, SOFT), cx));

        div().id("new-scan-form").flex_1().min_h_0().mt(px(-8.)).mr(px(-24.)).pr_6().overflow_y_scroll().child(form).into_any_element()
    }

    fn when_rows(&self, cx: &mut Context<Self>) -> impl IntoElement {
        fn at(e: Option<Every>) -> Pick { Box::new(move |this, _, cx| { this.draft.every = e; cx.notify() }) }
        let now = self.draft.every;
        let week = matches!(now, Some(Every::Week(_)));
        let first = self.choices("when", vec![("Now", now.is_none(), None, at(None)), ("Every hour", now == Some(Every::Hours(1)), None, at(Some(Every::Hours(1)))), ("Every 6 hours", now == Some(Every::Hours(6)), None, at(Some(Every::Hours(6)))),
            ("Every day", now == Some(Every::Day), None, at(Some(Every::Day))), ("Workdays", now == Some(Every::Workdays), None, at(Some(Every::Workdays))), ("Every week", week, None, at(Some(Every::Week(0))))], cx).into_any_element();
        let days = week.then(|| self.choices("days", ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].into_iter().enumerate().map(|(i, name)| (name, now == Some(Every::Week(i as u8)), None, at(Some(Every::Week(i as u8))))).collect(), cx).into_any_element());
        let timed = matches!(now, Some(Every::Day | Every::Workdays | Every::Week(_)));
        div().flex().flex_col().gap_3().child(div().flex().child(first))
            .when(timed, |d| d.child(div().flex().flex_wrap().items_center().gap_3().children(days).child(div().text_color(c(SOFT)).child("at"))
                .child(div().w(px(104.)).h(px(36.)).px_3().flex().items_center().border_1().border_color(c(EDGE)).rounded(px(8.)).child(Input::new(&self.draft.time_input).appearance(false).px_0()))))
            .when(now.is_some(), |d| d.child(div().text_size(px(13.)).line_height(px(18.)).text_color(c(SOFT)).child("Runs also when Netsonde is closed, as long as this PC is on and you are signed in. If it was off, the scan is made up for. You get a notification when something changed")))
    }

    fn steps(&self, plan: &Plan) -> Vec<String> {
        let (o, many) = (&plan.options, plan.target.count() > 1);
        let on = if plan.target.is_this_pc() { "this PC".to_string() } else if many { "each device".into() } else { plan.target.to_string() };
        let mut out = vec![];
        if o.needs_rights() { out.push("Ask for administrator rights, for Nmap only".into()) }
        if !plan.target.is_this_pc() { out.push(if many { format!("Look for devices on {}", match plan.count() { 1 => "1 address".into(), n => format!("{} addresses", thousands(n as usize)) }) } else { format!("Look for {}", plan.target) }) }
        match &o.ports {
            Ports::None => if plan.target.is_this_pc() { out.push("Look up this PC".into()) },
            Ports::Common100 => out.push(format!("Check 100 ports on {on}")),
            Ports::Common1000 => out.push(format!("Check 1,000 ports on {on}")),
            Ports::All => out.push(format!("Check all 65,535 ports on {on}")),
            Ports::List(_) => out.push(format!("Check the ports you chose on {on}")),
        }
        if !o.finds_only() {
            if o.udp { out.push(format!("Ask {} UDP ports on {on}", UDP_PORTS.len())) }
            if o.versions { out.push("Identify services and versions".into()) }
            if o.system { out.push("Work out the operating system".into()) }
            match o.scripts { Scripts::None => {} Scripts::Standard => out.push("Run the standard checks".into()), Scripts::Weaknesses => out.push("Test for known weaknesses".into()) }
        }
        out.push(match self.draft.runs.first() { Some(r) => format!("Compare with the scan from {}", when(r.started, now()).replacen("today at ", "", 1)), None => "Keep the results, to compare the next scan with".into() });
        out
    }

    pub fn new_scan_summary(&self, cx: &mut Context<Self>) -> AnyElement {
        let kind = self.draft_type();
        let plan = self.draft_plan(cx);
        let blocked = self.blocked(&plan, cx);
        let last = self.draft.runs.iter().find(|r| r.options == kind.options).map(|r| match r.took { Some(s) => format!("Took {} {}", duration(s), day(r.started)), None => format!("Last run {}", day(r.started)) }).unwrap_or("Not run here yet".into());
        let mut top = div().id("new-scan-summary").flex_1().min_h_0().overflow_y_scroll().px_6().pt_5().pb_4().flex().flex_col().gap_5()
            .child(div().flex_none().child(div().text_size(px(20.)).line_height(px(24.)).font_weight(FontWeight::MEDIUM).child(kind.name.clone())).child(div().mt_1().text_color(c(SOFT)).child(last)));
        if let Ok(p) = &plan {
            let parts = command_parts(p);
            let text = std::iter::once("nmap".to_string()).chain(parts.iter().map(|p| p.1.clone())).collect::<Vec<_>>().join(" ");
            let lit = self.draft.lit;
            let own = |t: &Target| sweepable(t, &self.nets).is_some();
            let note = if self.away(&p.target).is_some() { None } else if own(&p.target) { Some(if self.settings.fast && p.options.ports_first() { "Netsonde finds the devices and their open ports itself, which is much faster, and Nmap looks at those. With Nmap alone, this would be the command" } else { "On your own network Netsonde finds the devices itself, and gives Nmap only those" }) }
                else if p.target.words().any(|w| Target::parse(w).is_ok_and(|t| t.count() > 1 && own(&t))) { Some("With other addresses added, Nmap looks for the devices on your own network too, and can miss quiet ones. Scan your own network by itself to find them all") }
                else { None };
            // In pieces, so that a line ends only at a space or after a comma.
            let pieces: Vec<(Option<Part>, String)> = std::iter::once((None, "nmap".to_string())).chain(parts.iter().flat_map(|(part, text)| text.split(' ').flat_map(|w| w.split_inclusive(',')).map(|w| (Some(*part), w.to_string())).collect::<Vec<_>>())).collect();
            top = top.child(div().flex_none().flex().flex_col().gap_3().children(self.steps(p).into_iter().enumerate().map(|(i, s)| div().flex().gap_3().child(div().w(px(12.)).flex_none().text_color(c(DIM)).child((i + 1).to_string())).child(div().flex_1().min_w_0().child(s)))))
                .child(div().flex_none().pt_4().border_t_1().border_color(c(RAISED)).flex().flex_col().gap_2()
                    .child(div().flex().items_center().justify_between().child(div().font_weight(FontWeight::MEDIUM).child("Command"))
                        .child(text_button("copy-command", "Copy command").h(px(28.)).px_2().mr(px(-8.)).gap_2().rounded(px(6.)).text_color(c(SOFT)).hover(|s| s.bg(c(SELECTED))).child(icon(if self.draft.copied { "check" } else { "copy" }, 16., SOFT)).child(if self.draft.copied { "Copied" } else { "Copy" })
                            .on_click(cx.listener(move |this, _, _, cx| { cx.write_to_clipboard(ClipboardItem::new_string(text.clone())); this.draft.copied = true; cx.notify() }))))
                    .child(div().p_3().rounded(px(8.)).bg(c(GROUND)).font_family(MONO).text_size(px(13.)).line_height(px(22.)).flex().flex_wrap()
                        .children(pieces.into_iter().map(|(part, w)| div().when(!w.ends_with(','), |d| d.mr_2()).text_color(c(match part { None => SOFT, Some(p) if lit.contains(&p) => LIME, _ => TEXT })).child(w))))
                    .when_some(note, |d, note| d.child(div().text_size(px(13.)).line_height(px(18.)).text_color(c(SOFT)).child(note))));
        }
        let ready = blocked.is_none();
        let ask = matches!(&plan, Ok(p) if self.must_ask(&p.target));
        let known = kind.name != OWN;
        let bottom = div().flex_none().px_6().pb_6().pt_4().flex().flex_col().gap_3()
            .when(ask, |d| d.child(checkbox("may-scan", "I have permission to scan these public addresses", self.draft.allowed).items_start().gap(px(10.)).child(div().flex_1().min_w_0().mt(px(-2.)).child("I have permission to scan these public addresses"))
                .on_click(cx.listener(|this, _, _, cx| { this.draft.allowed = !this.draft.allowed; cx.notify() }))))
            .when_some(blocked, |d, why| d.child(div().text_color(c(if self.sample { SOFT } else { HOT })).child(why)))
            .child(text_button("start-scan", "Start scan").h(px(40.)).justify_center().gap_2().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD)
                .when(ready, |d| d.bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f)))).when(!ready, |d| d.bg(c(RAISED)).text_color(c(DIM)).cursor_default())
                .child(icon(if self.draft.every.is_some() { "history" } else { "radar" }, 18., if ready { GROUND } else { DIM })).child(if self.draft.every.is_some() { "Plan this scan" } else { "Start scan" }).on_click(cx.listener(|this, _, window, cx| this.start_draft(window, cx))));
        let bottom = if self.draft.naming {
            bottom.child(div().flex().gap_2()
                    .child(div().flex_1().min_w_0().h(px(40.)).px_3().flex().items_center().border_1().border_color(c(EDGE)).rounded(px(8.)).child(Input::new(&self.draft.name_input).appearance(false).px_0()))
                    .child(text_button("type-save", "Save").h(px(40.)).px_4().rounded(px(8.)).bg(c(RAISED)).hover(|s| s.bg(c(EDGE))).font_weight(FontWeight::MEDIUM).child("Save").on_click(cx.listener(|this, _, _, cx| this.save_type(cx))))
                    .child(text_button("type-cancel", "Do not save").size(px(40.)).justify_center().rounded(px(8.)).hover(|s| s.bg(c(SELECTED))).child(icon("x", 16., SOFT)).on_click(cx.listener(|this, _, _, cx| { this.draft.naming = false; cx.notify() }))))
                .when_some(self.draft.name_error.clone(), |d, e| d.child(div().text_size(px(13.)).text_color(c(HOT)).child(e)))
        } else {
            let off = if known { Some("These settings already are a scan type") } else if self.draft.list_error.is_some() { Some("Check the list of ports first") } else { None };
            bottom.child(text_button("save-type", "Save as a scan type").h(px(40.)).justify_center().gap_2().rounded(px(8.)).border_1().border_color(c(if off.is_some() { RAISED } else { EDGE }))
                .when_some(off, |d, why| d.text_color(c(OFF)).cursor_default().tooltip(tip(why)))
                .when(off.is_none(), |d| d.hover(|s| s.bg(c(SELECTED))).on_click(cx.listener(|this, _, window, cx| {
                    (this.draft.naming, this.draft.name_error) = (true, None);
                    this.draft.name_input.clone().update(cx, |i, cx| { i.set_value("", window, cx); i.focus(window, cx) });
                    cx.notify()
                })))
                .child(icon("bookmark", 18., if off.is_some() { OFF } else { TEXT })).child("Save as a scan type"))
        };
        div().w(px(344.)).flex_none().h_full().bg(c(PANEL)).flex().flex_col().child(top).child(bottom).into_any_element()
    }
}
