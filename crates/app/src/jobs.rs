//! Scans that run, wait for their turn or are planned. Different networks are scanned side by side; the same one, or
//! more than a few, one after the other.
use crate::{icons::icon, scripts_view::ScriptJob, theme::{*, px}, view::{Netsonde, View, text_button, tip}};
use gpui_kit::*;
use netsonde_core::{Expected, Plan, Scan, ScanType, Schedule, Target};
use netsonde_engine::{Event, Finished, ScanHandle, local_networks, start, start_scripts};
use netsonde_model::{Network, now, plans, when};
use netsonde_setup::tasks;
use std::{collections::HashSet, net::IpAddr, path::{Path, PathBuf}, sync::mpsc::Receiver, time::Duration};

const MOST_AT_ONCE: usize = 3;
const MAX_LINES: usize = 5000;
const WAITS: &str = "is on the list and starts by itself";

pub struct Running {
    id: usize, handle: ScanHandle, events: Receiver<Event>, pub plan: Plan, pub name: String, pub phase: String, pub percent: f32, pub found: usize, pub devices: HashSet<IpAddr>, pub command: Option<String>, pub cancelling: bool,
    pub lines: Vec<SharedString>,
    /// The PC changed to another network, so what was found is worth nothing.
    pub strayed: bool,
    /// What it found by now, and whether that is shown in place of the last results.
    pub so_far: Option<Scan>,
    pub show: bool,
    /// Set when scripts are running and not a scan.
    pub job: Option<ScriptJob>,
}
impl Running { pub fn stop(&mut self) { self.handle.cancel(); self.cancelling = true } }

pub struct Waiting { id: usize, pub plan: Plan, kind: ScanType }

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Closing { #[default] No, Asking, WhenDone }

#[derive(Default)]
pub struct Jobs {
    pub running: Vec<Running>,
    pub waiting: Vec<Waiting>,
    next: usize,
    pub closing: Closing,
    pub plans: Vec<Schedule>,
    /// Asking whether to delete this plan.
    asking: Option<String>,
}

/// The first that can start now: its network is not being scanned already, and there is room.
fn turn(running: &[Target], waiting: &[Target]) -> Option<usize> { if running.len() >= MOST_AT_ONCE { None } else { waiting.iter().position(|w| !running.contains(w)) } }

/// What Windows is to start for a plan. A folder for data that was chosen for this window goes along.
pub fn task_words(uid: &str, data: Option<&Path>) -> String { format!("--scheduled={uid}{}", data.map(|d| format!(" \"--data={}\"", d.display().to_string().trim_end_matches('\\'))).unwrap_or_default()) }

impl Netsonde {
    pub fn busy(&self) -> bool { !self.jobs.running.is_empty() || !self.jobs.waiting.is_empty() }
    /// The scan of the network on show.
    pub fn here(&self) -> Option<&Running> { self.jobs.running.iter().find(|r| r.plan.target == self.target) }
    pub fn here_mut(&mut self) -> Option<&mut Running> { let t = &self.target; self.jobs.running.iter_mut().find(|r| r.plan.target == *t) }
    /// The one the bar at the bottom is about.
    pub fn in_bar(&self) -> Option<&Running> { self.here().or(self.jobs.running.first()) }
    pub fn waits(&self) -> bool { self.jobs.waiting.iter().any(|w| w.plan.target == self.target) }
    pub fn output_lines(&self) -> &[SharedString] { self.in_bar().map_or(&self.lines, |r| &r.lines) }

    pub fn scan(&mut self, kind: ScanType, cx: &mut Context<Self>) {
        if self.sample { return }
        if self.nmap().is_none() {
            self.message = Some("Nmap was not found. Install it from nmap.org, then try again".into());
            return cx.notify();
        }
        // It may have changed since the last look.
        self.take_nets(local_networks(false), cx);
        if let Some(why) = self.away(&self.target) { self.message = Some(why); return cx.notify() }
        if kind.options.needs_rights() && self.prefs_know_nmap() && let Some(why) = self.no_rights() { self.message = Some(why.into()); return cx.notify() }
        (self.message, self.notice) = (None, None);
        let plan = Plan { target: self.target.clone(), exclude: self.exclude.clone(), options: kind.options.clone() };
        self.jobs.next += 1;
        self.jobs.waiting.push(Waiting { id: self.jobs.next, plan, kind });
        self.start_waiting(cx);
        if self.waits() { self.notice = Some(format!("The scan of {} {WAITS}", self.name_of(&self.target))) }
        cx.notify();
    }

    fn start_waiting(&mut self, cx: &mut Context<Self>) {
        loop {
            let targets = |p: &Plan| p.target.clone();
            let Some(i) = turn(&self.jobs.running.iter().map(|r| targets(&r.plan)).collect::<Vec<_>>(), &self.jobs.waiting.iter().map(|w| targets(&w.plan)).collect::<Vec<_>>()) else { return };
            let Waiting { id, plan, kind } = self.jobs.waiting.remove(i);
            let started = match (self.away(&plan.target), self.nmap()) {
                (Some(why), _) => Err(why),
                (_, None) => Err("Nmap was not found. Install it from nmap.org, then try again".into()),
                (None, Some(nmap)) => start(&nmap, &plan, self.settings.ask, self.settings.fast),
            };
            match started { Err(e) => self.message = Some(e), Ok(s) => {
                // It does not wait any more.
                if self.notice.as_ref().is_some_and(|n| n.ends_with(WAITS)) { self.notice = None }
                self.follow_job(id, s, plan, kind.name, None, None, cx)
            } }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn follow_job(&mut self, id: usize, (handle, events): (ScanHandle, Receiver<Event>), plan: Plan, name: String, command: Option<String>, job: Option<ScriptJob>, cx: &mut Context<Self>) {
        self.jobs.running.push(Running { id, handle, events, plan, name, phase: "Starting".into(), percent: 0., found: 0, devices: HashSet::new(), command, cancelling: false, lines: vec![], strayed: false, so_far: None, show: true, job });
        // Looks at what it reports until it is over.
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_millis(100)).await;
            if !this.update(cx, |this, cx| this.drain(id, cx)).unwrap_or(false) { break }
        }).detach();
    }

    /// Runs scripts. They do not wait: whoever starts them wants the answer now.
    pub fn begin_scripts(&mut self, job: ScriptJob, cx: &mut Context<Self>) {
        if self.scripts_must_wait() || self.sample { return }
        self.take_nets(local_networks(false), cx);
        if let Some(why) = self.away(&self.target) { self.message = Some(why); return cx.notify() }
        (self.message, self.notice) = (None, None);
        match self.nmap().ok_or_else(|| "Nmap was not found. Install it from nmap.org, then try again".to_string()).and_then(|nmap| start_scripts(&nmap, job.run())) {
            Err(e) => self.message = Some(e),
            Ok(s) => {
                let plan = Plan { target: self.target.clone(), exclude: None, options: self.profile.options.clone() };
                self.jobs.next += 1;
                self.follow_job(self.jobs.next, s, plan, job.label().into(), Some(job.run().command()), Some(job), cx);
            }
        }
        cx.notify();
    }
    pub fn scripts_must_wait(&self) -> bool { self.here().is_some() || self.jobs.running.len() >= MOST_AT_ONCE }

    pub fn cancel_job(&mut self, id: usize, cx: &mut Context<Self>) {
        self.jobs.waiting.retain(|w| w.id != id);
        if let Some(r) = self.jobs.running.iter_mut().find(|r| r.id == id) { r.stop() }
        cx.notify();
    }

    /// Takes in whatever a scan reported since the last look. Returns false once it is over.
    fn drain(&mut self, id: usize, cx: &mut Context<Self>) -> bool {
        let shown = self.in_bar().is_some_and(|r| r.id == id);
        let Some(i) = self.jobs.running.iter().position(|r| r.id == id) else { return false };
        let run = &mut self.jobs.running[i];
        let (mut changed, mut fresh, mut end) = (false, false, None);
        while let Ok(event) = run.events.try_recv() {
            changed = true;
            match event {
                Event::Line(line) => if run.lines.len() < MAX_LINES { run.lines.push(line.into()) },
                Event::Command(command) => run.command = Some(command),
                Event::SoFar(scan) => { run.so_far = Some(*scan); fresh = true }
                Event::OpenPort(addr, _) => { run.found += 1; run.devices.insert(addr); }
                Event::Progress { phase, percent } => {
                    run.phase = match phase.as_str() { "Connect Scan" => "Checking ports".into(), "Service scan" => "Identifying services".into(), "NSE" => "Running checks".into(), "Ping Scan" => "Looking for devices".into(), p if p.contains("DNS") => "Looking up names".into(), _ => phase };
                    run.percent = percent.clamp(0., 100.);
                }
                Event::Finished(result) => { end = Some(result); break }
            }
        }
        let lines = run.lines.len();
        if shown && changed && lines > 0 { self.line_scroll.scroll_to_item(lines - 1, ScrollStrategy::Bottom) }
        if let Some(result) = end {
            // The last look may be some seconds old.
            self.take_nets(local_networks(false), cx);
            if let Some(i) = self.jobs.running.iter().position(|r| r.id == id) { let run = self.jobs.running.remove(i); self.ended(run, result, cx) }
            self.start_waiting(cx);
            self.refresh_tray();
            if self.jobs.closing == Closing::WhenDone && !self.busy() { cx.quit() }
            cx.notify();
            return false
        }
        if fresh && self.wants_live() { self.load_live(cx) }
        if changed { self.refresh_tray(); cx.notify() }
        true
    }

    fn ended(&mut self, run: Running, result: Result<Finished, String>, cx: &mut Context<Self>) {
        let (plan, name, stopped) = (run.plan, run.name, run.cancelling);
        let here = plan.target == self.target;
        // Whatever became of it, what it had so far is not to stay on show.
        let stale = here && std::mem::take(&mut self.live);
        self.lines = run.lines;
        if run.strayed {
            if stale { self.reload(cx) }
            self.message = Some("This PC changed to another network, so the scan was stopped and nothing was saved".into());
            self.tell_end(&plan.target, format!("The scan of {} was stopped", self.name_of(&plan.target)), "This PC changed to another network, so nothing was saved".into(), cx);
            return
        }
        if run.job.is_some() && !stopped { let (title, body) = match &result { Ok(_) => (format!("The scripts for {} are through", self.name_of(&plan.target)), "Click to open Netsonde".into()), Err(e) => (format!("The scripts for {} failed", self.name_of(&plan.target)), e.clone()) }; self.tell_end(&plan.target, title, body, cx) }
        if let Some(job) = run.job { return self.finish_scripts(job, &plan.target, result, stopped, cx) }
        let whose = if here { String::new() } else { format!(" of {}", self.name_of(&plan.target)) };
        let keep = |f: &Finished| self.store.as_ref().map(|s| s.save(&plan, &f.scan, &name, &f.xml, &f.neighbors));
        match result {
            Ok(f) if f.scan.complete => {
                let kept = keep(&f);
                if matches!(kept, Some(Ok(_))) { self.tell_done(&plan.target, cx) }
                match kept {
                    Some(Err(e)) => self.message = Some(format!("The scan{whose} could not be saved: {e}")),
                    Some(Ok(_)) if !here => self.notice = Some(format!("The scan{whose} is finished. Click the network at the top to open it")),
                    Some(Ok(_)) => { self.showing = None; self.scans.tidy = true; self.scans.picked = None; self.reload(cx) }
                    None if here => { self.net = Network::from_scans(&[f.scan], &Expected::default(), &self.settings.rules()); self.name_devices(); self.after_load(cx) }
                    None => {}
                }
                if here { self.last_type = ScanType { name, options: plan.options } }
                self.known = self.store.as_ref().and_then(|s| s.targets().ok()).unwrap_or_default();
                self.count_nets();
            }
            // Half a scan is worth looking at, but says nothing about what is missing from it.
            Ok(f) if f.cancelled && !f.scan.hosts.is_empty() && self.store.is_some() => {
                match keep(&f) {
                    Some(Ok(id)) => { if here { self.showing = Some(id); self.scans.picked = Some(id); self.reload(cx) } self.notice = Some(format!("Scan{whose} stopped. What it had found is kept under Scans")) }
                    Some(Err(e)) => { if stale { self.reload(cx) } self.message = Some(format!("The scan{whose} could not be saved: {e}")) }
                    None => {}
                }
            }
            other => {
                if stale { self.reload(cx) }
                if !stopped && !matches!(&other, Ok(f) if f.cancelled) { let why = match &other { Err(e) => e.clone(), Ok(_) => "Nmap stopped before it was finished".into() }; self.tell_end(&plan.target, format!("The scan of {} failed", self.name_of(&plan.target)), why, cx) }
                match other {
                    Err(e) if !stopped => self.message = Some(format!("The scan{whose} failed: {e}")),
                    Ok(f) if !f.cancelled && !stopped => self.message = Some(format!("Nmap stopped before the scan{whose} was finished. Open the output to see why")),
                    _ => self.notice = Some(format!("Scan{whose} stopped before it found anything")),
                }
            }
        }
    }

    // ---- closing

    pub fn close_question(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (runs, waits) = (self.jobs.running.len(), self.jobs.waiting.len());
        let title = match runs { 0 | 1 => "A scan is running".to_string(), n => format!("{n} scans are running") };
        let text = match waits { 0 => String::new(), 1 => " Another one is waiting and would not start.".into(), n => format!(" {n} more are waiting and would not start.") };
        let plain = |id: &'static str, name: &'static str| text_button(id, name).h(px(36.)).px_4().rounded(px(8.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(RAISED))).child(name);
        div().id("close-question").absolute().inset_0().occlude().bg(c(FRAME).opacity(0.8)).flex().items_center().justify_center()
            .child(div().w(px(480.)).p_6().rounded(px(14.)).bg(c(SELECTED)).border_1().border_color(c(EDGE)).flex().flex_col()
                .child(div().text_size(px(20.)).line_height(px(28.)).font_weight(FontWeight::SEMIBOLD).child(title))
                .child(div().mt_2().text_color(c(SOFT)).child(format!("Closing Netsonde stops {}. What was found so far is kept.{text}", if runs > 1 { "them" } else { "it" })))
                .child(div().mt_6().flex().justify_end().gap_2()
                    .child(plain("close-stop", "Stop and close").on_click(cx.listener(|this, _, _, cx| { this.jobs.waiting.clear(); for r in &mut this.jobs.running { r.stop() } this.jobs.closing = Closing::WhenDone; cx.notify() })))
                    .child(plain("close-later", "Close when finished").on_click(cx.listener(|this, _, window, cx| { this.jobs.closing = Closing::WhenDone; this.step_aside(window); cx.notify() })))
                    .child(text_button("close-no", "Keep scanning").h(px(36.)).px_4().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD).bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f))).child("Keep scanning").on_click(cx.listener(|this, _, _, cx| { this.jobs.closing = Closing::No; cx.notify() })))))
    }

    // ---- plans

    pub fn load_plans(&mut self) {
        if self.sample {
            // Once, so that trying the buttons has an effect.
            if self.jobs.plans.is_empty() { for (p, name) in netsonde_model::sample::plans() { self.names.insert(p.target.clone(), name.into()); self.jobs.plans.push(p) } }
            return
        }
        self.jobs.plans = self.store.as_ref().and_then(|s| s.schedules().ok()).unwrap_or_default();
    }

    fn program() -> Result<PathBuf, String> { std::env::current_exe().map_err(|e| e.to_string()) }

    /// Tells Windows and the file. If Windows does not take it, nothing is kept, so that the list never says otherwise.
    pub fn set_plan(&mut self, s: Schedule) -> Result<(), String> {
        if self.sample { for p in self.jobs.plans.iter_mut().filter(|p| p.uid == s.uid) { *p = s.clone() } return Ok(()) }
        let store = self.store.as_ref().ok_or("The file for scan history could not be opened")?;
        if s.paused { tasks::cancel(&s.uid)? } else { tasks::plan(&s.uid, &Self::program()?, &task_words(&s.uid, self.data.as_deref()), s.every, s.at)? }
        store.set_schedule(&s).map_err(|e| e.to_string())?;
        self.load_plans();
        Ok(())
    }

    fn delete_plan(&mut self, uid: &str, cx: &mut Context<Self>) {
        self.jobs.asking = None;
        if self.sample { self.jobs.plans.retain(|p| p.uid != uid); return cx.notify() }
        let done = tasks::cancel(uid).and_then(|_| self.store.as_ref().map_or(Ok(()), |s| s.delete_schedule(uid).map_err(|e| e.to_string())));
        match done { Ok(()) => self.notice = Some("The planned scan was deleted. Its results stay".into()), Err(e) => self.message = Some(format!("The planned scan could not be deleted. {e}")) }
        self.load_plans();
        cx.notify();
    }

    /// The program may have moved since the plans were made, or their tasks were deleted in Windows.
    pub fn check_plans(&mut self, cx: &mut Context<Self>) {
        self.load_plans();
        let (Some(store), Ok(program)) = (&self.store, Self::program()) else { return };
        let plans: Vec<Schedule> = self.jobs.plans.iter().filter(|p| !p.paused).cloned().collect();
        if plans.is_empty() { return }
        let here = program.display().to_string();
        let moved = store.settings().unwrap_or_default().get("planned_by") != Some(&here);
        let _ = store.set_setting("planned_by", Some(&here));
        let data = self.data.clone();
        cx.background_executor().spawn(async move { for p in plans { if moved || !tasks::planned(&p.uid) { let _ = tasks::plan(&p.uid, &program, &task_words(&p.uid, data.as_deref()), p.every, p.at); } } }).detach();
    }

    /// Opens the network that a notification was about.
    pub fn open_plan(&mut self, uid: &str, cx: &mut Context<Self>) {
        if let Some(t) = self.jobs.plans.iter().find(|p| p.uid == uid).map(|p| p.target.clone()) { self.choose(t, cx) }
    }

    /// Notices scans that were added from outside this window: those that Windows started.
    pub fn look_for_results(&mut self, cx: &mut Context<Self>) {
        let Some(store) = self.store.as_ref().filter(|_| !self.sample) else { return };
        if let Ok(new) = store.schedules() && new != self.jobs.plans { self.jobs.plans = new; cx.notify() }
        if self.showing.is_some() || self.live || self.here().is_some() || self.scans.loading { return }
        if let Ok(Some(id)) = store.newest(&self.target) && self.scan_id != Some(id) {
            self.reload(cx);
            self.notice = Some("A planned scan has just finished".into());
        }
    }

    // ---- the list

    /// What runs, waits and is planned, above the finished scans.
    pub fn jobs_list(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !self.busy() && self.jobs.plans.is_empty() { return None }
        let small = |id: ElementId, label: String, name: &'static str| text_button(id, label).flex_none().h(px(28.)).px_3().rounded(px(6.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(RAISED))).child(name);
        let row = |glyph: &'static str, tone: u32, name: String, about: String| div().min_h(px(56.)).px_4().flex().items_center().gap_4().border_b_1().border_color(c(LINE)).child(icon(glyph, 20., tone))
            .child(div().flex_1().min_w_0().child(div().truncate().font_weight(FontWeight::MEDIUM).child(name)).child(div().truncate().text_size(px(13.)).line_height(px(16.)).text_color(c(SOFT)).child(about)));
        let mut rows: Vec<AnyElement> = vec![];
        for r in &self.jobs.running {
            let (id, t, name) = (r.id, r.plan.target.clone(), self.name_of(&r.plan.target));
            rows.push(row("radar", LIME, name.clone(), format!("{}, {}", r.name, if r.cancelling { "stopping".into() } else if r.phase.starts_with("Nmap") { r.phase.clone() } else { r.phase.to_lowercase() }))
                .child(div().flex_none().w(px(144.)).h(px(4.)).bg(c(RAISED)).child(div().h_full().w(relative(r.percent / 100.)).bg(c(LIME))))
                .child(small(("job-open", id).into(), format!("Open {name}"), "Open").on_click(cx.listener(move |this, _, _, cx| { this.choose(t.clone(), cx); this.show(this.last_device_view, cx) })))
                .child(small(("job-stop", id).into(), format!("Stop the scan of {name}"), "Stop").on_click(cx.listener(move |this, _, _, cx| this.cancel_job(id, cx)))).into_any_element());
        }
        for w in &self.jobs.waiting {
            let (id, name) = (w.id, self.name_of(&w.plan.target));
            rows.push(row("history", SOFT, name.clone(), format!("{}, waits for its turn", w.kind.name)).child(small(("job-drop", id).into(), format!("Take {name} off the list"), "Remove").on_click(cx.listener(move |this, _, _, cx| this.cancel_job(id, cx)))).into_any_element());
        }
        for (i, p) in self.jobs.plans.iter().enumerate() {
            let name = self.name_of(&p.target);
            let next = if p.paused { "Paused".into() } else { plans::next(p, now()).map(|t| format!("Next {}", when(t, now()))).unwrap_or_default() };
            let failed = p.result.starts_with("Failed");
            let last = p.last.map(|t| format!("{}, {}", p.result, when(t, now()))).unwrap_or("Has not run yet".into());
            let (flip, uid, ask) = (Schedule { paused: !p.paused, ..p.clone() }, p.uid.clone(), p.uid.clone());
            rows.push(row("history", if p.paused { OFF } else { SOFT }, name.clone(), format!("{}, {}", p.name, plans::rhythm(p.every, p.at)))
                .child(div().w(px(260.)).flex_none().text_size(px(13.)).line_height(px(16.)).child(div().truncate().text_color(c(if p.paused { DIM } else { TEXT })).child(next)).child(div().id(("plan-last", i)).truncate().text_color(c(if failed { HOT } else { SOFT })).tooltip(tip(last.clone())).child(last)))
                .child(small(("plan-pause", i).into(), format!("{} the planned scan of {name}", if p.paused { "Resume" } else { "Pause" }), if p.paused { "Resume" } else { "Pause" })
                    .on_click(cx.listener(move |this, _, _, cx| { if let Err(e) = this.set_plan(flip.clone()) { this.message = Some(format!("That could not be changed. {e}")) } cx.notify() })))
                .child(if self.jobs.asking.as_ref() == Some(&p.uid) {
                    div().flex().gap_2().child(small(("plan-yes", i).into(), format!("Delete the planned scan of {name}"), "Delete").border_color(c(HOT)).text_color(c(HOT)).on_click(cx.listener(move |this, _, _, cx| this.delete_plan(&uid, cx))))
                        .child(small(("plan-no", i).into(), "Keep it".into(), "Keep").on_click(cx.listener(|this, _, _, cx| { this.jobs.asking = None; cx.notify() }))).into_any_element()
                } else {
                    text_button(("plan-delete", i), format!("Delete the planned scan of {name}")).flex_none().size(px(28.)).justify_center().rounded(px(6.)).hover(|s| s.bg(c(RAISED))).tooltip(tip("Delete the plan")).child(icon("trash", 16., SOFT)).on_click(cx.listener(move |this, _, _, cx| { this.jobs.asking = Some(ask.clone()); cx.notify() })).into_any_element()
                }).into_any_element());
        }
        Some(div().id("jobs").flex_none().max_h(relative(0.45)).overflow_y_scroll().rounded(px(12.)).bg(c(PANEL)).children(rows).into_any_element())
    }

    /// How many more there are than the one in the bar.
    pub fn more_jobs(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let n = (self.jobs.running.len() + self.jobs.waiting.len()).checked_sub(1).filter(|n| *n > 0)?;
        Some(text_button("more-jobs", "Show all scans that run or wait").flex_none().h(px(28.)).px_3().rounded(px(8.)).text_color(c(SOFT)).hover(|s| s.bg(c(PANEL))).child(format!("{n} more")).on_click(cx.listener(|this, _, _, cx| this.show(View::Scans, cx))))
    }

    pub fn stop_shown(&mut self, cx: &mut Context<Self>) { if let Some(id) = self.in_bar().map(|r| r.id) { self.cancel_job(id, cx) } }
}

#[cfg(test)]
mod tests {
    use super::{task_words, turn};
    use netsonde_core::Target;
    use std::path::Path;

    #[test] fn networks_side_by_side_and_the_same_one_in_turn() {
        let t = |n: u8| Target::parse(&format!("10.0.{n}.0/24")).unwrap();
        assert_eq!(turn(&[], &[t(1)]), Some(0));
        assert_eq!(turn(&[t(1)], &[t(1), t(2)]), Some(1), "the next network does not wait for the first");
        assert_eq!(turn(&[t(1)], &[t(1)]), None);
        assert_eq!(turn(&[t(1), t(2), t(3)], &[t(4)]), None);
        // The same addresses somewhere else are another network.
        assert_eq!(turn(&[t(1).at(1)], &[t(1).at(2)]), Some(0));
    }

    #[test] fn windows_gets_the_folder_along() {
        assert_eq!(task_words("ab", None), "--scheduled=ab");
        assert_eq!(task_words("ab", Some(Path::new(r"C:\My data\"))), r#"--scheduled=ab "--data=C:\My data""#);
    }
}
