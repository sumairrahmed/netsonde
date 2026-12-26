//! The Scans screen: every scan kept for this target, what each one found, and what can be done with it.
use crate::{icons::icon, theme::{*, px}, view::{Netsonde, View, text_button, tip}};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::{COMPARED, Expected, Options, Profile, Rules, Scan, ScanType};
use netsonde_model::{Keep, Log, Past, duration, file_stamp, now, past, sample, when};
use netsonde_store::Store;
use std::{collections::HashMap, net::IpAddr, ops::Range, path::PathBuf};

/// Scans listed. Older ones stay in the file.
pub const LISTED: usize = 200;

#[derive(Default)]
pub struct Scans {
    /// Oldest first; the screen shows them the other way round.
    pub list: Vec<Past>,
    pub total: usize,
    /// Those stopped before they were finished, the latest first.
    stopped: Vec<Part>,
    /// How each was scanned, to scan again the same way.
    options: HashMap<i64, Options>,
    pub picked: Option<i64>,
    pub loading: bool,
    /// Asking whether to delete the picked scan.
    asking: bool,
    copied: bool,
    /// Whether scans that need not be kept are to be deleted when the list is read next.
    pub tidy: bool,
    /// Only the answer to the latest request is used.
    request: usize,
    scroll: UniformListScrollHandle,
}

pub fn capital(s: String) -> String { let mut ch = s.chars(); ch.next().map(|f| f.to_uppercase().chain(ch).collect()).unwrap_or_default() }

fn read(path: &std::path::Path, target: &netsonde_core::Target, rules: &Rules, keep: Keep, tidy: bool) -> Result<(Vec<Past>, HashMap<i64, Options>, Log, usize), String> {
    let store = Store::open(path).map_err(|e| e.to_string())?;
    let records = store.recent(target, None, (LISTED + COMPARED) as u32).map_err(|e| e.to_string())?;
    let marks: Vec<(i64, Expected)> = records.iter().map(|r| Ok((r.id, store.expected(r.id)?))).collect::<Result<_, netsonde_store::Error>>().map_err(|e| e.to_string())?;
    let about = records.iter().zip(&marks).map(|(r, m)| (r.id, r.profile.clone(), m.1.clone())).collect();
    let options = records.iter().map(|r| (r.id, r.options.clone())).collect();
    let scans: Vec<Scan> = records.into_iter().map(|r| r.scan).collect();
    let mut log = Log::new(&scans, &marks, LISTED, rules);
    if keep != Keep::All {
        // A change nobody has reviewed keeps its scan, and those after it.
        let starts = store.starts(target).map_err(|e| e.to_string())?;
        let waiting = log.events.iter().filter(|e| !e.expected).map(|e| e.scan).min().and_then(|i| starts.iter().position(|s| s.0 == marks[i].0));
        let first = keep.first(&starts.iter().map(|s| s.1).collect::<Vec<_>>(), waiting, now());
        let stays = Keep::stays(first);
        if tidy && stays > 0 { store.delete_before(target, starts[stays].0).map_err(|e| e.to_string())?; }
        let at = starts.get(first).and_then(|s| marks.iter().position(|m| m.0 == s.0)).unwrap_or(0);
        if at > log.first { log = Log::new(&scans, &marks, scans.len() - at, rules) }
    }
    let mut list = past(&scans, about, rules);
    // The extra ones were only read to compare the others with.
    list.drain(..log.first.min(list.len()));
    let total = store.count(target).map_err(|e| e.to_string())?;
    Ok((list, options, log, total))
}

/// A scan that was stopped, for the list.
struct Part { id: i64, started: i64, profile: String, devices: usize, options: Options }

impl Netsonde {
    /// Reads the list away from the window's thread, because old scans have to be compared again.
    pub fn load_scans(&mut self, cx: &mut Context<Self>) {
        if self.sample {
            if self.scans.list.is_empty() {
                let mut scans = sample::history(self.net.rows.len());
                for s in &mut scans { self.labels.apply(&self.target, &mut s.hosts) }
                let marks = sample::marks(&scans);
                let about = marks.iter().map(|m| (m.0, Profile::Services.label().into(), m.1.clone())).collect();
                let rules = self.settings.rules();
                self.changes.log = Log::new(&scans, &marks, LISTED, &rules);
                self.count_left(cx);
                self.scans.list = past(&scans, about, &rules);
                self.scans.total = self.scans.list.len();
            }
            return self.pick_default(cx);
        }
        self.scans.stopped = self.store.as_ref().and_then(|s| s.stopped(&self.target).ok()).unwrap_or_default().into_iter().map(|r| Part { id: r.id, started: r.scan.started, profile: r.profile, devices: r.scan.hosts.len(), options: r.options }).collect();
        let Some(path) = self.store.as_ref().and_then(|s| s.path()) else { return };
        self.scans.request += 1;
        self.scans.loading = true;
        let (request, target) = (self.scans.request, self.target.clone());
        let (rules, keep, tidy) = (self.settings.rules(), self.settings.keep, std::mem::take(&mut self.scans.tidy));
        let work = cx.background_executor().spawn(async move { read(&path, &target, &rules, keep, tidy) });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |this, cx| {
                if this.scans.request != request { return }
                this.scans.loading = false;
                match result {
                    Ok((list, options, log, total)) => { (this.scans.list, this.scans.options, this.changes.log, this.scans.total) = (list, options, log, total); this.count_nets(); this.count_left(cx); this.pick_default(cx) }
                    Err(e) => { this.message = Some(format!("Past scans could not be read: {e}")); cx.notify() }
                }
            });
        }).detach();
        cx.notify();
    }

    fn pick_default(&mut self, cx: &mut Context<Self>) {
        let has = |id: Option<i64>| id.filter(|id| self.scans.list.iter().any(|p| p.id == *id) || self.scans.stopped.iter().any(|p| p.id == *id));
        self.scans.picked = has(self.scans.picked).or(has(self.showing)).or(self.scans.list.last().map(|p| p.id)).or(self.scans.stopped.first().map(|p| p.id));
        cx.notify();
    }

    /// Works out what is left to review, from every scan that is kept.
    pub fn count_left(&mut self, cx: &mut Context<Self>) {
        self.left = self.changes.log.to_review();
        if self.showing.is_none() { self.net.wait(&self.changes.log) }
        self.refilter(cx);
    }

    /// Forgets the list, when another target is chosen.
    pub fn clear_scans(&mut self) { self.clear_reports(); self.changes.clear(); self.left = 0; self.scans = Scans { request: self.scans.request + 1, ..Default::default() } }

    fn pick_scan(&mut self, id: i64, cx: &mut Context<Self>) {
        (self.scans.picked, self.scans.asking, self.scans.copied) = (Some(id), false, false);
        cx.notify();
    }

    /// Shows the results as they were at that scan, in Devices and on the map.
    pub fn open_scan(&mut self, id: i64, addr: Option<IpAddr>, cx: &mut Context<Self>) {
        let latest = self.scans.list.last().is_some_and(|p| p.id == id);
        self.show(self.last_device_view, cx);
        self.show_scan((!latest).then_some(id), cx);
        if let Some(addr) = addr { self.select(addr, cx) }
    }

    fn delete_scan(&mut self, id: i64, cx: &mut Context<Self>) {
        let Some(store) = &self.store else { return };
        self.scans.asking = false;
        if let Err(e) = store.delete(id) {
            self.message = Some(format!("The scan could not be deleted: {e}"));
            return cx.notify();
        }
        self.scans.stopped.retain(|p| p.id != id);
        // The one next to it takes its place, the newer if there is one.
        let list = &mut self.scans.list;
        if let Some(i) = list.iter().position(|p| p.id == id) {
            list.remove(i);
            self.scans.picked = list.get(i).or(list.last()).map(|p| p.id);
        }
        if self.showing == Some(id) { self.showing = None }
        self.reload(cx);
        (self.message, self.notice) = (None, Some("Scan deleted".into()));
    }

    fn save_scan(&mut self, id: i64, started: i64, cx: &mut Context<Self>) {
        let xml = match self.store.as_ref().map(|s| s.xml(id)) { Some(Ok(xml)) => xml, _ => { self.message = Some("The scan could not be read".into()); return cx.notify() } };
        let folder = std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join("Documents")).filter(|d| d.is_dir()).unwrap_or_default();
        let name: String = self.name_of(&self.target).chars().map(|ch| if ch.is_alphanumeric() || ch == '.' { ch } else { '-' }).take(60).collect();
        let answer = cx.prompt_for_new_path(&folder, Some(&format!("{name}-{}.xml", file_stamp(started))));
        cx.spawn(async move |this, cx| {
            let result = match answer.await {
                Ok(Ok(Some(path))) => std::fs::write(&path, xml).map(|_| path).map_err(|e| e.to_string()),
                Ok(Err(e)) => Err(e.to_string()),
                _ => return,
            };
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok(path) => (this.message, this.notice) = (None, Some(format!("Saved to {}", path.display()))),
                    Err(e) => this.message = Some(format!("The file could not be saved: {e}")),
                }
                cx.notify();
            });
        }).detach();
    }

    pub fn scans_table(&self, cx: &mut Context<Self>) -> AnyElement {
        if self.scans.list.is_empty() && self.scans.stopped.is_empty() {
            return div().flex_1().text_color(c(SOFT)).child(if self.scans.loading { "Reading past scans".to_string() } else { format!("{} has no finished scans yet", self.name_of(&self.target)) }).into_any_element();
        }
        let head = |w: f32, name: &'static str| div().w(relative(w)).flex_none().pr_2().truncate().child(name);
        let n = self.scans.list.len();
        let rows = n + self.scans.stopped.len();
        div().flex_1().min_h_0().flex().flex_col()
            .child(div().flex_none().h(px(36.)).px_4().flex().items_center().text_color(c(SOFT)).border_b_1().border_color(c(LINE))
                .child(head(0.37, "Scan")).child(head(0.13, "Devices")).child(head(0.16, "Open ports")).child(head(0.18, "Changes")).child(head(0.16, "Took")))
            .child(div().flex_1().min_h_0().relative().child(uniform_list("scans", rows, cx.processor(|this, range: Range<usize>, _, cx| range.map(|n| this.scan_row(n, cx)).collect::<Vec<_>>())).track_scroll(&self.scans.scroll).size_full())
                .vertical_scrollbar(&self.scans.scroll))
            .when(self.scans.total > n && !self.scans.loading, |d| d.child(div().flex_none().py_2().text_color(c(SOFT)).child(if n == LISTED { format!("The latest {LISTED} of {} scans", self.scans.total) } else {
                format!("{} not shown, because of what you chose to keep in Settings", match self.scans.total - n { 1 => "1 older scan is".into(), more => format!("{more} older scans are") })
            })))
            .into_any_element()
    }

    /// Which scan is in this row, the latest first: one of the finished ones, or one that was stopped.
    fn in_row(&self, n: usize) -> Result<usize, usize> {
        let (done, part) = (&self.scans.list, &self.scans.stopped);
        let (mut d, mut p) = (0, 0);
        loop {
            let stopped = match (done.len().checked_sub(d + 1).map(|i| (done[i].started, done[i].id)), part.get(p).map(|x| (x.started, x.id))) { (Some(a), Some(b)) => b > a, (None, _) => true, (_, None) => false };
            if d + p == n { return if stopped { Err(p.min(part.len().saturating_sub(1))) } else { Ok(d) } }
            if stopped { p += 1 } else { d += 1 }
        }
    }

    fn stopped_row(&self, p: &Part, cx: &mut Context<Self>) -> AnyElement {
        let (id, on) = (p.id, self.scans.picked == Some(p.id));
        let title = capital(when(p.started, now()));
        let cell = |w: f32| div().w(relative(w)).flex_none().pr_2().truncate();
        div().id(("scan", id as usize)).role(Role::Row).aria_label(format!("{title}, {}, stopped, {} devices", p.profile, p.devices)).aria_selected(on).tab_index(0)
            .h(px(49.)).w_full().px_4().flex().items_center().border_b_1().border_color(c(LINE)).cursor_pointer()
            .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL)))).focus_visible(|s| s.bg(c(RAISED)))
            .on_click(cx.listener(move |this, e: &ClickEvent, _, cx| if e.click_count() == 2 { this.open_scan(id, None, cx) } else { this.pick_scan(id, cx) }))
            .child(cell(0.37).child(div().truncate().font_weight(FontWeight::MEDIUM).text_color(c(SOFT)).child(title)).child(div().truncate().text_size(px(13.)).line_height(px(16.)).text_color(c(SOFT)).child(p.profile.clone())))
            .child(cell(0.13).text_color(c(SOFT)).child(crate::view::thousands(p.devices))).child(cell(0.16)).child(cell(0.34).text_color(c(SOFT)).child("Stopped, not compared"))
            .into_any_element()
    }

    fn scan_row(&self, n: usize, cx: &mut Context<Self>) -> AnyElement {
        let last = self.scans.list.len().saturating_sub(1);
        let n = match self.in_row(n) { Ok(n) => n, Err(i) => return self.scans.stopped.get(i).map_or_else(|| div().into_any_element(), |p| self.stopped_row(p, cx)) };
        let p = &self.scans.list[last - n];
        let (id, on) = (p.id, self.scans.picked == Some(p.id));
        let title = capital(when(p.started, now()));
        let changes = match p.changes() { _ if p.first => "First scan".into(), 0 => "None".into(), 1 => "1 change".into(), n => format!("{n} changes") };
        let cell = |w: f32| div().w(relative(w)).flex_none().pr_2().truncate();
        div().id(("scan", id as usize)).role(Role::Row).aria_label(format!("{title}, {}, {} devices, {changes}", p.profile, p.devices)).aria_selected(on).tab_index(0)
            .h(px(49.)).w_full().px_4().flex().items_center().border_b_1().border_color(c(LINE)).cursor_pointer()
            .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL)))).focus_visible(|s| s.bg(c(RAISED)))
            .on_click(cx.listener(move |this, e: &ClickEvent, _, cx| if e.click_count() == 2 && !this.sample { this.open_scan(id, None, cx) } else { this.pick_scan(id, cx) }))
            .child(cell(0.37).child(div().truncate().font_weight(FontWeight::MEDIUM).child(title))
                .child(div().truncate().text_size(px(13.)).line_height(px(16.)).text_color(c(SOFT)).child(if n == 0 { format!("{}, latest", p.profile) } else { p.profile.clone() })))
            .child(cell(0.13).child(crate::view::thousands(p.devices)))
            .child(cell(0.16).child(if p.ports_checked == 0 { div().text_color(c(SOFT)).child("Not checked").into_any_element() } else { crate::view::thousands(p.open_ports).into_any_element() }))
            .child(cell(0.18).text_color(c(if p.to_review > 0 { HOT } else if p.changes() > 0 { TEXT } else { SOFT })).child(changes))
            .child(cell(0.16).text_color(c(SOFT)).child(p.took.map(duration).unwrap_or("Unknown".into())))
            .into_any_element()
    }

    pub fn scan_details(&self, cx: &mut Context<Self>) -> AnyElement {
        let panel = div().id("scan-details").w(px(304.)).flex_none().h_full().bg(c(PANEL)).overflow_y_scroll();
        let Some(p) = self.scans.list.iter().find(|p| Some(p.id) == self.scans.picked) else {
            let Some(p) = self.scans.stopped.iter().find(|p| Some(p.id) == self.scans.picked) else { return panel.p_6().text_color(c(SOFT)).child("What a scan found appears here").into_any_element() };
            return panel.child(self.stopped_details(p, cx)).into_any_element();
        };
        let (id, started, hot) = (p.id, p.started, p.to_review > 0);
        let fact = |name: &'static str, value: String| div().flex().gap_3().child(div().w(px(88.)).flex_none().text_color(c(SOFT)).child(name)).child(div().flex_1().min_w_0().child(value));
        let rule = || div().mt_5().border_t_1().border_color(c(RAISED));
        // With `off`, the action is dimmed and says why it cannot be used.
        let action = |id: &'static str, name: &'static str, glyph: &'static str, off: Option<&'static str>, about: String| {
            let tone = if off.is_some() { OFF } else { SOFT };
            text_button(id, name).h(px(40.)).gap_3().rounded(px(6.)).when(off.is_some(), |d| d.text_color(c(OFF)).cursor_default())
                .when(off.is_some() || !about.is_empty(), |d| d.tooltip(tip(off.map(String::from).unwrap_or(about)))).child(icon(glyph, 18., tone)).child(name)
        };
        let made_up = self.sample.then_some("Not available with sample data");
        let away = self.away(&self.target);
        let busy = made_up.or(away.is_some().then_some("Connect to that network first"));
        let again = self.scans.options.get(&p.id).map(|o| ScanType { name: p.profile.clone(), options: o.clone() });
        let rows = p.changed.iter().map(|(name, addr, note, hot)| (name, *addr, note.clone(), *hot, self.sample)).chain(p.gone.iter().map(|(name, addr)| (name, *addr, "Gone".to_string(), false, true)));
        const MOST: usize = 8;
        let all = p.changed.len() + p.gone.len();
        let changed: Vec<_> = rows.take(MOST).enumerate().map(|(i, (name, addr, note, hot, fixed))| {
            text_button(("changed", i), format!("{name}, {addr}, {note}")).mx(px(-8.)).px_2().py(px(6.)).gap_3().justify_between().rounded(px(6.))
                .when(fixed, |d| d.cursor_default())
                .when(!fixed, |d| d.hover(|s| s.bg(c(SELECTED))).on_click(cx.listener(move |this, _, _, cx| this.open_scan(id, Some(addr), cx))))
                .child(div().min_w_0().child(div().truncate().child(name.clone())).child(div().text_size(px(13.)).line_height(px(16.)).text_color(c(SOFT)).child(addr.to_string())))
                .child(div().flex_none().text_size(px(13.)).text_color(c(if hot { HOT } else { SOFT })).child(note))
        }).collect();

        panel.child(div().p_6().pt_5().flex().flex_col()
            .child(div().flex().items_center().gap_4().child(icon("radar", 36., if hot { HOT } else { LIME }))
                .child(div().min_w_0().child(div().text_size(px(20.)).line_height(px(24.)).font_weight(FontWeight::MEDIUM).child(capital(when(p.started, now())))).child(div().text_color(c(SOFT)).child(p.profile.clone()))))
            .child(div().mt_4().text_size(px(15.)).line_height(px(22.)).text_color(c(if hot { HOT } else { SOFT })).child(capital(p.sentence())))
            .when(all > 0, |d| d.child(div().mt_2().flex().flex_col().children(changed).when(all > MOST, |d| d.child(div().py_1().text_color(c(SOFT)).child(format!("and {} more", all - MOST))))))
            .child(rule().pt_4().flex().flex_col().gap_2()
                .child(fact("Devices", if p.unchecked > 0 { format!("{}, {} not checked", crate::view::thousands(p.devices), crate::view::thousands(p.unchecked)) } else { crate::view::thousands(p.devices) }))
                .when(p.ports_checked > 0, |d| d.child(fact("Open ports", crate::view::thousands(p.open_ports))))
                .child(fact("Looked at", match p.ports_checked { 0 => "Devices only, no ports".into(), 1 => "1 port per device".into(), n => format!("{} ports per device", crate::view::thousands(n.min(65_535))) } + &if p.udp_checked > 0 { format!(", and {} over UDP", p.udp_checked) } else { String::new() }))
                .child(fact("Took", p.took.map(duration).unwrap_or("Unknown".into())))
                .when(!p.nmap_version.is_empty(), |d| d.child(fact("Nmap", p.nmap_version.clone()))))
            .when_some(p.command.clone(), |d, command| d.child(rule().pt_4().child(div().font_family(MONO).text_size(px(13.)).text_color(c(SOFT)).flex().flex_wrap()
                // In pieces, so that a line ends only at a space or after a comma.
                .children(command.split(' ').flat_map(|word| word.split_inclusive(',')).map(|part| div().when(!part.ends_with(',') && !command.ends_with(part), |d| d.mr_2()).child(part.to_string()))))))
            .child(rule().pt_2().flex().flex_col()
                .child(action("open", "Open results", "monitor", made_up, "Shows the devices as this scan found them".into()).when(!self.sample, |d| d.on_click(cx.listener(move |this, _, _, cx| this.open_scan(id, None, cx)))))
                .when_some(again, |d, again| d.child(action("again", "Scan again", "radar", busy, format!("Scans {} the same way now", self.name_of(&self.target)))
                    .when(busy.is_none(), |d| d.on_click(cx.listener(move |this, _, _, cx| this.scan(again.clone(), cx))))))
                .when_some(p.command.clone(), |d, command| d.child(action("copy", if self.scans.copied { "Command copied" } else { "Copy command" }, if self.scans.copied { "check" } else { "copy" }, None, String::new())
                    .on_click(cx.listener(move |this, _, _, cx| { cx.write_to_clipboard(ClipboardItem::new_string(command.clone())); this.scans.copied = true; cx.notify() }))))
                .child(action("save", "Save as XML", "download", made_up, "Nmap's own file, which Zenmap and other tools can open".into()).when(!self.sample, |d| d.on_click(cx.listener(move |this, _, _, cx| this.save_scan(id, started, cx)))))
                .when(!self.scans.asking, |d| d.child(action("delete", "Delete scan", "trash", made_up, String::new()).when(!self.sample, |d| d.on_click(cx.listener(|this, _, _, cx| { this.scans.asking = true; cx.notify() })))))
                .when(self.scans.asking, |d| d.child(div().mt_2().p_4().rounded(px(8.)).bg(c(SELECTED))
                    .child(div().child("Delete this scan for good? Newer scans will be compared without it"))
                    .child(div().mt_3().flex().gap_2()
                        .child(text_button("delete-yes", "Delete this scan for good").h(px(32.)).px_3().rounded(px(8.)).bg(c(HOT)).text_color(c(GROUND)).font_weight(FontWeight::SEMIBOLD).child("Delete").on_click(cx.listener(move |this, _, _, cx| this.delete_scan(id, cx))))
                        .child(text_button("delete-no", "Keep this scan").h(px(32.)).px_3().rounded(px(8.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(RAISED))).child("Keep").on_click(cx.listener(|this, _, _, cx| { this.scans.asking = false; cx.notify() }))))))))
            .into_any_element()
    }

    fn stopped_details(&self, p: &Part, cx: &mut Context<Self>) -> Div {
        let (id, again) = (p.id, ScanType { name: p.profile.clone(), options: p.options.clone() });
        let action = |id: &'static str, name: &'static str, glyph: &'static str| text_button(id, name).h(px(40.)).gap_3().rounded(px(6.)).child(icon(glyph, 18., SOFT)).child(name);
        let away = self.away(&self.target);
        div().p_6().pt_5().flex().flex_col()
            .child(div().flex().items_center().gap_4().child(icon("radar", 36., SOFT)).child(div().min_w_0().child(div().text_size(px(20.)).line_height(px(24.)).font_weight(FontWeight::MEDIUM).child(capital(when(p.started, now())))).child(div().text_color(c(SOFT)).child(p.profile.clone()))))
            .child(div().mt_4().text_size(px(15.)).line_height(px(22.)).text_color(c(SOFT)).child(format!("Stopped before it was finished, with {} found. It is not compared with other scans, and they are not compared with it", if p.devices == 1 { "1 device".into() } else { format!("{} devices", crate::view::thousands(p.devices)) })))
            .child(div().mt_5().border_t_1().border_color(c(RAISED)).pt_2().flex().flex_col()
                .child(action("open", "Open results", "monitor").on_click(cx.listener(move |this, _, _, cx| this.open_scan(id, None, cx))))
                .child(action("again", "Scan again", "radar").when_some(away.clone(), |d, why| d.text_color(c(OFF)).cursor_default().tooltip(tip(why))).when(away.is_none(), |d| d.on_click(cx.listener(move |this, _, _, cx| this.scan(again.clone(), cx)))))
                .child(action("delete", "Delete scan", "trash").on_click(cx.listener(move |this, _, _, cx| this.delete_scan(id, cx)))))
    }

    /// Says that what is on screen is not the latest scan.
    pub fn earlier_notice(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        self.showing?;
        let at = when(self.net.started?, now());
        Some(div().flex_none().h(px(44.)).pl_4().pr_2().flex().items_center().gap_3().rounded(px(8.)).bg(c(SELECTED))
            .child(icon("history", 18., TEXT)).child(div().flex_1().min_w_0().truncate().child(if self.stopped { format!("Results from {at}, from a scan that was stopped. Nothing was compared") } else { format!("Results from {at}, not the latest scan") }))
            .when(self.scans.total > 0, |d| d.child(text_button("latest", "Show the latest scan").flex_none().h(px(28.)).px_3().rounded(px(6.)).bg(c(RAISED)).hover(|s| s.bg(c(EDGE))).child("Show latest").on_click(cx.listener(|this, _, _, cx| this.show_scan(None, cx))))))
    }

    pub fn on_scans(&self) -> bool { self.view == View::Scans }
    pub fn on_new_scan(&self) -> bool { self.view == View::New }
}
