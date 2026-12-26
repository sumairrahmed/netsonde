//! The Changes screen: what the latest scan found to be different, everything that changed before that, and
//! a history that shows each changed port in every scan and compares any two of them.
use crate::{icons::{icon, kind_icon}, scans_view::capital, theme::{*, px}, view::{Netsonde, View, text_button, tip}};
use gpui_kit::component::{button::Button, menu::{DropdownMenu as _, PopupMenuItem}, scroll::ScrollableElement as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_core::Change;
use netsonde_model::{Cell, Event, Log, day_and_time, now, since_label, what, when};
use std::{collections::{HashMap, HashSet}, net::IpAddr, ops::Range};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Tab { #[default] Review, All, History }

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Sort { #[default] All, Opened, Closed, Devices }

impl Sort {
    const LIST: [Sort; 4] = [Sort::All, Sort::Opened, Sort::Closed, Sort::Devices];
    fn label(self) -> &'static str { match self { Sort::All => "All changes", Sort::Opened => "Ports opened", Sort::Closed => "Ports closed", Sort::Devices => "Devices" } }
    fn has(self, ch: Change) -> bool {
        match self { Sort::All => true, Sort::Opened => matches!(ch, Change::Opened(_)), Sort::Closed => matches!(ch, Change::Closed(_)), Sort::Devices => matches!(ch, Change::NewDevice | Change::Gone) }
    }
}

#[derive(Default)]
pub struct Changes {
    pub log: Log,
    pub tab: Tab,
    sort: Sort,
    /// Ids of the two scans compared; the latest and the one before it if none were chosen.
    pair: Option<(i64, i64)>,
    /// The last scan with a column, by place; the latest if none was chosen.
    end: Option<usize>,
    /// What the panel is about: address and port of a track, and the id of a scan.
    picked: Option<(IpAddr, Option<netsonde_core::PortId>, i64)>,
    /// Marked while the screen was in use. They stay in the list, so that a mark can be taken back.
    kept: Vec<(i64, IpAddr, Change)>,
    list_scroll: UniformListScrollHandle,
    history_scroll: UniformListScrollHandle,
}

/// One line of the list.
enum Line { Scan(usize, usize), Change(usize) }
/// One line of the history.
enum Row { Title(String, bool), Track(usize) }

/// Scans shown in the panel.
const STRIP: usize = 13;
/// Width of the names next to the history, and the least a column needs.
const NAMES: f32 = 232.;
const COLUMN: f32 = 46.;

/// No room for the compared scans next to the title; they get a line of their own.
fn narrow(window: &Window) -> bool { window.viewport_size().width < px(1400.) }

fn count(n: usize, one: &str) -> String { format!("{n} {one}{}", if n == 1 { "" } else { "s" }) }

impl Changes {
    /// Empties the screen for another target, keeping how it is shown.
    pub fn clear(&mut self) { *self = Self { tab: self.tab, sort: self.sort, ..Default::default() } }

    fn place(&self, id: i64) -> Option<usize> { self.log.scans.iter().position(|s| s.0 == id) }
    /// The places of the two scans compared.
    fn compared(&self) -> (usize, usize) {
        let last = self.log.latest();
        self.pair.and_then(|(a, b)| Some((self.place(a)?, self.place(b)?))).filter(|(a, b)| a < b).unwrap_or((last.saturating_sub(1), last))
    }

    fn compare(&mut self, from: usize, to: usize) {
        let last = self.log.latest();
        self.pair = (to != last || from + 1 != last).then(|| (self.log.scans[from].0, self.log.scans[to].0));
    }

    fn lines(&self, query: &str) -> Vec<Line> {
        let mut out = vec![];
        let events = self.log.events.iter().enumerate().filter(|(_, e)| self.tab != Tab::Review || !e.expected || e.scan == self.log.latest() || self.kept.contains(&(self.log.scans[e.scan].0, e.addr, e.change)))
            .filter(|(_, e)| self.sort.has(e.change) && (self.log.tracks[e.track].matches(query)));
        let mut head = 0;
        for (i, e) in events {
            match out.get_mut(head) { Some(Line::Scan(scan, n)) if *scan == e.scan => *n += 1, _ => { head = out.len(); out.push(Line::Scan(e.scan, 1)) } }
            out.push(Line::Change(i));
        }
        out
    }

    fn rows(&self, query: &str) -> Vec<Row> {
        let (from, to) = self.compared();
        let label = |i: usize| when(self.log.scans[i].1, now());
        let (differ, same): (Vec<usize>, Vec<usize>) = (0..self.log.tracks.len()).filter(|&t| self.log.tracks[t].matches(query)).partition(|&t| self.log.differs(t, from, to));
        let title = format!("{} between {} and {}", if differ.is_empty() { "No differences".into() } else { count(differ.len(), "difference") }, label(from), label(to));
        let mut out = vec![Row::Title(title, true)];
        out.extend(differ.into_iter().map(Row::Track));
        if !same.is_empty() { out.push(Row::Title("Changed at another time".into(), false)); out.extend(same.into_iter().map(Row::Track)) }
        out
    }

    /// The track and scan the panel is about: what was picked if it is on show, otherwise the first line.
    fn current(&self, query: &str) -> Option<(usize, usize)> {
        let picked = self.picked.and_then(|(addr, port, id)| Some((self.log.tracks.iter().position(|t| t.addr == addr && t.port == port)?, self.place(id)?)));
        if self.tab == Tab::History {
            let rows = self.rows(query);
            let mut tracks = rows.iter().filter_map(|r| match r { Row::Track(t) => Some(*t), _ => None });
            let first = tracks.clone().next()?;
            return Some((picked.map(|p| p.0).filter(|p| tracks.any(|t| t == *p)).unwrap_or(first), self.compared().1));
        }
        let lines = self.lines(query);
        let mut events = lines.iter().filter_map(|l| match l { Line::Change(e) => Some((self.log.events[*e].track, self.log.events[*e].scan)), _ => None });
        let first = events.clone().next()?;
        Some(picked.filter(|p| events.any(|e| e == *p)).unwrap_or(first))
    }
}

impl Netsonde {
    pub fn on_changes(&self) -> bool { self.view == View::Changes }

    fn pick_change(&mut self, track: usize, scan: usize, cx: &mut Context<Self>) {
        let log = &self.changes.log;
        self.changes.picked = Some((log.tracks[track].addr, log.tracks[track].port, log.scans[scan].0));
        cx.notify();
    }

    /// Marks changes as expected, or takes the marks back.
    fn expect(&mut self, events: &[usize], expected: bool, cx: &mut Context<Self>) {
        let marks = self.marks_for(events, expected);
        if expected {
            let new: Vec<_> = events.iter().map(|&i| { let e = &self.changes.log.events[i]; (self.changes.log.scans[e.scan].0, e.addr, e.change) }).collect();
            self.changes.kept.extend(new);
        }
        self.mark(marks, cx);
    }

    /// Marks are saved for a scan and a device at a time, so the device's other changes go along as they are.
    pub fn marks_for(&self, events: &[usize], expected: bool) -> Vec<(Option<i64>, IpAddr, Vec<Change>)> {
        let log = &self.changes.log;
        let chosen: HashSet<usize> = events.iter().copied().collect();
        let mut marks: HashMap<(usize, IpAddr), Vec<Change>> = events.iter().map(|&i| ((log.events[i].scan, log.events[i].addr), vec![])).collect();
        for (i, e) in log.events.iter().enumerate() {
            if let Some(m) = marks.get_mut(&(e.scan, e.addr)) && (if chosen.contains(&i) { expected } else { e.expected }) { m.push(e.change) }
        }
        marks.into_iter().map(|((scan, addr), changes)| (Some(log.scans[scan].0), addr, changes)).collect()
    }

    /// What stands next to the title: filters, or the scans to compare, and the three ways to look.
    pub fn changes_controls(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let ch = &self.changes;
        let bar = div().flex_none().flex().items_center().gap_2();
        let bar = if ch.tab == Tab::History {
            bar.when(!narrow(window), |d| d.children(self.compare_menus(cx)))
        } else {
            let (view, sort) = (cx.entity().downgrade(), ch.sort);
            bar.child(Button::new("sort").outline().h(px(36.)).label(sort.label()).dropdown_caret(true).dropdown_menu(move |menu, _, _| Sort::LIST.into_iter().fold(menu, |menu, s| {
                let view = view.clone();
                menu.item(PopupMenuItem::new(s.label()).checked(s == sort).on_click(move |_, _, cx| { let _ = view.update(cx, |this, cx| { this.changes.sort = s; cx.notify() }); }))
            })))
        };
        let tab = |id: &'static str, name: String, tab: Tab, cx: &mut Context<Self>| {
            let on = ch.tab == tab;
            text_button(id, name.clone()).aria_selected(on).h(px(28.)).px_3().rounded(px(5.)).when(on, |d| d.bg(c(RAISED))).when(!on, |d| d.text_color(c(SOFT))).child(name)
                .on_click(cx.listener(move |this, _, _, cx| { this.changes.tab = tab; cx.notify() }))
        };
        bar.child(div().p(px(3.)).flex().border_1().border_color(c(EDGE)).rounded(px(8.))
            .child(tab("tab-review", format!("To review {}", ch.log.to_review()), Tab::Review, cx)).child(tab("tab-all", format!("All {}", ch.log.events.len()), Tab::All, cx)).child(tab("tab-history", "History".into(), Tab::History, cx)))
    }

    fn compare_menus(&self, cx: &mut Context<Self>) -> Option<Div> {
        let (scans, (from, to)) = (self.changes.log.scans.len(), self.changes.compared());
        (scans > 1).then(|| div().flex_none().flex().items_center().gap_2().child(div().text_color(c(SOFT)).child("Compare")).child(self.scan_menu("from", from, 0..to, cx)).child(div().text_color(c(SOFT)).child("with")).child(self.scan_menu("to", to, 1..scans, cx)))
    }

    fn scan_menu(&self, id: &'static str, chosen: usize, from: Range<usize>, cx: &mut Context<Self>) -> impl IntoElement {
        let log = &self.changes.log;
        let view = cx.entity().downgrade();
        let first = log.first;
        let scans: Vec<(usize, String)> = from.filter(|&i| i >= first).rev().map(|i| (i, capital(when(log.scans[i].1, now())))).collect();
        let label = capital(when(log.scans[chosen].1, now()));
        Button::new(id).outline().h(px(36.)).label(label).dropdown_caret(true).dropdown_menu(move |menu, _, _| scans.iter().cloned().fold(menu.scrollable(true).max_h(px(420.)), |menu, (i, name)| {
            let view = view.clone();
            menu.item(PopupMenuItem::new(name).checked(i == chosen).on_click(move |_, _, cx| { let _ = view.update(cx, |this, cx| {
                let (a, b) = this.changes.compared();
                let (a, b) = if id == "from" { (i, b) } else { (a.min(i.saturating_sub(1)), i) };
                // The list may have been read again since the menu opened.
                if a < b && b < this.changes.log.scans.len() { this.changes.compare(a, b); this.changes.end = Some(b) }
                cx.notify()
            }); }))
        }))
    }

    pub fn changes_body(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let say = |text: String| div().flex_1().text_color(c(SOFT)).child(text).into_any_element();
        let ch = &self.changes;
        if self.scans.loading && ch.log.scans.is_empty() { return say("Reading past scans".into()) }
        match ch.log.scans.as_slice() {
            [] => return say("Changes are worked out from scans that were kept, and there are none".into()),
            [_] => return say("Changes are shown from the second scan on".into()),
            _ => {}
        }
        if ch.tab == Tab::History { return if ch.log.tracks.is_empty() { say("Nothing has changed in any scan yet".into()) } else { self.history(window, cx) } }
        let lines = ch.lines(&self.search);
        if lines.is_empty() {
            let filtered = !self.search.trim().is_empty() || ch.sort != Sort::All;
            let any = if ch.tab == Tab::Review { ch.log.to_review() > 0 } else { !ch.log.events.is_empty() };
            return say(if filtered && any { "No changes match. Try part of a name, or a port number".into() } else if ch.tab == Tab::Review { format!("Nothing to review. The latest scan was {}", when(ch.log.scans[ch.log.latest()].1, now())) } else { "Nothing has changed in any scan yet".into() });
        }
        let current = ch.current(&self.search);
        let groups = lines.iter().filter(|l| matches!(l, Line::Scan(..))).count();
        div().flex_1().min_h_0().relative().mt(px(-8.))
            .child(uniform_list("changes", lines.len(), cx.processor(move |this, range: Range<usize>, _, cx| range.map(|n| match lines[n] {
                Line::Scan(scan, size) => this.change_head(scan, size, n == 0 && groups > 1, cx),
                Line::Change(e) => this.change_row(e, current, cx),
            }).collect::<Vec<_>>())).track_scroll(&ch.list_scroll).size_full())
            .vertical_scrollbar(&ch.list_scroll).into_any_element()
    }

    fn change_head(&self, scan: usize, size: usize, whole: bool, cx: &mut Context<Self>) -> AnyElement {
        let log = &self.changes.log;
        let left = log.left_in(scan);
        let about = if left > 0 { format!("{left} to review") } else if scan == log.latest() { "All reviewed".into() } else { count(size, "change") };
        // With several scans in the list, the first line also offers to clear all of them.
        let shown: Vec<usize> = self.changes.lines(&self.search).into_iter().filter_map(|l| match l { Line::Change(e) if !log.events[e].expected && (whole || log.events[e].scan == scan) => Some(e), _ => None }).collect();
        let name = if whole { format!("Mark all {} as expected", shown.len()) } else { "Mark these as expected".into() };
        div().h(px(57.)).w_full().pb_2().flex().items_end().gap_3().border_b_1().border_color(c(LINE))
            .child(div().text_size(px(15.)).line_height(px(28.)).font_weight(FontWeight::MEDIUM).child(capital(when(log.scans[scan].1, now()))))
            .child(div().flex_1().line_height(px(28.)).text_color(c(SOFT)).child(about))
            .when(shown.len() > 1, |d| d.child(text_button(("expect-all", scan), name.clone()).h(px(28.)).px_3().mr_2().gap_2().rounded(px(8.)).text_color(c(SOFT)).hover(|s| s.bg(c(PANEL)).text_color(c(TEXT))).child(icon("check", 16., SOFT)).child(name)
                .on_click(cx.listener(move |this, _, _, cx| this.expect(&shown, true, cx)))))
            .into_any_element()
    }

    fn change_row(&self, i: usize, current: Option<(usize, usize)>, cx: &mut Context<Self>) -> AnyElement {
        let log = &self.changes.log;
        let e = &log.events[i];
        let (track, scan) = (e.track, e.scan);
        let (hot, on) = (!e.expected, current == Some((track, scan)));
        let (title, expected) = (what(e.change), e.expected);
        let cell = |part: f32| div().flex_grow(part).flex_shrink(1.).flex_basis(px(0.)).min_w_0().pr_3().truncate();
        div().id(("change", i)).role(Role::Row).aria_label(format!("{}, {}, {title}{}", e.name, e.addr, if expected { ", expected" } else { "" })).aria_selected(on).tab_index(0)
            .h(px(57.)).w_full().pl_4().pr_2().flex().items_center().border_b_1().border_color(c(LINE)).cursor_pointer()
            .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL)))).focus_visible(|s| s.bg(c(RAISED)))
            .on_click(cx.listener(move |this, _, _, cx| this.pick_change(track, scan, cx)))
            .child(icon(kind_icon(e.kind), 20., if hot { HOT } else { SOFT }))
            .child(cell(5.).ml_3().child(div().truncate().font_weight(FontWeight::MEDIUM).child(e.name.clone())).child(div().truncate().text_size(px(13.)).line_height(px(16.)).text_color(c(SOFT)).child(e.addr.to_string())))
            .child(cell(5.).text_color(c(if hot { HOT } else { SOFT })).child(title.clone()))
            .child(cell(7.).text_color(c(SOFT)).child(log.note(e, now())))
            .child(div().w(px(100.)).flex_none().flex().justify_end().map(|d| {
                let button = text_button(("expect", i), format!("{} {title} on {}", if expected { "Undo expected," } else { "Mark as expected," }, e.name)).h(px(32.)).px_3().gap_2().rounded(px(8.)).hover(|s| s.bg(c(RAISED)))
                    .on_click(cx.listener(move |this, _, _, cx| { cx.stop_propagation(); this.expect(&[i], !expected, cx) }));
                d.child(if expected { button.text_color(c(SOFT)).child(icon("check", 16., LIME)).child("Undo") } else { button.border_1().border_color(c(EDGE)).child("Expected") })
            }))
            .into_any_element()
    }

    /// The places of the scans that have a column: as many as fit.
    fn columns(&self, window: &Window) -> Range<usize> {
        let log = &self.changes.log;
        let room = f32::from(window.viewport_size().width) / scale() - 208. - 304. - 48. - 24. - NAMES;
        let n = ((room / COLUMN) as usize).clamp(4, 24);
        let end = (self.changes.end.unwrap_or(log.latest()).min(log.latest()) + 1).max((log.first + n).min(log.scans.len()));
        end.saturating_sub(n).max(log.first)..end
    }

    fn history(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let ch = &self.changes;
        let (from, to) = ch.compared();
        let shown = self.columns(window);
        let rows = ch.rows(&self.search);
        let current = ch.current(&self.search).map(|c| c.0);
        let step = (shown.len() / 2).max(1);
        let (first, last, end) = (ch.log.first, ch.log.latest(), shown.end - 1);
        let turn = |id: &'static str, name: &'static str, glyph: &'static str, to: Option<usize>, cx: &mut Context<Self>| {
            text_button(id, name).size(px(28.)).justify_center().rounded(px(6.)).tooltip(tip(name)).child(icon(glyph, 16., if to.is_some() { TEXT } else { OFF }))
                .when(to.is_none(), |d| d.cursor_default()).when_some(to, |d, to| d.hover(|s| s.bg(c(PANEL))).on_click(cx.listener(move |this, _, _, cx| { this.changes.end = Some(to); cx.notify() })))
        };
        let head = div().flex_none().h(px(44.)).px_3().flex().items_end().border_b_1().border_color(c(LINE)).text_color(c(SOFT))
            .child(div().w(px(NAMES)).flex_none().pr_3().h_full().flex().items_center().child(div().flex_1().child("Device and port"))
                .when(shown.start > first || end < last, |d| d.child(turn("earlier", "Earlier scans", "chevron-left", (shown.start > first).then(|| (end - step).max(first)), cx)).child(turn("later", "Later scans", "chevron-right", (end < last).then(|| (end + step).min(last)), cx))))
            .children(shown.clone().map(|i| {
                let on = i == from || i == to;
                let (day, time) = day_and_time(ch.log.scans[i].1);
                text_button(("column", i), format!("Compare the scan from {day} {time} with the one before it")).flex_1().min_w_0().max_w(px(96.)).h_full().flex_col().justify_center().text_size(px(12.)).line_height(px(16.)).whitespace_nowrap()
                    .border_b_2().border_color(c(if on { LIME } else { GROUND })).when(on, |d| d.text_color(c(TEXT)))
                    .when(i > first, |d| d.hover(|s| s.bg(c(PANEL))).tooltip(tip("Compare with the scan before it")).on_click(cx.listener(move |this, _, _, cx| { this.changes.compare(i - 1, i); cx.notify() })))
                    .when(i <= first, |d| d.cursor_default())
                    .child(day).child(time)
            }));
        let key = |name: &'static str, look: Div| div().flex().items_center().gap_2().child(look.w(px(16.)).h(px(12.))).child(name);
        div().flex_1().min_h_0().flex().flex_col().when(narrow(window), |d| d.children(self.compare_menus(cx))).child(head)
            .child(div().flex_1().min_h_0().relative().child(uniform_list("history", rows.len(), cx.processor(move |this, range: Range<usize>, _, cx| range.map(|n| match &rows[n] {
                Row::Title(text, main) => div().h(px(49.)).w_full().px_3().pb_2().flex().items_end().text_size(px(15.)).when(*main, |d| d.font_weight(FontWeight::MEDIUM)).when(!*main, |d| d.text_color(c(SOFT))).child(div().truncate().child(text.clone())).into_any_element(),
                Row::Track(t) => this.track_row(*t, shown.clone(), current == Some(*t), cx),
            }).collect::<Vec<_>>())).track_scroll(&ch.history_scroll).size_full()).vertical_scrollbar(&ch.history_scroll))
            .child(div().flex_none().pt_3().pb_1().flex().flex_wrap().gap_x_5().gap_y_1().text_size(px(13.)).text_color(c(SOFT))
                .child(key("Open or on the network", div().bg(c(OPEN_CELL)))).child(key("Closed or missing", div().bg(c(SELECTED)))).child(key("Not checked", div().border_1().border_color(c(EDGE))))
                .child(key("Opened, to review", div().bg(c(HOT)))).child(key("Closed, to review", div().border_1().border_color(c(HOT)))))
            .into_any_element()
    }

    fn track_row(&self, t: usize, shown: Range<usize>, on: bool, cx: &mut Context<Self>) -> AnyElement {
        let log = &self.changes.log;
        let track = &log.tracks[t];
        let (from, to) = self.changes.compared();
        let waiting: Vec<usize> = track.events.iter().map(|&e| &log.events[e]).filter(|e| !e.expected).map(|e| e.scan).collect();
        let tone = if waiting.is_empty() { SOFT } else { HOT };
        let short = track.port.map(|p| p.to_string()).unwrap_or("Device".into());
        div().id(("track", t)).role(Role::Row).aria_label(format!("{}, {}, {}, {}", track.name, track.addr, track.port.map(|p| format!("port {p}")).unwrap_or("the device".into()), if log.differs(t, from, to) { "different" } else { "the same in both scans" })).aria_selected(on).tab_index(0)
            .h(px(49.)).w_full().px_3().flex().items_center().border_b_1().border_color(c(LINE)).cursor_pointer()
            .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL)))).focus_visible(|s| s.bg(c(RAISED)))
            .on_click(cx.listener(move |this, _, _, cx| { let to = this.changes.compared().1; this.pick_change(t, to, cx) }))
            .child(div().w(px(NAMES)).flex_none().pr_4().flex().items_center().gap_3().child(icon(kind_icon(track.kind), 20., tone))
                .child(div().flex_1().min_w_0().child(div().truncate().font_weight(FontWeight::MEDIUM).child(track.name.clone())).child(div().truncate().text_size(px(13.)).line_height(px(16.)).text_color(c(SOFT)).child(track.addr.to_string())))
                .child(div().flex_none().text_color(c(tone)).child(short)))
            .children(shown.map(|i| {
                let cell = track.cells[i];
                div().id(("cell", i)).flex_1().min_w_0().max_w(px(94.)).h(px(28.)).mx(px(1.)).map(|d| look(d, cell, waiting.contains(&i), on)).tooltip(tip(format!("{}, {}", log.state(t, cell), when(log.scans[i].1, now()))))
            }))
            .into_any_element()
    }

    pub fn change_details(&self, cx: &mut Context<Self>) -> AnyElement {
        let panel = div().id("change-details").w(px(304.)).flex_none().h_full().bg(c(PANEL)).overflow_y_scroll();
        let ch = &self.changes;
        let log = &ch.log;
        let Some((t, scan)) = ch.current(&self.search).filter(|_| log.scans.len() > 1) else {
            return panel.p_6().text_color(c(SOFT)).child("What changed on a device appears here").into_any_element();
        };
        let track = &log.tracks[t];
        let label = |i: usize| since_label(log.scans[i].1, now());
        let (from, to) = ch.compared();
        // Between two scans that are next to each other, the change itself says more than a comparison.
        let found = log.event_at(t, scan).filter(|_| ch.tab != Tab::History || from + 1 == to);
        let event = found.map(|i| &log.events[i]);
        let (before, sentence) = match event {
            Some(e) => (log.before(e), log.sentence(e, now())),
            None => {
                let (a, b) = (log.known(t, from), log.known(t, to));
                let word = |x| log.state(t, x).to_lowercase();
                (Some(from), if log.missed(t, to) { format!("The scan of {} did not find this device. It counts as gone once it misses {} scans in a row", label(to), log.gone_after) } else if a == b { format!("{} in both scans, but it changed at another time", log.state(t, a)) } else { format!("{} in the scan of {}, {} in the scan of {}", log.state(t, a), label(from), word(b), label(to)) })
            }
        };
        let hot = event.is_some_and(|e| !e.expected);
        let (name, addr, kind) = event.map(|e| (e.name.clone(), e.addr, e.kind)).unwrap_or((track.name.clone(), track.addr, track.kind));
        // The change the actions are about: the one on show, or the latest there is.
        let about: &Event = event.unwrap_or(&log.events[track.events[0]]);
        let (open, open_addr) = (about.seen_in, about.addr);
        let detail = Some(about.detail.clone()).filter(|d| !d.is_empty());
        let state = |i: usize| log.state(t, if event.is_some() && i == scan { match event.map(|e| e.change) { Some(Change::Opened(_) | Change::NewDevice) => Cell::Yes, _ => Cell::No } } else if log.missed(t, i) { Cell::No } else { log.known(t, i) });

        let n = log.scans.len();
        // Around the change if it is further back than the latest scans.
        let start = n.saturating_sub(STRIP).min(scan.saturating_sub(STRIP / 2)).max(log.first);
        let strip = start..(start + STRIP).min(n);
        let subject = track.port.map(|p| format!("Port {p}")).unwrap_or("The device".into());
        let title = if strip.end == n { format!("{subject} in the last {}", count(strip.len(), "scan")) } else { format!("{subject} in {} around then", count(strip.len(), "scan")) };

        let fact = |name: &'static str, value: String| div().flex().gap_3().child(div().w(px(72.)).flex_none().text_color(c(SOFT)).child(name)).child(div().flex_1().min_w_0().child(value));
        let rule = || div().mt_5().border_t_1().border_color(c(RAISED));
        let action = |id: &'static str, name: &'static str, glyph: &'static str, off: Option<&'static str>, help: &'static str| {
            text_button(id, name).h(px(40.)).gap_3().rounded(px(6.)).when(off.is_some(), |d| d.text_color(c(OFF)).cursor_default()).tooltip(tip(off.unwrap_or(help))).child(icon(glyph, 18., if off.is_some() { OFF } else { SOFT })).child(name)
        };
        let no_open = (self.sample && Some(open) != log.scans.last().map(|s| s.0)).then_some("Not available with sample data");
        let left_out = matches!((addr, &self.exclude), (IpAddr::V4(a), Some(e)) if e.contains(a)).then_some("This address is left out of scans");
        let markable = found;

        panel.child(div().p_6().pt_5().flex().flex_col()
            .child(div().flex().items_center().gap_4().child(icon(kind_icon(kind), 36., if hot { HOT } else { LIME }))
                .child(div().min_w_0().child(div().text_size(px(20.)).line_height(px(24.)).font_weight(FontWeight::MEDIUM).child(name)).child(div().text_color(c(SOFT)).child(kind.label()))))
            .child(div().mt_4().text_size(px(15.)).line_height(px(22.)).text_color(c(if hot { HOT } else { SOFT })).child(sentence))
            .child(rule().pt_4().child(div().font_weight(FontWeight::MEDIUM).child(title))
                .child(div().mt(px(10.)).flex().gap(px(2.)).children(strip.clone().map(|i| {
                    let (cell, marked) = (track.cells[i], i == scan || Some(i) == before);
                    div().id(("strip", i)).flex_1().h(px(28.)).map(|d| look(d, cell, hot && i == scan, false)).when(marked && !(hot && i == scan), |d| d.border_1().border_color(c(if i == scan { TEXT } else { SOFT })))
                        .tooltip(tip(format!("{}, {}", log.state(t, cell), when(log.scans[i].1, now()))))
                })))
                .child(div().mt(px(6.)).flex().justify_between().text_size(px(13.)).text_color(c(SOFT)).child(label(strip.start)).child(label(strip.end - 1))))
            .child(rule().pt_4().flex().flex_col().gap_2().child(fact("Address", addr.to_string()))
                .when_some(before, |d, b| d.child(fact("Before", state(b).into()))).child(fact("After", state(scan).into())).when_some(detail, |d, text| d.child(fact("Details", text))))
            .child(rule().pt_2().flex().flex_col()
                .when_some(markable, |d, i| { let on = log.events[i].expected; d.child(action("expect-one", if on { "Marked as expected" } else { "Mark as expected" }, "check", None, if on { "Press to review it again" } else { "Takes it off the list to review" }).when(on, |d| d.text_color(c(LIME))).on_click(cx.listener(move |this, _, _, cx| this.expect(&[i], !on, cx)))) })
                .child(action("open-device", "Open the device", "monitor", no_open, "Shows the device as that scan found it").when(no_open.is_none(), |d| d.on_click(cx.listener(move |this, _, _, cx| this.open_scan(open, Some(open_addr), cx)))))
                .when_some(match addr { IpAddr::V4(a) => Some(a), _ => None }, |d, a| d.child(action("scan-device", "Scan it again", "scan-search", left_out, "Opens a new scan of this device only, to check before it starts").when(left_out.is_none(), |d| d.on_click(cx.listener(move |this, _, window, cx| this.new_scan_of(a, window, cx))))))))
            .into_any_element()
    }
}

fn look<E: Styled>(d: E, cell: Cell, hot: bool, raised: bool) -> E {
    match (cell, hot) {
        (Cell::Yes, true) => d.bg(c(HOT)),
        (_, true) => d.bg(c(SELECTED)).border_1().border_color(c(HOT)),
        (Cell::Yes, _) => d.bg(c(OPEN_CELL)),
        (Cell::No, _) => d.bg(c(if raised { RAISED } else { SELECTED })),
        (Cell::Unknown, _) => d.border_1().border_color(c(if raised { EDGE } else { RAISED })),
    }
}

#[cfg(test)]
mod tests {
    use super::{Changes, Line, Row, Sort, Tab};
    use netsonde_model::{Log, sample};

    fn sample_changes() -> Changes {
        let scans = sample::history(22);
        Changes { log: Log::new(&scans, &sample::marks(&scans), 200, &netsonde_core::Rules::default()), ..Default::default() }
    }

    #[test] fn lists_and_comparisons() {
        let mut ch = sample_changes();
        let size = |ch: &Changes, q| (ch.lines(q).iter().filter(|l| matches!(l, Line::Scan(..))).count(), ch.lines(q).iter().filter(|l| matches!(l, Line::Change(_))).count());
        assert_eq!((size(&ch, ""), size(&ch, "db-01"), size(&ch, "zz")), ((1, 5), (1, 1), (0, 0)));
        ch.tab = Tab::All;
        assert_eq!(size(&ch, ""), (8, 19));
        ch.sort = Sort::Closed;
        assert_eq!(size(&ch, "port:443"), (1, 1));
        assert_eq!(ch.compared(), (11, 12));
        ch.compare(3, 6);
        assert_eq!((ch.compared(), ch.rows("").len()), ((3, 6), 14), "every track, and two titles");
        assert!(matches!(&ch.rows("")[0], Row::Title(t, true) if t.starts_with("5 differences between ")));
        ch.compare(11, 12);
        assert_eq!(ch.pair, None, "follows the latest scan again");
    }

    #[test] fn older_changes_wait_in_the_list() {
        let mut ch = sample_changes();
        let i = ch.log.events.iter().position(|e| e.scan == 6).unwrap();
        let size = |ch: &Changes| ch.lines("").iter().filter(|l| matches!(l, Line::Change(_))).count();
        ch.log.events[i].expected = false;
        assert_eq!((size(&ch), ch.log.to_review()), (6, 6));
        // Marked now: it stays in sight, to be taken back.
        ch.log.events[i].expected = true;
        assert_eq!(size(&ch), 5);
        ch.kept.push((ch.log.scans[6].0, ch.log.events[i].addr, ch.log.events[i].change));
        assert_eq!((size(&ch), ch.log.to_review()), (6, 5));
    }

    #[test] fn the_panel_follows_what_is_on_show() {
        let mut ch = sample_changes();
        let first = ch.current("").unwrap();
        assert_eq!(first.1, 12);
        let old = ch.log.events.iter().find(|e| e.scan == 6).unwrap();
        ch.picked = Some((ch.log.tracks[old.track].addr, ch.log.tracks[old.track].port, 7));
        assert_eq!(ch.current("").unwrap(), first, "not in the list to review");
        ch.tab = Tab::All;
        assert_eq!(ch.current("").unwrap().1, 6);
        assert_eq!(ch.current("zz"), None);
    }
}
