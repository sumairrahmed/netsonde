//! The Reports screen: ready-made reports of the scan on show, a look at each before it is saved, and the files saved before.
use crate::{icons::icon, scans_view::capital, theme::{*, px}, view::{Netsonde, View, text_button, tip}};
use gpui_kit::component::{button::Button, menu::{DropdownMenu as _, PopupMenuItem}};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use netsonde_model::{file_stamp, now, report::{Doc, Format, Report, Source}, since_label, when};
use netsonde_store::Saved;
use std::{collections::HashSet, net::IpAddr, path::PathBuf};

/// Lines made for the small page.
const LOOK: usize = 24;
/// The page is paper, whatever the window looks like.
const PAPER: u32 = 0xfbfbfa;
const INK: u32 = 0x1b1d21;
const FADED: u32 = 0x565d67;
const RULE: u32 = 0xdcdfe3;

/// What is on the screen, worked out when something changes and not each time it is drawn.
struct Made { sizes: [String; 5], missing: [Option<&'static str>; 5], doc: Doc, text: Vec<SharedString> }

pub struct Reports {
    pub picked: Report,
    formats: [Format; 5],
    /// Id of the scan to compare with; the one before if none was chosen.
    from: Option<i64>,
    /// Only the devices ticked in the list.
    chosen: bool,
    made: Option<Made>,
    saved: Vec<Saved>,
    /// Files that are not where they were saved.
    lost: HashSet<PathBuf>,
    /// Where the last one was saved, to start there.
    folder: Option<PathBuf>,
    request: usize,
}

impl Default for Reports {
    fn default() -> Self { Self { picked: Report::Changes, formats: Report::ALL.map(Report::usual), from: None, chosen: false, made: None, saved: vec![], lost: HashSet::new(), folder: None, request: 0 } }
}

impl Reports {
    pub fn any_saved(&self) -> bool { !self.saved.is_empty() }
    /// The file type that lists start with.
    pub fn sheet(&mut self, f: Format) { for r in [Report::Devices, Report::Ports] { self.formats[place(r)] = f } }
    pub fn chosen(&mut self, only: bool) { self.chosen = only }
}

fn place(r: Report) -> usize { Report::ALL.iter().position(|&o| o == r).unwrap_or_default() }
fn glyph(r: Report) -> &'static str { match r { Report::Changes => "history", Report::Devices => "monitor", Report::Ports => "ethernet-port", Report::Access => "terminal", Report::Everything => "file-text" } }

/// "Wi-Fi 2", "Device list" -> "wi-fi-2-device-list".
fn file_name(network: &str, report: Report) -> String {
    let words = format!("{network} {}", report.name()).to_lowercase();
    let mut out = String::new();
    for ch in words.chars().take(80) { if ch.is_alphanumeric() || ch == '.' { out.push(ch) } else if !out.ends_with('-') { out.push('-') } }
    out.trim_matches(['-', '.']).into()
}

impl Netsonde {
    pub fn on_reports(&self) -> bool { self.view == View::Reports }

    fn format(&self) -> Format { self.reports.formats[place(self.reports.picked)] }

    /// Devices ticked in the list that are in the scan on show.
    pub fn ticked(&self) -> HashSet<IpAddr> { self.net.rows.iter().map(|r| r.host.addr).filter(|a| self.picked.contains(a)).collect() }

    fn source(&self) -> Source<'_> {
        let log = &self.changes.log;
        // The scan on show is the latest, unless an earlier one was opened.
        let to = match self.showing { Some(id) => log.scans.iter().position(|s| s.0 == id), None => log.scans.len().checked_sub(1) };
        let span = to.filter(|&to| to > log.first).map(|to| (self.reports.from.and_then(|id| log.scans.iter().position(|s| s.0 == id)).filter(|&f| f < to).unwrap_or(to - 1), to));
        let (name, range) = if self.sample { ("Sample network".into(), "192.168.10.0/24".into()) } else { (self.name_of(&self.target), self.target.to_string()) };
        Source { net: &self.net, log, span, name, range, only: Some(self.ticked()).filter(|t| self.reports.chosen && !t.is_empty()), macs: self.settings.macs, notes: self.settings.notes }
    }

    /// Works out what the screen shows. Called whenever the scan, the marks or a choice changes.
    pub fn make_reports(&mut self) {
        let (report, format) = (self.reports.picked, self.format());
        let s = self.source();
        let doc = s.doc(report, format, LOOK);
        let text = if format == Format::Web { vec![] } else { doc.write(format).trim_start_matches('\u{feff}').lines().take(LOOK).map(|l| l.chars().take(200).collect::<String>().into()).collect() };
        let made = Made { sizes: Report::ALL.map(|r| s.size(r)), missing: Report::ALL.map(|r| s.missing(r)), doc, text };
        self.reports.made = Some(made);
    }

    fn change_report(&mut self, cx: &mut Context<Self>, f: impl FnOnce(&mut Reports)) {
        f(&mut self.reports);
        self.make_reports();
        cx.notify();
    }

    /// Opens the screen from the Export button: on the device list, for the ticked devices if there are any.
    pub fn export(&mut self, cx: &mut Context<Self>) {
        (self.reports.picked, self.reports.chosen) = (Report::Devices, !self.ticked().is_empty());
        self.show(View::Reports, cx);
    }

    /// Reads the list of saved files, and looks which are still there away from the window's thread: a folder may be on a network that does not answer.
    pub fn load_reports(&mut self, cx: &mut Context<Self>) {
        let Some(store) = &self.store else { return };
        match store.reports(&self.target) {
            Ok(list) => self.reports.saved = list,
            Err(e) => self.message = Some(format!("The list of saved reports could not be read: {e}")),
        }
        self.reports.request += 1;
        let (request, paths) = (self.reports.request, self.reports.saved.iter().map(|s| s.path.clone()).collect::<Vec<_>>());
        let look = cx.background_executor().spawn(async move { paths.into_iter().filter(|p| !p.is_file()).collect::<HashSet<_>>() });
        cx.spawn(async move |this, cx| {
            let lost = look.await;
            let _ = this.update(cx, |this, cx| if this.reports.request == request { this.reports.lost = lost; cx.notify() });
        }).detach();
    }

    /// For another target: the choices about the scans of the last one no longer apply.
    pub fn clear_reports(&mut self) {
        let r = &mut self.reports;
        (r.from, r.chosen, r.made, r.saved, r.request) = (None, false, None, vec![], r.request + 1);
    }

    fn save_report(&mut self, cx: &mut Context<Self>) {
        let (report, format) = (self.reports.picked, self.format());
        let source = self.source();
        if source.missing(report).is_some() { return }
        let text = source.doc(report, format, usize::MAX).write(format);
        let name = format!("{}-{}.{}", file_name(&source.name, report), file_stamp(self.net.started.unwrap_or_default()), format.ending());
        let folder = self.settings.folder.clone().filter(|d| d.is_dir()).or_else(|| self.reports.folder.clone()).filter(|d| d.is_dir()).or_else(|| Some(PathBuf::from(std::env::var_os("USERPROFILE")?).join("Documents")).filter(|d| d.is_dir())).unwrap_or_default();
        let answer = cx.prompt_for_new_path(&folder, Some(&name));
        let target = self.target.clone();
        cx.spawn(async move |this, cx| {
            let path = match answer.await { Ok(Ok(Some(path))) => Ok(path), Ok(Err(e)) => Err(e.to_string()), _ => return };
            let result = match path {
                Ok(path) => cx.background_executor().spawn(async move { std::fs::write(&path, text).map(|_| path).map_err(|e| e.to_string()) }).await,
                Err(e) => Err(e),
            };
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok(path) => {
                        (this.message, this.notice) = (None, Some(format!("Saved to {}", path.display())));
                        this.reports.folder = path.parent().map(Into::into);
                        let saved = Saved { path, report: report.name().into(), at: now() };
                        match &this.store {
                            Some(store) => if let Err(e) = store.add_report(&target, &saved) { this.message = Some(format!("The report was saved, but not added to the list: {e}")) },
                            None => { this.reports.saved.retain(|s| s.path != saved.path); this.reports.saved.insert(0, saved) }
                        }
                        this.load_reports(cx);
                    }
                    Err(e) => this.message = Some(format!("The report could not be saved: {e}")),
                }
                cx.notify();
            });
        }).detach();
    }

    fn forget_report(&mut self, path: &std::path::Path, cx: &mut Context<Self>) {
        if let Some(store) = &self.store && let Err(e) = store.forget_report(path) { self.message = Some(format!("The list could not be changed: {e}")) } else { self.reports.saved.retain(|s| s.path != path) }
        cx.notify();
    }

    pub fn reports_body(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let Some(made) = &self.reports.made else { return div().flex_1().into_any_element() };
        let rows = Report::ALL.into_iter().enumerate().map(|(i, r)| {
            let (on, off) = (self.reports.picked == r, made.missing[i].is_some());
            text_button(("report", i), format!("{}, {}", r.name(), made.sizes[i])).aria_selected(on).h(px(60.)).flex_none().px_4().gap_4().border_b_1().border_color(c(LINE))
                .when(on, |d| d.bg(c(SELECTED))).when(!on, |d| d.hover(|s| s.bg(c(PANEL))))
                .child(icon(glyph(r), 22., if on { LIME } else { SOFT }))
                .child(div().flex_1().min_w_0().child(div().truncate().text_size(px(15.)).font_weight(FontWeight::MEDIUM).child(r.name())).child(div().truncate().text_color(c(SOFT)).child(if r == Report::Devices && !self.settings.macs { "Name, address, type and system" } else { r.about() })))
                .child(div().flex_none().text_color(c(if off { DIM } else { TEXT })).child(made.sizes[i].clone()))
                .on_click(cx.listener(move |this, _, _, cx| this.change_report(cx, |s| s.picked = r)))
        });
        let ticked = self.ticked().len();
        let chosen = (self.reports.chosen && ticked > 0).then(|| div().flex_none().h(px(44.)).pl_4().pr_2().flex().items_center().gap_3().rounded(px(8.)).bg(c(SELECTED))
            .child(icon("check", 18., TEXT)).child(div().flex_1().min_w_0().truncate().child(if ticked == 1 { "Only the device you ticked".to_string() } else { format!("Only the {ticked} devices you ticked") }))
            .child(text_button("report-all", "Report all devices").flex_none().h(px(28.)).px_3().rounded(px(6.)).bg(c(RAISED)).hover(|s| s.bg(c(EDGE))).child("All devices").on_click(cx.listener(|this, _, _, cx| this.change_report(cx, |s| s.chosen = false)))));
        let wide = window.viewport_size().width >= px(1300.);
        let files = self.reports.saved.iter().enumerate().map(|(i, s)| {
            let lost = self.reports.lost.contains(&s.path);
            let name = s.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let (open, show, forget) = (s.path.clone(), s.path.clone(), s.path.clone());
            div().h(px(49.)).flex_none().pl_4().pr_2().flex().items_center().gap_4().border_b_1().border_color(c(LINE))
                .child(div().id(("file", i)).flex_grow(5.).flex_basis(px(0.)).min_w_0().truncate().when(lost, |d| d.text_color(c(DIM))).tooltip(tip(s.path.display().to_string())).child(name.clone()))
                .when(wide, |d| d.child(div().flex_grow(2.).flex_basis(px(0.)).min_w_0().truncate().text_color(c(SOFT)).child(s.report.clone())))
                .child(div().flex_none().w(px(104.)).truncate().text_color(c(SOFT)).child(if lost { "File not found".into() } else { since_label(s.at, now()) }))
                .child(if lost {
                    text_button(("forget", i), format!("Take {name} off the list")).flex_none().h(px(32.)).w(px(116.)).justify_center().rounded(px(8.)).text_color(c(SOFT)).hover(|s| s.bg(c(PANEL))).tooltip(tip("It was moved, renamed or deleted")).child("Remove")
                        .on_click(cx.listener(move |this, _, _, cx| this.forget_report(&forget, cx))).into_any_element()
                } else {
                    div().flex_none().w(px(116.)).flex().justify_end().gap_3()
                        .child(text_button(("open", i), format!("Open {name}")).h(px(32.)).px_3().rounded(px(8.)).border_1().border_color(c(EDGE)).hover(|s| s.bg(c(PANEL))).child("Open").on_click(cx.listener(move |_, _, _, cx| cx.open_with_system(&open))))
                        .child(text_button(("show", i), format!("Show {name} in its folder")).size(px(32.)).justify_center().rounded(px(8.)).hover(|s| s.bg(c(PANEL))).tooltip(tip("Show in folder")).child(icon("folder", 18., SOFT)).on_click(cx.listener(move |_, _, _, cx| cx.reveal_path(&show))))
                        .into_any_element()
                })
        }).collect::<Vec<_>>();
        div().id("reports").flex_1().min_h_0().overflow_y_scroll().flex().flex_col().gap_4().children(chosen)
            .child(div().flex_none().flex().flex_col().border_t_1().border_color(c(LINE)).children(rows))
            .child(div().flex_none().mt_2().flex().flex_col()
                .child(div().pb_3().text_size(px(15.)).font_weight(FontWeight::MEDIUM).border_b_1().border_color(c(LINE)).child("Saved before"))
                .when(files.is_empty(), |d| d.child(div().py_3().text_color(c(SOFT)).child("Reports you save are listed here")))
                .children(files))
            .into_any_element()
    }

    /// The top of the report as it will be saved.
    fn look(&self, made: &Made) -> AnyElement {
        let doc = &made.doc;
        let frame = div().id("look").role(Role::Group).aria_label("The start of the report").flex_1().min_h(px(96.)).max_h(px(420.)).w_full().overflow_hidden().rounded(px(4.));
        if !made.text.is_empty() {
            return frame.bg(c(GROUND)).p_4().font_family(MONO).text_size(px(12.)).line_height(px(19.)).children(made.text.iter().map(|l| div().flex_none().h(px(19.)).whitespace_nowrap().child(l.clone()))).into_any_element();
        }
        let line = |cells: [String; 3], head: bool| div().flex_none().flex().gap_3().py(px(5.)).border_b_1().border_color(c(if head { 0xaeb4bc } else { RULE })).when(head, |d| d.text_color(c(FADED)))
            .children(cells.into_iter().zip([0.36, 0.28, 0.36]).map(|(t, w)| div().flex_grow(w).flex_basis(px(0.)).min_w_0().truncate().child(t)));
        frame.bg(c(PAPER)).text_color(c(INK)).px_6().pt_6().text_size(px(12.)).line_height(px(18.)).flex().flex_col()
            .child(div().flex_none().text_size(px(18.)).line_height(px(24.)).font_weight(FontWeight::SEMIBOLD).child(doc.title.clone()))
            .child(div().flex_none().text_color(c(FADED)).child(format!("{}. Scanned on {}", doc.network, netsonde_model::report::full_date(doc.scanned))))
            .child(div().flex_none().mt_2().child(doc.summary.clone()))
            .children(doc.tables.iter().flat_map(|t| {
                let [x, y, z] = t.main;
                (doc.tables.len() > 1).then(|| div().flex_none().mt_4().text_size(px(13.)).font_weight(FontWeight::SEMIBOLD).child(t.title).into_any_element()).into_iter()
                    .chain([line([x, y, z].map(|i| t.heads[i].to_string()), true).when(doc.tables.len() == 1, |d| d.mt_3()).into_any_element()])
                    .chain(t.rows.iter().map(move |r| line([x, y, z].map(|i| r[i].text()), false).into_any_element()))
            })).into_any_element()
    }

    fn compare_menu(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let (from, to) = self.source().span?;
        let (log, view) = (&self.changes.log, cx.entity().downgrade());
        let scans: Vec<(i64, String, bool)> = (log.first..to).rev().map(|i| (log.scans[i].0, capital(when(log.scans[i].1, now())), i == from)).collect();
        Some(Button::new("report-from").outline().w_full().h(px(36.)).label(capital(when(log.scans[from].1, now()))).dropdown_caret(true).dropdown_menu(move |menu, _, _| scans.iter().cloned().fold(menu.scrollable(true).max_h(px(420.)), |menu, (id, name, on)| {
            let view = view.clone();
            menu.item(PopupMenuItem::new(name).checked(on).on_click(move |_, _, cx| { let _ = view.update(cx, |this, cx| this.change_report(cx, |s| s.from = Some(id))); }))
        })))
    }

    pub fn report_details(&self, cx: &mut Context<Self>) -> AnyElement {
        let panel = div().w(px(400.)).flex_none().h_full().bg(c(PANEL)).p_6().pt_5().flex().flex_col().gap_4();
        let Some(made) = &self.reports.made else { return panel.into_any_element() };
        let report = self.reports.picked;
        let off = made.missing[place(report)];
        let format = self.format();
        let formats = Format::ALL.into_iter().enumerate().map(|(i, f)| {
            let on = f == format;
            text_button(("format", i), f.name()).aria_selected(on).flex_1().flex_basis(Length::Auto).justify_center().whitespace_nowrap().h(px(28.)).px_2().rounded(px(5.)).when(on, |d| d.bg(c(RAISED))).when(!on, |d| d.text_color(c(SOFT))).child(f.name())
                .on_click(cx.listener(move |this, _, _, cx| this.change_report(cx, |s| s.formats[place(s.picked)] = f)))
        }).collect::<Vec<_>>();
        let label = |name: &'static str| div().mb(px(6.)).text_color(c(SOFT)).child(name);
        panel.child(div().flex_none().child(div().text_size(px(20.)).line_height(px(26.)).font_weight(FontWeight::MEDIUM).child(report.name()))
                .when(off.is_some() || format != Format::Web, |d| d.child(div().mt_1().text_color(c(SOFT)).child(off.map(String::from).unwrap_or_else(|| made.doc.summary.clone())))))
            .when(off.is_none(), |d| d.child(self.look(made))
                .when(report.dated(), |d| d.children(self.compare_menu(cx).map(|m| div().flex_none().child(label("Compare with")).child(m))))
                .child(div().flex_none().child(label("File type")).child(div().p(px(3.)).flex().border_1().border_color(c(EDGE)).rounded(px(8.)).children(formats))))
            .child(text_button("save-report", "Save report").flex_none().mt_auto().h(px(40.)).justify_center().gap_2().rounded(px(8.)).font_weight(FontWeight::SEMIBOLD)
                .when_some(off, |d, why| d.bg(c(RAISED)).text_color(c(DIM)).cursor_default().tooltip(tip(why)))
                .when(off.is_none(), |d| d.bg(c(LIME)).text_color(c(GROUND)).hover(|s| s.bg(c(0xc4f03f))).on_click(cx.listener(|this, _, _, cx| this.save_report(cx))))
                .child(icon("download", 18., if off.is_some() { DIM } else { GROUND })).child("Save report"))
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::file_name;
    use netsonde_model::report::Report;

    #[test] fn file_names_are_safe_and_plain() {
        assert_eq!(file_name("Wi-Fi 2", Report::Devices), "wi-fi-2-device-list");
        assert_eq!(file_name("10.0.0.0/24", Report::Changes), "10.0.0.0-24-changes");
        assert_eq!(file_name("..\\..\\a: b*", Report::Ports), "a-b-open-ports");
    }
}
