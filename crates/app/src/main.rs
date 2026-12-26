#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Netsonde: a native window for Nmap. It scans this computer and the networks you choose.
mod cables_view;
mod changes_view;
mod frame;
mod icons;
mod import_view;
mod jobs;
mod label_view;
mod map_view;
mod networks;
mod new_scan_view;
mod picker;
mod reports_view;
mod scans_view;
mod scheduled;
mod scripts_view;
mod settings_view;
mod setup_view;
mod theme;
mod tray;
mod updates;
mod view;

use gpui_kit::*;
use netsonde_setup::tray::Start;
use netsonde_store::Store;
use std::{hash::{DefaultHasher, Hash, Hasher}, path::{Path, PathBuf}, time::Duration};
use view::{Netsonde, View};

/// A file of this name beside the program makes it portable: it then keeps everything in a folder next to itself.
const PORTABLE: &str = "portable.txt";

/// The folder that a portable copy keeps its data in.
fn portable(program: &Path) -> Option<PathBuf> {
    let home = program.parent()?;
    home.join(PORTABLE).is_file().then(|| home.join("data"))
}

/// `%LOCALAPPDATA%\Netsonde\netsonde.db`, or the same in the folder in NETSONDE_DATA or after `--data=`, or beside a portable copy.
fn data_file(chosen: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = chosen {
        std::fs::create_dir_all(&dir).ok()?;
        return Some(take_over(&dir.join("sonde.db"), dir.join("netsonde.db")));
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| portable(&p)) {
        // Never falls back to the other places: whoever carries a copy around does not expect it to leave traces.
        std::fs::create_dir_all(&dir).ok()?;
        return Some(dir.join("netsonde.db"));
    }
    let base = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    std::fs::create_dir_all(base.join("Netsonde")).ok()?;
    let file = take_over(&base.join("Sonde").join("sonde.db"), base.join("Netsonde").join("netsonde.db"));
    // Only goes if nothing else is in it.
    let _ = std::fs::remove_dir(base.join("Sonde"));
    Some(file)
}

/// The program was called Sonde before, and its history moves along. As long as the old one is open, or did not finish
/// writing, its file is used where it is.
fn take_over(old: &Path, new: PathBuf) -> PathBuf {
    let busy = ["-journal", "-wal"].iter().any(|end| { let mut p = old.as_os_str().to_owned(); p.push(end); Path::new(&p).exists() });
    if new.exists() || !old.exists() || (!busy && std::fs::rename(old, &new).is_ok()) { new } else { old.into() }
}

/// One window is enough, whichever copy is started. Only the sample and a folder for data that was asked for are apart.
fn goes_by(sample: bool, chosen: Option<&Path>) -> String {
    if sample { return "sample".into() }
    let Some(dir) = chosen else { return "main".into() };
    let mut h = DefaultHasher::new();
    std::path::absolute(dir).unwrap_or(dir.into()).to_string_lossy().trim_end_matches('\\').to_lowercase().hash(&mut h);
    format!("data-{:016x}", h.finish())
}

fn main() {
    // `--sample` shows a made-up network, `--sample=5000` a large one. `--view=map|services|changes|scans|scripts|reports|settings|new` picks the first view.
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // A click on a notification.
    let link = args.first().and_then(|a| a.strip_prefix(netsonde_setup::notify::LINK)).map(tray::known_word);
    if link.is_some() { args.clear() }
    let link = link.flatten();
    // The invisible copy that runs nmap with administrator rights. It has no window and reads nothing else.
    if args.first().is_some_and(|a| a == netsonde_engine::rights::FLAG) { if let Some(pipe) = args.get(1) { netsonde_engine::rights::serve(pipe) } return }
    let data = args.iter().find_map(|a| a.strip_prefix("--data=")).map(PathBuf::from).or_else(|| std::env::var_os("NETSONDE_DATA").map(PathBuf::from));
    // Windows starts planned scans this way.
    if let Some(uid) = args.iter().find_map(|a| a.strip_prefix("--scheduled=")) { if let Some(file) = data_file(data.as_deref()) { scheduled::run(uid, &file) } return }
    // The installer is this program with a package behind it, and the uninstaller is the installed one.
    let wishes = netsonde_setup::Wishes::read(&args);
    if let Some(task) = std::env::current_exe().ok().and_then(|p| netsonde_setup::task(&p, &wishes)) {
        if wishes.quiet { std::process::exit(netsonde_setup::quietly(task, &wishes)) }
        return setup_view::run(task, wishes);
    }
    let sample = args.iter().find_map(|a| match a.as_str() {
        "--sample" => Some(22),
        _ => a.strip_prefix("--sample=")?.parse().ok().map(|n: usize| n.clamp(22, 100_000)),
    });
    let first_view = match args.iter().find_map(|a| a.strip_prefix("--view=")) {
        Some("map") => View::Map,
        Some("services") => View::Services,
        Some("changes") => View::Changes,
        Some("scans") => View::Scans,
        Some("scripts") => View::Scripts,
        Some("reports") => View::Reports,
        Some("settings") => View::Settings,
        Some("new") => View::New,
        _ => View::List,
    };
    // Starting it again only brings the window that is there to the front.
    let which = goes_by(sample.is_some(), data.as_deref());
    let _only = match netsonde_setup::tray::start(&which, link.as_deref().unwrap_or_default(), Duration::from_secs(10)) {
        Start::First(only) => only,
        Start::Handed => return,
        Start::Stuck => return netsonde_setup::tray::say_stuck(),
    };
    gpui_kit::application().with_assets(icons::Source).run(move |cx| {
        gpui_kit::init(cx);
        theme::apply(cx);
        cx.on_window_closed(|cx, _| if cx.windows().is_empty() { cx.quit() }).detach();
        let options = WindowOptions {
            titlebar: Some(TitlebarOptions { title: Some("Netsonde".into()), appears_transparent: true, ..Default::default() }),
            window_bounds: Some(WindowBounds::centered(None, size(px(1440.), px(900.)), cx)),
            window_min_size: Some(size(px(1080.), px(640.))),
            ..Default::default()
        };
        gpui_kit::open_window(options, cx, move |window, cx| {
            frame::hide_border(window);
            let store = if sample.is_some() { None } else { data_file(data.as_deref()).and_then(|f| Store::open(&f).ok()) };
            let view = cx.new(|cx| Netsonde::new(store, sample, first_view, data, window, cx));
            view.update(cx, |v, cx| { v.start_tray(&which, window, cx); if let Some(word) = link { v.open_link(&word, window, cx) } });
            let asked = view.downgrade();
            window.on_window_should_close(cx, move |_, cx| asked.update(cx, |v, cx| v.may_close(cx)).unwrap_or(true));
            view
        }).detach_and_log_err(cx);
    });
}

#[cfg(test)]
mod tests {
    use super::{PORTABLE, Store, goes_by, portable, take_over};
    use std::path::Path;

    #[test] fn one_window_for_each_place_of_data() {
        let of = |d: &str| goes_by(false, Some(Path::new(d)));
        assert_eq!((goes_by(false, None).as_str(), goes_by(true, None).as_str()), ("main", "sample"));
        assert_eq!(of(r"C:\Data\"), of(r"c:\data"));
        assert!(of(r"C:\Data") != of(r"C:\Other") && !of(r"C:\Data").contains("Data"));
    }

    #[test] fn a_portable_copy_keeps_its_data_beside_itself() {
        let dir = std::env::temp_dir().join(format!("netsonde-portable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("netsonde.exe");
        assert_eq!(portable(&program), None);
        std::fs::write(dir.join(PORTABLE), "").unwrap();
        assert_eq!(portable(&program), Some(dir.join("data")));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test] fn history_of_the_old_name_moves_along() {
        let dir = std::env::temp_dir().join(format!("netsonde-move-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (old, new) = (dir.join("sonde.db"), dir.join("netsonde.db"));
        assert_eq!(take_over(&old, new.clone()), new, "nothing there yet");
        let store = Store::open(&old).unwrap();
        store.set_setting("size", Some("110")).unwrap();
        assert_eq!(take_over(&old, new.clone()), old, "the old program is still open");
        drop(store);
        std::fs::write(dir.join("sonde.db-journal"), "x").unwrap();
        assert_eq!(take_over(&old, new.clone()), old, "it did not finish writing");
        std::fs::remove_file(dir.join("sonde.db-journal")).unwrap();
        assert_eq!(take_over(&old, new.clone()), new);
        assert!(!old.exists() && Store::open(&new).unwrap().settings().unwrap()["size"] == "110");
        // What is there already is never replaced.
        std::fs::write(&old, "other").unwrap();
        assert_eq!((take_over(&old, new.clone()), old.exists()), (new, true));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
