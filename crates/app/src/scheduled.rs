//! A scan that Windows' Task Scheduler starts, without a window. It ends as soon as the results are kept, and tells the
//! person only if something changed or went wrong.
use crate::networks::{away, recognise};
use netsonde_core::{COMPARED, Expected, Plan, Schedule, Target};
use netsonde_engine::{Event, find_nmap, load_vendors, local_networks, start};
use netsonde_model::{Network, Settings, now, plans::outcome};
use crate::tray::tell;
use netsonde_store::Store;
use std::{path::Path, time::Duration};

/// After the PC wakes up, Wi-Fi takes a moment.
const PATIENCE: u32 = 12;

pub fn run(uid: &str, file: &Path) {
    let Ok(store) = Store::open(file) else { return };
    let Some(plan) = store.schedules().unwrap_or_default().into_iter().find(|s| s.uid == uid && !s.paused) else { return };
    let began = now();
    let name = title(&store, &plan);
    let (line, news) = match scan(&store, &plan) {
        Ok(Some((line, news))) => { let news = news.map(|n| (format!("{name}: {line}"), n)); (line, news) }
        Ok(None) => ("Not connected to this network".into(), None),
        Err(e) => (format!("Failed: {e}"), Some((format!("The planned scan of {name} failed"), e))),
    };
    let _ = store.schedule_ran(uid, began, &line);
    let Some((title, body)) = news.filter(|_| Settings::read(&store.settings().unwrap_or_default()).tell_plans) else { return };
    if tell(file, &title, &body, uid) { std::thread::sleep(Duration::from_secs(2)) }
}

/// What the network is called, as in the window.
fn title(store: &Store, s: &Schedule) -> String {
    if let Some(n) = store.names().unwrap_or_default().get(&s.target) { return n.clone() }
    if s.target.is_this_pc() { return "This PC".into() }
    store.sites().unwrap_or_default().get(&s.target.site()).filter(|x| x.net == s.target.to_string() && !x.name.is_empty()).map_or_else(|| s.target.to_string(), |x| x.name.clone())
}

/// None if this PC is on another network now.
fn scan(store: &Store, s: &Schedule) -> Result<Option<(String, Option<String>)>, String> {
    let settings = Settings::read(&store.settings().unwrap_or_default());
    netsonde_model::use_24_hours(settings.clock24);
    let nmap = settings.nmap.clone().filter(|p| p.is_file()).or_else(find_nmap).ok_or("Nmap was not found")?;
    let here = || { let mut nets = local_networks(false); recognise(store, &mut nets); away(&s.target, &nets, |_| String::new()).is_none() };
    let mut tries = 0;
    while !here() { tries += 1; if tries > PATIENCE { return Ok(None) } std::thread::sleep(Duration::from_secs(5)) }
    load_vendors(&nmap);
    let own = store.left_out(&s.target).map_err(|e| e.to_string())?;
    let plan = Plan { target: s.target.clone(), exclude: settings.left_out(&s.target, own), options: s.options.clone() };
    let (_handle, events) = start(&nmap, &plan, settings.ask, settings.fast)?;
    let f = events.into_iter().find_map(|e| if let Event::Finished(r) = e { Some(r) } else { None }).ok_or("The scan ended without a result")??;
    if !f.scan.complete { return Err("Nmap stopped before the scan was finished".into()) }
    // What was found while the PC changed networks belongs to neither.
    if !here() { return Ok(None) }
    store.save(&plan, &f.scan, &s.name, &f.xml, &f.neighbors).map_err(|e| e.to_string())?;
    news(store, &s.target, &settings).map(Some)
}

/// What the latest scan of a network found out, in a line, and more about it if something changed.
pub fn news(store: &Store, target: &Target, settings: &Settings) -> Result<(String, Option<String>), String> {
    let scans: Vec<_> = store.recent(target, None, COMPARED as u32 + 1).map_err(|e| e.to_string())?.into_iter().map(|r| r.scan).collect();
    Ok(outcome(&Network::from_scans(&scans, &Expected::default(), &settings.rules())))
}
