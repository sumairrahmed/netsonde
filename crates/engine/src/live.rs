//! What a scan knows so far, for showing it while it runs. Everything the scan learns is put in here, and a thread of its
//! own makes a picture of it now and then.
use crate::{Event, Finished, ask::Clues, net::{self, LocalNet}};
use netsonde_core::{Checked, Neighbor, Plan, Role, Scan, parse_xml};
use std::{collections::HashMap, fs, net::Ipv4Addr, path::{Path, PathBuf}, sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}, mpsc::Sender}, thread, time::{Duration, Instant}};

const EVERY: Duration = Duration::from_millis(500);

#[derive(Default)]
pub struct Live { pub seen: Mutex<HashMap<Ipv4Addr, String>>, pub clues: Mutex<Clues>, pub checked: Mutex<Option<Checked>>, over: AtomicBool }

impl Live {
    pub fn saw(&self, addr: Ipv4Addr, mac: &str) { self.seen.lock().unwrap().insert(addr, mac.into()); }

    fn picture(&self, plan: &Plan, began: i64, nets: &[LocalNet], xml: &Path) -> Option<(Scan, Vec<Neighbor>)> {
        // Nmap writes about a device once it is done with it. A file it is still writing gives those that are complete.
        let mut scan = fs::read(xml).ok().and_then(|b| parse_xml(&b).ok()).or_else(|| parse_xml(b"<nmaprun></nmaprun>").ok())?;
        if scan.args.is_empty() && plan.options.versions { scan.args = " -sV".into() }
        if let Some(c) = self.checked.lock().unwrap().clone() { scan.add_checked(c) }
        (scan.started, scan.finished, scan.complete) = (began, None, false);
        let clues = self.clues.lock().unwrap().clone();
        let mut near: Vec<Neighbor> = net::describe(&plan.target, self.seen.lock().unwrap().clone(), nets);
        for (addr, clues) in clues {
            match near.iter_mut().find(|n| n.addr == addr) { Some(n) => n.clues = clues, None if clues.is_empty() => {}, None => near.push(Neighbor { addr, mac: String::new(), vendor: String::new(), role: Role::Device, clues }) }
        }
        near.retain(|n| plan.includes(n.addr));
        scan.add_neighbors(&near);
        Some((scan, near))
    }

    /// The same for keeping, after a scan was stopped. None if nothing was found.
    pub fn part(&self, plan: &Plan, began: i64, nets: &[LocalNet], xml: &Path) -> Option<Finished> {
        let (scan, neighbors) = self.picture(plan, began, nets, xml)?;
        if scan.hosts.is_empty() { return None }
        let xml = fs::read(xml).ok().filter(|b| parse_xml(b).is_ok()).unwrap_or_else(|| format!("<nmaprun start=\"{began}\"></nmaprun>").into_bytes());
        Some(Finished { scan, xml, neighbors, cancelled: true })
    }

    /// Tells about it until `end`.
    pub fn tell(self: &Arc<Self>, plan: Plan, began: i64, nets: Vec<LocalNet>, xml: PathBuf, tx: Sender<Event>) -> thread::JoinHandle<()> {
        let live = self.clone();
        thread::spawn(move || {
            let mut last: Option<Scan> = None;
            while !live.over.load(Ordering::SeqCst) {
                let begun = Instant::now();
                if let Some((now, _)) = live.picture(&plan, began, &nets, &xml) && !now.hosts.is_empty() && last.as_ref() != Some(&now) {
                    last = Some(now.clone());
                    if tx.send(Event::SoFar(Box::new(now))).is_err() { return }
                }
                // A large network takes longer to put together, and then it is done less often.
                let pause = EVERY.max(begun.elapsed() * 4);
                let next = Instant::now() + pause;
                while Instant::now() < next { if live.over.load(Ordering::SeqCst) { return } thread::sleep(Duration::from_millis(25)) }
            }
        })
    }

    pub fn end(&self) { self.over.store(true, Ordering::SeqCst) }
}
