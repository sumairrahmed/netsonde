//! Which network this PC is on. Two networks can use the same addresses, so what is on screen may be about another one,
//! and a scan must then not run: its results would be mixed with those of a different place.
use crate::view::Netsonde;
use gpui_kit::*;
use netsonde_core::Target;
use netsonde_engine::{LocalNet, local_networks};
use netsonde_store::{Sign, Store};
use std::time::Duration;

/// How often Windows is asked whether the network has changed.
const LOOK: Duration = Duration::from_secs(4);

/// Why a scan of `t` cannot run now. `name` tells what a network is called.
pub fn away(t: &Target, nets: &[LocalNet], name: impl Fn(u32) -> String) -> Option<String> {
    if t.site() == 0 { return None }
    if !nets.iter().any(|n| n.site == t.site()) { return Some(format!("Connect to {} to scan it", name(t.site()))) }
    let clash = |n: &LocalNet| n.site != t.site() && n.target().is_some_and(|o| o.shared(t) > 0);
    nets.iter().any(clash).then(|| "Two connected networks use these addresses, so a scan could reach the wrong one. Disconnect the other one first".into())
}

/// The PC is on a different network than the one being scanned. Without any network it may just be reconnecting.
pub fn strayed(t: &Target, nets: &[LocalNet]) -> bool { t.site() != 0 && !nets.iter().any(|n| n.site == t.site()) && nets.iter().any(|n| n.site != 0) }

/// The network that typed addresses are on: the connected one that has them, or the one that leads to all others.
pub fn place(t: Target, nets: &[LocalNet]) -> Target {
    if t.is_public() || t.is_local() { return t.at(0) }
    let inside = nets.iter().find(|n| n.target().is_some_and(|o| o.shared(&t) == t.count()));
    let site = inside.or(nets.iter().find(|n| n.gateway.is_some() && n.site != 0)).map_or(0, |n| n.site);
    t.at(site)
}

/// Finds out which of the known networks these are, and remembers new ones.
pub fn recognise(store: &Store, nets: &mut [LocalNet]) {
    for n in nets.iter_mut().filter(|n| n.gateway.is_some()) {
        let net = LocalNet::target(n).map(|t| t.to_string()).unwrap_or_default();
        let sign = Sign { windows: n.network.as_ref().map(|w| w.0.as_str()), router: n.router.as_deref(), name: n.network.as_ref().map_or("", |w| w.1.as_str()), wireless: n.wireless, net: &net };
        n.site = store.recognise(&sign).ok().flatten().unwrap_or(0);
    }
}

impl Netsonde {
    /// Takes in which networks this PC is on now.
    pub fn take_nets(&mut self, mut nets: Vec<LocalNet>, cx: &mut Context<Self>) {
        let Some(store) = self.store.as_ref().filter(|_| !self.sample) else { self.nets = nets; return };
        recognise(store, &mut nets);
        if nets == self.nets { return }
        let why = self.away(&self.target);
        self.sites = store.sites().unwrap_or_default();
        let new = nets.iter().find(|n| n.site != 0 && !self.nets.iter().any(|o| o.site == n.site)).and_then(|n| n.target());
        self.nets = nets;
        for run in self.jobs.running.iter_mut().filter(|r| !r.strayed && strayed(&r.plan.target, &self.nets)) { run.strayed = true; run.stop() }
        if let Some(t) = new.filter(|t| t.site() != self.target.site() && !self.busy()) { self.notice = Some(format!("Now connected to {}. Click the network at the top to open it", self.name_of(&t))) }
        if why.is_some() && self.message == why { self.message = self.away(&self.target) }
        cx.notify();
    }

    /// Notices when the PC changes to another network while the window is open.
    pub fn watch_nets(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(LOOK).await;
            let nets = cx.background_executor().spawn(async { local_networks(true) }).await;
            if this.update(cx, |this, cx| { this.take_nets(nets, cx); this.look_for_results(cx) }).is_err() { break }
        }).detach();
    }

    /// What a network is called: the person's name for it, or the one from Windows.
    pub fn site_name(&self, site: u32) -> String {
        let Some(s) = self.sites.get(&site) else { return "that network".into() };
        let own = Target::parse(&s.net).ok().and_then(|t| self.names.get(&t.at(site)).cloned());
        own.unwrap_or_else(|| if !s.name.is_empty() { s.name.clone() } else { format!("the network with router {}", s.router) })
    }

    pub fn away(&self, t: &Target) -> Option<String> { if self.sample { None } else { away(t, &self.nets, |s| self.site_name(s)) } }

    /// Addresses as typed, with the network they are on. Those on show stay on the network on show.
    pub fn placed(&self, t: Target) -> Target { if t.key() == self.target.to_string() { self.target.clone() } else { place(t, &self.nets) } }
}

#[cfg(test)]
mod tests {
    use super::{away, place, strayed};
    use netsonde_core::Target;
    use netsonde_engine::LocalNet;

    fn net(addr: [u8; 4], site: u32) -> LocalNet { LocalNet { name: "Wi-Fi".into(), addr: addr.into(), prefix: 24, gateway: (site != 0).then(|| [addr[0], addr[1], addr[2], 1].into()), mac: String::new(), interface: 1, hardware: String::new(), wireless: true, network: None, router: None, site } }
    fn t(text: &str) -> Target { Target::parse(text).unwrap() }

    #[test] fn only_the_network_on_show_is_scanned() {
        let (home, work) = (net([192, 168, 0, 9], 1), net([192, 168, 0, 7], 2));
        let why = |site, nets: &[LocalNet]| away(&t("192.168.0.0/24").at(site), nets, |s| format!("N{s}"));
        assert_eq!((why(1, &[home.clone()]), why(2, &[home.clone()])), (None, Some("Connect to N2 to scan it".into())));
        assert!(why(1, &[home.clone(), work.clone()]).is_some_and(|w| w.starts_with("Two connected")), "both at once, with the same addresses");
        assert_eq!((why(0, &[home.clone()]), away(&t("8.8.8.8"), &[], |_| String::new())), (None, None));
        let run = t("192.168.0.0/24").at(1);
        assert_eq!([strayed(&run, &[work]), strayed(&run, &[]), strayed(&run, &[net([10, 9, 8, 1], 0)]), strayed(&run, &[home])], [true, false, false, false]);
    }

    #[test] fn typed_addresses_get_the_network_they_are_on() {
        let nets = [net([192, 168, 0, 9], 1), net([10, 0, 0, 9], 3), net([192, 168, 56, 1], 0)];
        let site = |text| place(t(text), &nets).site();
        assert_eq!([site("192.168.0.5-20"), site("10.0.0.0/25"), site("172.16.0.0/24"), site("192.168.56.7"), site("127.0.0.2"), site("8.8.8.8")], [1, 3, 1, 0, 0, 0]);
        assert_eq!(place(t("10.0.0.1"), &[]).site(), 0);
    }
}
