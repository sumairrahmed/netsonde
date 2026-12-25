//! What the window asks of the part that runs nmap with administrator rights. It says what to scan and never how nmap is
//! called: that is put together over there from values that were read and checked, so no option can be slipped in.
use crate::{Coverage, Options, Plan, Target, look_args, scan_args};
use std::{ffi::OsString, net::Ipv4Addr, path::Path};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub plan: Plan,
    /// Devices found already, or none if nmap is to look for them.
    pub devices: Vec<Ipv4Addr>,
    /// Ports to look at, if they were found already.
    pub ports: Option<Coverage>,
}

const FIRST: &str = "netsonde request 1";

impl Request {
    pub fn encode(&self) -> String {
        let devices = self.devices.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(" ");
        let ports = self.ports.as_ref().map_or("-".into(), |p| format!("={}", p.text()));
        [FIRST, &self.plan.target.to_string(), &self.plan.exclude.as_ref().map(|e| e.to_string()).unwrap_or_default(), &self.plan.options.encode(), &devices, &ports].join("\n")
    }

    /// `None` for anything that is not exactly what `encode` writes.
    pub fn decode(text: &str) -> Option<Self> {
        let [first, target, exclude, options, devices, ports] = text.split('\n').collect::<Vec<_>>().try_into().ok()?;
        if first != FIRST { return None }
        let exclude = if exclude.is_empty() { None } else { Some(Target::read(exclude).ok()?) };
        let ports = match ports { "-" => None, p => { let p = p.strip_prefix('=')?; let c = Coverage::parse(p); (c.text() == p).then_some(Some(c))? } };
        let devices = devices.split(' ').filter(|d| !d.is_empty()).map(|d| d.parse().ok()).collect::<Option<Vec<Ipv4Addr>>>()?;
        let plan = Plan { target: Target::parse(target).ok()?, exclude, options: Options::decode(options)? };
        // Only what is part of the scan, and nothing that is to be left alone.
        devices.iter().all(|d| plan.includes(*d)).then_some(Self { plan, devices, ports })
    }

    pub fn args(&self, xml: &Path) -> Vec<OsString> {
        match &self.ports {
            Some(p) if !self.devices.is_empty() => look_args(&self.plan, &self.devices, p, xml),
            _ => scan_args(&self.plan, (!self.devices.is_empty()).then_some(self.devices.as_slice()), xml),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;

    #[test] fn nothing_but_a_scan_gets_through() {
        let options = Options { system: true, half_open: true, ..Profile::Services.options() };
        let plan = Plan { target: Target::parse("10.0.0.0/24").unwrap(), exclude: Target::parse("10.0.0.9").ok(), options };
        for r in [Request { plan: plan.clone(), devices: vec![], ports: None }, Request { plan: plan.clone(), devices: vec![[10, 0, 0, 1].into(), [10, 0, 0, 7].into()], ports: Some(Coverage(vec![(22, 22), (80, 90)])) }, Request { plan: Plan { exclude: None, ..plan.clone() }, devices: vec![[10, 0, 0, 1].into()], ports: Some(Coverage(vec![])) }] {
            assert_eq!(Request::decode(&r.encode()), Some(r));
        }
        let good = Request { plan, devices: vec![[10, 0, 0, 1].into()], ports: Some(Coverage(vec![(22, 22)])) }.encode();
        for (a, b) in [("10.0.0.0/24", "--script=x"), ("10.0.0.0/24", "10.0.0.0/24 -iL C:/x"), ("10.0.0.9", "x --datadir ."), ("=22", "=22 --script x"), ("=22", "=22x"), ("=22", "22"), ("10.0.0.1\n", "10.0.0.9\n"), ("10.0.0.1\n", "8.8.8.8\n"), ("request 1", "request 2"), ("fast", "fast;--privileged"), ("=22", "=22\n--more")] {
            assert!(good.contains(a), "{a}");
            assert_eq!(Request::decode(&good.replacen(a, b, 1)), None, "{a} -> {b}");
        }
    }
}
