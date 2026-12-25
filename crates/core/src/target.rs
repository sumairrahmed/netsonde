use std::{fmt, net::Ipv4Addr};

/// Largest scan accepted, in addresses: one /16.
pub const MAX_ADDRESSES: u64 = 65_536;

/// Checked IPv4 addresses, ranges and networks. The only way text becomes a scan target, so nothing
/// else (an option, a file name, a host name) can reach nmap's command line through it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    parts: Vec<(String, u32, u32)>,
    /// The network they are on, as the store numbers them, because the same addresses are used in many places. 0 if it is not
    /// known or makes no difference.
    site: u32,
}

impl Target {
    pub fn this_pc() -> Self { Self::single(Ipv4Addr::LOCALHOST) }
    pub fn single(a: Ipv4Addr) -> Self { Self { parts: vec![(a.to_string(), a.into(), a.into())], site: 0 } }

    /// `10.0.0.5`, `10.0.0.0/24`, `10.0.0.5-20`, or several separated by commas or spaces.
    pub fn parse(text: &str) -> Result<Self, String> {
        let target = Self::read(text)?;
        if target.count() > MAX_ADDRESSES { return Err("That is more than 65,536 addresses. Try a smaller network".into()) }
        Ok(target)
    }

    /// The same without a limit on how many addresses there are.
    pub(crate) fn read(text: &str) -> Result<Self, String> {
        let mut parts: Vec<(String, u32, u32)> = vec![];
        for word in text.split([',', ' ', '\t']).filter(|w| !w.is_empty()) {
            let part = part(word).ok_or_else(|| format!("\"{}\" is not an address, a range like 10.0.0.5-20 or a network like 10.0.0.0/24", word.chars().take(40).collect::<String>()))?;
            if part.1 >> 24 == 0 || part.2 >> 24 >= 224 { return Err(format!("{} does not hold device addresses", part.0)) }
            if !parts.contains(&part) { parts.push(part) }
        }
        if parts.is_empty() { return Err("Type an address, a range or a network".into()) }
        Ok(Self { parts, site: 0 })
    }

    /// Everything in either.
    pub fn and(mut self, other: Target) -> Self { for p in other.parts { if !self.parts.contains(&p) { self.parts.push(p) } } self }
    /// The parts that have something to do with `area`.
    pub fn touching(&self, area: &Target) -> Option<Self> {
        let parts: Vec<_> = self.parts.iter().filter(|p| area.parts.iter().any(|a| a.1 <= p.2 && p.1 <= a.2)).cloned().collect();
        (!parts.is_empty()).then_some(Self { parts, site: self.site })
    }

    /// The same addresses on that network.
    pub fn at(mut self, site: u32) -> Self { self.site = site; self }
    pub fn site(&self) -> u32 { self.site }
    /// How it is kept: "192.168.0.0/24 @2". What is shown leaves out the network.
    pub fn key(&self) -> String { if self.site == 0 { self.to_string() } else { format!("{self} @{}", self.site) } }
    pub fn from_key(key: &str) -> Option<Self> {
        match key.rsplit_once(" @") { Some((t, site)) => Some(Self::parse(t).ok()?.at(site.parse().ok()?)), None => Self::parse(key).ok() }
    }
    /// Every address is this computer's own.
    pub fn is_local(&self) -> bool { self.parts.iter().all(|p| p.1 >> 24 == 127 && p.2 >> 24 == 127) }

    pub fn is_this_pc(&self) -> bool { *self == Self::this_pc() }
    pub fn words(&self) -> impl Iterator<Item = &str> { self.parts.iter().map(|p| p.0.as_str()) }
    /// First and last addresses, in order, with overlaps joined.
    fn ranges(&self) -> Vec<(u32, u32)> {
        let mut all: Vec<(u32, u32)> = self.parts.iter().map(|p| (p.1, p.2)).collect();
        all.sort();
        let mut out: Vec<(u32, u32)> = vec![];
        for (a, b) in all { match out.last_mut() { Some(l) if a <= l.1 => l.1 = l.1.max(b), _ => out.push((a, b)) } }
        out
    }
    /// Different addresses; one that is named twice counts once.
    pub fn count(&self) -> u64 { self.ranges().iter().map(|r| (r.1 - r.0) as u64 + 1).sum() }
    /// How many addresses are in both.
    pub fn shared(&self, other: &Target) -> u64 {
        let theirs = other.ranges();
        self.ranges().iter().flat_map(|a| theirs.iter().map(move |b| (a.1.min(b.1) as u64 + 1).saturating_sub(a.0.max(b.0) as u64))).sum()
    }
    /// Every address once, in order.
    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> + use<> { self.ranges().into_iter().flat_map(|r| r.0..=r.1).map(Ipv4Addr::from) }
    pub fn contains(&self, a: Ipv4Addr) -> bool { let a = u32::from(a); self.parts.iter().any(|p| (p.1..=p.2).contains(&a)) }

    /// True if any address is outside the ranges reserved for private networks, so it may belong to someone else.
    pub fn is_public(&self) -> bool {
        const PRIVATE: [(u32, u32); 6] = [(0x0a00_0000, 8), (0xac10_0000, 12), (0xc0a8_0000, 16), (0x7f00_0000, 8), (0xa9fe_0000, 16), (0x6440_0000, 10)];
        !self.parts.iter().all(|p| PRIVATE.iter().any(|&(net, bits)| p.1 >> (32 - bits) == net >> (32 - bits) && p.2 >> (32 - bits) == net >> (32 - bits)))
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.words().collect::<Vec<_>>().join(" ")) }
}

fn part(word: &str) -> Option<(String, u32, u32)> {
    if let Some((addr, bits)) = word.split_once('/') {
        let (addr, bits): (Ipv4Addr, u32) = (addr.parse().ok()?, number(bits, 32)?);
        let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
        let first = u32::from(addr) & mask;
        return Some((format!("{}/{bits}", Ipv4Addr::from(first)), first, first | !mask));
    }
    if let Some((addr, last)) = word.split_once('-') {
        let (addr, last): (Ipv4Addr, u32) = (addr.parse().ok()?, number(last, 255)?);
        let first = u32::from(addr);
        return (last >= first & 255).then(|| (format!("{addr}-{last}"), first, first & !255 | last));
    }
    let addr: Ipv4Addr = if word.eq_ignore_ascii_case("localhost") { Ipv4Addr::LOCALHOST } else { word.parse().ok()? };
    Some((addr.to_string(), addr.into(), addr.into()))
}

fn number(text: &str, max: u32) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse().ok()).flatten().filter(|&n| n <= max)
}

#[cfg(test)]
mod tests {
    use super::Target;

    #[test] fn the_network_is_part_of_it_but_not_shown() {
        let t = Target::parse("192.168.0.0/24, 10.0.0.5").unwrap();
        let (home, work) = (t.clone().at(1), t.clone().at(2));
        assert!(home != work && home.to_string() == work.to_string() && t.key() == t.to_string());
        for x in [&t, &home, &work] { assert_eq!(Target::from_key(&x.key()).as_ref(), Some(x)) }
        assert_eq!([Target::from_key("10.0.0.1 @x"), Target::from_key(" @1"), Target::from_key("")], [None, None, None]);
        assert!(Target::this_pc().is_local() && !home.is_local());
    }
}
