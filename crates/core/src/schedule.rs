//! Scans that start by themselves.
use crate::{Options, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Every {
    /// So many hours apart, counted from midnight.
    Hours(u8), Day, Workdays,
    /// From Monday, which is 0.
    Week(u8),
}

impl Every {
    pub const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
    pub fn encode(self) -> String { match self { Every::Hours(n) => format!("hours:{n}"), Every::Day => "day".into(), Every::Workdays => "workdays".into(), Every::Week(d) => format!("week:{d}") } }
    pub fn decode(text: &str) -> Option<Self> {
        match text.split_once(':') {
            None => match text { "day" => Some(Every::Day), "workdays" => Some(Every::Workdays), _ => None },
            Some(("hours", n)) => n.parse().ok().filter(|n| (1..=12).contains(n)).map(Every::Hours),
            Some(("week", d)) => d.parse().ok().filter(|d| *d < 7).map(Every::Week),
            _ => None,
        }
    }
    /// Whether it falls on this day of the week.
    pub fn on(self, day: u8) -> bool { match self { Every::Hours(_) | Every::Day => true, Every::Workdays => day < 5, Every::Week(d) => d == day } }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Schedule {
    /// 16 letters and digits. Windows knows the task by it.
    pub uid: String,
    pub target: Target,
    /// The name of the scan type.
    pub name: String,
    pub options: Options,
    pub every: Every,
    /// Minutes after midnight. Of an hourly one, only the minutes of the hour count.
    pub at: u16,
    pub paused: bool,
    /// When it ran last, and what became of it.
    pub last: Option<i64>,
    pub result: String,
}

impl Schedule {
    /// The only form that is taken from outside, such as from a click on a notification.
    pub fn is_uid(text: &str) -> bool { text.len() == 16 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
    /// A time as typed: 7:30, 19:30 or 7:30 pm.
    pub fn read_time(text: &str) -> Option<u16> {
        let t = text.trim().to_lowercase();
        let (t, half) = match (t.strip_suffix("am"), t.strip_suffix("pm")) { (Some(t), _) => (t.trim(), Some(0)), (_, Some(t)) => (t.trim(), Some(12)), _ => (t.as_str(), None) };
        let (h, m) = match t.split_once([':', '.']) { Some((h, m)) if m.len() == 2 => (h, m), None if half.is_some() => (t, "00"), _ => return None };
        let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
        let h = match half { Some(plus) if (1..=12).contains(&h) => h % 12 + plus, None if h < 24 => h, _ => return None };
        (m < 60).then_some(h * 60 + m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn schedules_are_kept_and_times_read() {
        for e in [Every::Hours(1), Every::Hours(12), Every::Day, Every::Workdays, Every::Week(6)] { assert_eq!(Every::decode(&e.encode()), Some(e)) }
        assert!(["hours:0", "hours:13", "week:7", "", "week"].iter().all(|t| Every::decode(t).is_none()));
        let time = |t| Schedule::read_time(t);
        assert_eq!([time("7:30"), time("19:05"), time("7:30 PM"), time("12:00 am"), time("12pm"), time("0:00")], [Some(450), Some(1145), Some(1170), Some(0), Some(720), Some(0)]);
        assert_eq!([time("24:00"), time("7:60"), time("7"), time("13:00 pm"), time("7:3"), time("soon")], [None; 6]);
        assert!(Schedule::is_uid("0123456789abcdef") && !Schedule::is_uid("0123456789ABCDEF") && !Schedule::is_uid("0123456789abcde/"));
    }
}
