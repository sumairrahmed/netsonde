//! Who made the network hardware behind an address. The list is a file of the Nmap on this PC, so looking something up
//! sends nothing. None of it is part of this program, because Nmap's licence would then apply to all of it.
use std::sync::RwLock;

/// A line for each block of addresses, "3CD92B Hewlett Packard", sorted. The prefixes have 6, 7 or 9 digits.
static LIST: RwLock<&'static str> = RwLock::new("");

/// Takes in nmap's `nmap-mac-prefixes`. Lines that are none are left out, and so are names that say nothing. The text is
/// kept until the program ends, which happens once for each nmap that is chosen.
pub fn use_vendors(file: &str) {
    let mut lines: Vec<(&str, String)> = file.lines().filter_map(|l| {
        let (key, name) = l.split_once(' ')?;
        let name: String = name.chars().filter(|c| !c.is_control()).collect::<String>().trim().trim_end_matches(',').to_string();
        let fine = matches!(key.len(), 6 | 7 | 9) && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')) && !name.is_empty() && name != "Private" && name != "Ieee Registration Authority";
        fine.then_some((key, name))
    }).collect();
    lines.sort_by(|a, b| a.0.cmp(b.0));
    lines.dedup_by(|a, b| a.0 == b.0);
    let text = lines.iter().map(|(k, n)| format!("{k} {n}\n")).collect::<String>();
    let mut list = LIST.write().unwrap_or_else(|e| e.into_inner());
    if *list != text { *list = Box::leak(text.into_boxed_str()) }
}

/// The first digits of "3C:D9:2B:00:00:09", without what separates them.
fn digits(mac: &str) -> Option<String> {
    let d: String = mac.chars().filter(|c| !matches!(c, ':' | '-' | '.')).collect::<String>().to_ascii_uppercase();
    (d.len() == 12 && d.bytes().all(|b| b.is_ascii_hexdigit())).then_some(d)
}

/// The device made this address up. Phones and laptops do that so that they cannot be followed; virtual machines do it too.
pub fn made_up(mac: &str) -> bool { digits(mac).and_then(|d| u8::from_str_radix(&d[..2], 16).ok()).is_some_and(|b| b & 2 != 0) }

pub fn vendor(mac: &str) -> Option<&'static str> {
    let d = digits(mac)?;
    // Small makers share a block, so the longest prefix that fits is the right one.
    let list: &'static str = *LIST.read().unwrap_or_else(|e| e.into_inner());
    [9, 7, 6].iter().find_map(|&n| find(list, &d[..n]))
}

fn find<'a>(list: &'a str, prefix: &str) -> Option<&'a str> {
    let (mut low, mut high) = (0, list.len());
    while low < high {
        // The line around the middle. Line ends are plain ASCII, so these cuts never split a character.
        let bytes = list.as_bytes();
        let middle = (low + high) / 2;
        let start = bytes[low..middle].iter().rposition(|&b| b == b'\n').map_or(low, |i| low + i + 1);
        let end = bytes[start..].iter().position(|&b| b == b'\n').map_or(list.len(), |i| start + i);
        let (key, name) = list[start..end].split_once(' ')?;
        match key.cmp(prefix) { std::cmp::Ordering::Equal => return Some(name), std::cmp::Ordering::Less => low = end + 1, std::cmp::Ordering::Greater => high = start }
    }
    None
}

/// Names people know, by how the registered one begins.
const BRANDS: [(&str, &str); 37] = [("samsung", "Samsung"), ("huawei", "Huawei"), ("zte", "ZTE"), ("hmd global", "HMD"), ("guangdong oppo", "Oppo"), ("vivo mobile", "vivo"), ("xiaomi", "Xiaomi"), ("beijing xiaomi", "Xiaomi"), ("tp-link", "TP-Link"), ("tp link", "TP-Link"),
    ("hewlett packard enterprise", "HPE"), ("hewlett packard", "HP"), ("hp inc", "HP"), ("motorola mobility", "Motorola"), ("amazon", "Amazon"), ("hangzhou hikvision", "Hikvision"), ("zhejiang dahua", "Dahua"), ("cisco", "Cisco"), ("intel ", "Intel"), ("tecno mobile", "Tecno"),
    ("infinix", "Infinix"), ("realme", "Realme"), ("oneplus", "OnePlus"), ("raspberry pi", "Raspberry Pi"), ("asustek", "Asus"), ("lg electronics", "LG"), ("sony", "Sony"), ("honor device", "Honor"), ("nothing technology", "Nothing"), ("synology", "Synology"), ("qnap", "QNAP"), ("tuya", "Tuya"), ("quectel", "Quectel"), ("azurewave", "AzureWave"), ("murata", "Murata"), ("texas instruments", "Texas Instruments"), ("hon hai", "Foxconn")];

/// The short name for a list of devices.
pub fn brand(vendor: &str) -> &str {
    let low = vendor.to_lowercase();
    BRANDS.iter().find(|(start, _)| low.starts_with(start)).map_or(vendor, |b| b.1)
}

/// These make the network part of other companies' devices, so their name says little about the device.
pub fn makes_chips(vendor: &str) -> bool {
    let low = vendor.to_lowercase();
    ["intel ", "azurewave", "murata", "hon hai", "liteon", "lite-on", "realtek", "texas instruments", "silicon lab", "universal global", "cloud network technology", "chongqing fugui", "compal", "wistron", "quectel", "broadcom", "mediatek", "qualcomm", "ampak", "fn-link", "bilian"].iter().any(|s| low.starts_with(s))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Made up, apart from one block that everyone knows.
    pub(crate) const SAMPLE: &str = "# comment\nFFFFFF Last\n3CD92B Hewlett Packard\r\n8C1F64 Ieee Registration Authority\n8C1F64001 Tiny Maker\n8C1F641 Small Mäker,\nzz not a line\n12345 Short\n000001 Private\n000002\n3CD92B Twice\n";

    #[test] fn finds_every_vendor_in_a_list() {
        use_vendors(SAMPLE);
        let list = *LIST.read().unwrap();
        assert_eq!(list, "3CD92B Hewlett Packard\n8C1F64001 Tiny Maker\n8C1F641 Small Mäker\nFFFFFF Last\n");
        for l in list.lines() { let (k, v) = l.split_once(' ').unwrap(); assert_eq!(find(list, k), Some(v), "{k}") }
        assert_eq!([find(list, "3CD92C"), find(list, "0"), find(list, ""), find("", "3CD92B")], [None; 4]);
        // The smallest block that fits is the right one.
        assert_eq!([vendor("8C:1F:64:00:1A:BC"), vendor("8C:1F:64:1A:BC:DE"), vendor("8C:1F:64:22:00:00")], [Some("Tiny Maker"), Some("Small Mäker"), None]);
    }

    #[test] fn looks_up_addresses_as_people_write_them() {
        use_vendors(SAMPLE);
        assert_eq!(vendor("3C:D9:2B:00:00:09"), Some("Hewlett Packard"));
        assert_eq!([vendor("3c-d9-2b-00-00-09"), vendor("3cd9.2b00.0009")], [Some("Hewlett Packard"); 2]);
        assert_eq!([vendor(""), vendor("3C:D9"), vendor("not an address"), vendor("ä:ö")], [None; 4]);
        assert!(made_up("DA:00:00:00:00:07") && !made_up("3C:D9:2B:00:00:09") && !made_up(""));
        assert_eq!([brand("Hewlett Packard"), brand("zte"), brand("Netgear")], ["HP", "ZTE", "Netgear"]);
    }
}
