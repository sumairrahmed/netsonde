//! Notifications of Windows, for scans that ran by themselves. They stay in the notification centre, and a click opens
//! Netsonde on the network they are about.
use crate::system::{self, Hive};
use std::path::Path;
use windows::{Data::Xml::Dom::XmlDocument, UI::Notifications::{ToastNotification, ToastNotificationManager}, core::HSTRING};

const APP: &str = "Netsonde.App";
/// What a link in a notification begins with. After it comes only which schedule it is about.
pub const LINK: &str = "netsonde:";
const APP_KEY: &str = r"Software\Classes\AppUserModelId\Netsonde.App";
const LINK_KEY: &str = r"Software\Classes\netsonde";

fn safe(t: &str) -> String { t.chars().filter(|c| !c.is_control()).collect::<String>().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;") }

fn text(title: &str, body: &str, uid: &str) -> String {
    format!("<toast activationType=\"protocol\" launch=\"{LINK}{}\"><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>", safe(uid), safe(title), safe(body))
}

/// Windows shows a name and a picture only for programs it knows, and finds the program for a link the same way.
fn introduce(program: &Path, icon: &Path) -> std::io::Result<()> {
    system::write(Hive::Me, APP_KEY, "DisplayName", "Netsonde")?;
    system::write(Hive::Me, APP_KEY, "IconUri", &icon.to_string_lossy())?;
    system::write(Hive::Me, LINK_KEY, "", "Netsonde")?;
    system::write(Hive::Me, LINK_KEY, "URL Protocol", "")?;
    system::write(Hive::Me, &format!(r"{LINK_KEY}\shell\open\command"), "", &format!("\"{}\" \"%1\"", program.display()))
}

pub fn show(program: &Path, icon: &Path, title: &str, body: &str, uid: &str) -> Result<(), String> {
    introduce(program, icon).map_err(|e| e.to_string())?;
    (|| {
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(text(title, body, uid)))?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP))?.Show(&ToastNotification::CreateToastNotification(&xml)?)
    })().map_err(|e: windows::core::Error| e.message())
}

/// Takes back what Windows was told, if it leads to this program.
pub(crate) fn forget(program: &Path) {
    let mine = system::read(Hive::Me, &format!(r"{LINK_KEY}\shell\open\command"), "").is_some_and(|c| c.to_lowercase().starts_with(&format!("\"{}\"", program.display()).to_lowercase()));
    if mine { let _ = (system::forget(Hive::Me, LINK_KEY), system::forget(Hive::Me, APP_KEY)); }
}

#[cfg(test)]
mod tests {
    #[test] fn names_of_devices_cannot_break_the_text() {
        let t = super::text("Office", "<b>\"tv\" & co</b>\n", "0123456789abcdef");
        assert!(t.contains("launch=\"netsonde:0123456789abcdef\"") && t.contains("&lt;b&gt;&quot;tv&quot; &amp; co&lt;/b&gt;</text>"));
        let xml = windows::Data::Xml::Dom::XmlDocument::new().unwrap();
        xml.LoadXml(&windows::core::HSTRING::from(t)).unwrap();
    }
}
