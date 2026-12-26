//! Lucide icons (ISC licence, see assets/icons/LICENSE-LUCIDE) at the design's 1.5 stroke.
use gpui_kit::{AssetSource, Result, SharedString, Styled, Svg, assets::Assets, svg};
use crate::theme::px;
use netsonde_core::Kind;
use std::borrow::Cow;

macro_rules! icons { ($($name:literal)*) => {
    const ICONS: &[(&str, &[u8])] = &[$((concat!("netsonde/", $name, ".svg"), include_bytes!(concat!("../assets/icons/", $name, ".svg")))),*];
}}
icons!("bell" "monitor" "history" "map" "radar" "terminal" "file-text" "settings" "folder" "chevron-down" "chevron-left" "chevron-right" "search" "x" "download" "list" "grid-3x3"
    "triangle-alert" "check" "scan-search" "route" "pencil" "router" "network" "wifi" "server" "database" "printer" "laptop"
    "circle-question-mark" "ethernet-port" "zoom-in" "zoom-out" "maximize" "minus" "square" "restore" "copy" "trash" "plus" "shield" "bookmark" "file-badge" "lock-keyhole" "folder-lock" "bug" "smartphone" "undo-2" "tablet" "tv" "speaker" "cctv" "hard-drive" "gamepad-2" "lightbulb" "screen-share" "globe" "key-round");

/// The logo keeps its colours, so it is a picture and not an icon.
const PICTURES: &[(&str, &[u8])] = &[("brand/icon-128.png", include_bytes!("../assets/brand/icon-128.png")), ("brand/icon-256.png", include_bytes!("../assets/brand/icon-256.png")), ("brand/logo.svg", include_bytes!("../assets/brand/logo-on-dark.svg"))];

pub struct Source;
impl AssetSource for Source {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Some((_, bytes)) = PICTURES.iter().find(|(p, _)| *p == path) { return Ok(Some(Cow::Borrowed(bytes))) }
        match ICONS.iter().find(|(p, _)| *p == path) {
            Some((_, bytes)) => Ok(Some(Cow::Borrowed(bytes))),
            None => Assets.load(path),
        }
    }
    fn list(&self, path: &str) -> Result<Vec<SharedString>> { Assets.list(path) }
}

pub fn icon(name: &str, size: f32, color: u32) -> Svg {
    debug_assert!(ICONS.iter().any(|(p, _)| *p == format!("netsonde/{name}.svg")), "no icon {name}");
    svg().path(format!("netsonde/{name}.svg")).size(px(size)).flex_none().text_color(crate::theme::c(color))
}

pub fn kind_icon(kind: Kind) -> &'static str {
    match kind {
        Kind::Router => "router", Kind::Switch => "network", Kind::AccessPoint => "wifi", Kind::Server => "server", Kind::Database => "database",
        Kind::Printer => "printer", Kind::Pc => "monitor", Kind::Laptop => "laptop", Kind::Storage => "hard-drive", Kind::Phone => "smartphone", Kind::Tablet => "tablet",
        Kind::Tv => "tv", Kind::Speaker => "speaker", Kind::Console => "gamepad-2", Kind::Camera => "cctv", Kind::Smart => "lightbulb", Kind::Unknown => "circle-question-mark",
    }
}
