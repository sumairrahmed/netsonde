//! The window frame: Netsonde's header is the title bar, so Windows draws no bar and no border of its own.
//! Moving, snapping, resizing and double-click to maximize stay with Windows, which asks the header what is under the mouse.
use crate::{icons::icon, theme::{*, px}};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

/// Turns off the one-pixel outline Windows 11 puts around windows. The shadow and rounded corners stay.
/// Windows 10 does not know the setting and ignores it.
pub fn hide_border(window: &Window) {
    #[link(name = "dwmapi")]
    unsafe extern "system" { fn DwmSetWindowAttribute(hwnd: isize, attribute: u32, value: *const u32, size: u32) -> i32; }
    const BORDER_COLOR: u32 = 34;
    const NONE: u32 = 0xFFFF_FFFE;
    if let Some(h) = handle(window) {
        // SAFETY: the handle belongs to this live window, and the value is a u32 of the size given.
        unsafe { DwmSetWindowAttribute(h, BORDER_COLOR, &NONE, 4) };
    }
}

/// The number Windows knows this window by.
pub fn handle(window: &Window) -> Option<isize> {
    match HasWindowHandle::window_handle(window).ok()?.as_raw() { RawWindowHandle::Win32(h) => Some(h.hwnd.get()), _ => None }
}

/// Minimize, maximize and close. Each hit area fills the header's height, and close reaches the window's edge,
/// so throwing the mouse into the corner of a maximized window still closes it. Windows performs the action.
pub fn controls(window: &Window) -> impl IntoElement { buttons(window, true) }
/// For a window that has one size.
pub fn small_controls(window: &Window) -> impl IntoElement { buttons(window, false) }

fn buttons(window: &Window, sizes: bool) -> impl IntoElement {
    let (size_name, size_icon) = if window.is_maximized() { ("Restore", "restore") } else { ("Maximize", "square") };
    let color = if window.is_window_active() { SOFT } else { OFF };
    let button = |name: &'static str, glyph: &'static str, area: WindowControlArea| {
        div().id(name).group(name).role(Role::Button).aria_label(name).window_control_area(area).occlude()
            .h_full().w(px(40.)).flex_none().flex().items_center().justify_center()
            .when(name == "Close", |d| d.w(px(52.)).pr(px(12.)))
            .child(div().id("face").size(px(36.)).rounded(px(8.)).flex().items_center().justify_center()
                .group_hover(name, |s| s.bg(c(SELECTED))).group_active(name, |s| s.bg(c(RAISED)))
                .child(icon(glyph, 16., color)))
    };
    div().h_full().flex().flex_none()
        .child(button("Minimize", "minus", WindowControlArea::Min))
        .when(sizes, |d| d.child(button(size_name, size_icon, WindowControlArea::Max)))
        .child(button("Close", "x", WindowControlArea::Close))
}
