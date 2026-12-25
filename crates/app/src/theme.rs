//! The palette from the design canvas, and the kit's theme set to match it.
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, Hsla, Pixels, rgb};
use std::sync::atomic::{AtomicU32, Ordering};

pub const FRAME: u32 = 0x0d0e10;
pub const GROUND: u32 = 0x121316;
pub const PANEL: u32 = 0x1a1c20;
pub const SELECTED: u32 = 0x25282d;
pub const RAISED: u32 = 0x33373d;
pub const LINE: u32 = 0x2b2e33;
pub const EDGE: u32 = 0x4a5059;
pub const TEXT: u32 = 0xeef0f2;
pub const SOFT: u32 = 0xb9c0ca;
pub const DIM: u32 = 0x929aa5;
pub const OFF: u32 = 0x737b86;
pub const LIME: u32 = 0xb2e522;
pub const OPEN_CELL: u32 = 0x48691a;
pub const HOT: u32 = 0xff8f57;

pub const FONT: &str = "Segoe UI Variable Text";
pub const DISPLAY: &str = "Segoe UI Variable Display";
pub const MONO: &str = "Cascadia Mono";

/// How large everything is drawn, in thousandths. There is one window, so one number is enough.
static SCALE: AtomicU32 = AtomicU32::new(1000);
pub fn scale() -> f32 { SCALE.load(Ordering::Relaxed) as f32 / 1000. }
/// Returns true if it was another size before.
pub fn set_scale(to: f32) -> bool { let to = (to * 1000.).round() as u32; SCALE.swap(to, Ordering::Relaxed) != to }
/// A length in the design, at the size chosen in Settings. Used in place of the kit's own `px`.
pub fn px(v: f32) -> Pixels { gpui_kit::px(v * scale()) }

pub fn c(hex: u32) -> Hsla { rgb(hex).into() }

pub fn apply(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    Theme::update(cx, |t| {
        t.font_family = FONT.into();
        t.mono_font_family = MONO.into();
        t.font_size = px(16.); // the base for spacing; the window sets its own text sizes
        t.radius = px(8.);
        t.background = c(GROUND);
        t.foreground = c(TEXT);
        t.muted_foreground = c(DIM);
        t.border = c(EDGE);
        t.input = c(EDGE);
        t.ring = c(LIME);
        t.caret = c(TEXT);
        t.primary = c(LIME);
        t.primary_foreground = c(GROUND);
        t.popover = c(PANEL);
        t.popover_foreground = c(TEXT);
        t.accent = c(RAISED);
        t.accent_foreground = c(TEXT);
        t.selection = c(0x40531a);
        t.scrollbar = c(GROUND).opacity(0.);
        t.scrollbar_thumb = c(EDGE);
        t.scrollbar_thumb_hover = c(OFF);
    });
}
