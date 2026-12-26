//! Puts the icon and the name into the program file, where Windows looks for them.
fn main() {
    for icon in ["netsonde", "tray-white", "tray-black"] { println!("cargo:rerun-if-changed=assets/brand/{icon}.ico") }
    println!("cargo:rerun-if-changed=netsonde.rc");
    let number = |name: &str| std::env::var(name).unwrap_or_else(|_| "0".into());
    let (a, b, c) = (number("CARGO_PKG_VERSION_MAJOR"), number("CARGO_PKG_VERSION_MINOR"), number("CARGO_PKG_VERSION_PATCH"));
    let macros = [format!("VERSION_NUMBERS={a},{b},{c},0"), format!("VERSION_TEXT=\"{}\"", number("CARGO_PKG_VERSION"))];
    embed_resource::compile("netsonde.rc", &macros).manifest_optional().expect("the icon could not be put into the program");
}
