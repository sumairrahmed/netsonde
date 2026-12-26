//! Passwords are encrypted by Windows for the person who is signed in. Nobody else can read them, not even from a copy of
//! the file, and neither can the same person on another PC.
use std::ptr;
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData}};

fn blob(b: &[u8]) -> CRYPT_INTEGER_BLOB { CRYPT_INTEGER_BLOB { cbData: b.len() as u32, pbData: b.as_ptr().cast_mut() } }
/// Takes over what Windows made.
fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    // SAFETY: after success it points to that many bytes, which are freed once.
    unsafe { let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec(); LocalFree(out.pbData.cast()); v }
}

pub fn hide(text: &str) -> Option<Vec<u8>> {
    let mut out = blob(&[]);
    // SAFETY: the input outlives the call and is not written to.
    let ok = unsafe { CryptProtectData(&blob(text.as_bytes()), ptr::null(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
    (ok != 0).then(|| take(out))
}

pub fn reveal(hidden: &[u8]) -> Option<String> {
    let mut out = blob(&[]);
    // SAFETY: as above.
    let ok = unsafe { CryptUnprotectData(&blob(hidden), ptr::null_mut(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
    if ok == 0 { return None }
    String::from_utf8(take(out)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn only_windows_can_read_it() {
        let h = hide("pass wörd").unwrap();
        assert!(h.len() > 40 && !h.windows(4).any(|w| w == b"pass"));
        assert_eq!(reveal(&h).as_deref(), Some("pass wörd"));
        let mut other = h;
        *other.last_mut().unwrap() ^= 1;
        assert_eq!((reveal(&other), reveal(b"")), (None, None));
    }
}
