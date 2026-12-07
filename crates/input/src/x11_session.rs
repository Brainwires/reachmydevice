//! Find and connect to the local X session **without touching the process
//! environment** (L6).
//!
//! `rmdd` started over SSH inherits neither `DISPLAY` nor `XAUTHORITY`. The old
//! capture probe found the session by `std::env::set_var`-ing candidate values
//! and retrying `x11rb::connect(None)`: a data race (UB) with every concurrent
//! `getenv` in the process (TLS, DNS, `tracing`), since capture starts long after
//! the runtime threads. Here the discovered display and cookie file are kept in
//! this module and handed to x11rb explicitly: the display string to the
//! connection parser, the `MIT-MAGIC-COOKIE-1` read from the chosen Xauthority
//! file to the connection setup.
//!
//! Shared by screen capture (`rmd-capture`) and the XTEST injector, so both
//! reach the same session.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use x11rb::errors::ConnectError;
use x11rb::reexports::x11rb_protocol::parse_display::parse_display;
use x11rb::reexports::x11rb_protocol::xauth::Family;
use x11rb::rust_connection::{DefaultStream, RustConnection};

/// A discovered X session: the display to dial and the cookie file to use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XSession {
    pub display: String,
    pub xauthority: PathBuf,
}

/// `None` = the inherited environment already reaches a server (or nothing
/// does); `Some` = use this session explicitly.
static DISCOVERED: OnceLock<Option<XSession>> = OnceLock::new();

/// Largest Xauthority file read (real ones are a few hundred bytes).
const MAX_XAUTH_BYTES: u64 = 1 << 20;
const MIT_MAGIC_COOKIE_1: &[u8] = b"MIT-MAGIC-COOKIE-1";

/// The X session this process uses, discovered once. `None` means "the
/// inherited `DISPLAY`/`XAUTHORITY`".
pub fn session() -> Option<&'static XSession> {
    DISCOVERED.get_or_init(discover).as_ref()
}

/// Export the discovered session as `DISPLAY` / `XAUTHORITY` for libraries that
/// read them themselves (arboard's X11 clipboard). A no-op when the inherited
/// environment already works or nothing was found.
///
/// # Safety
/// Mutates the process environment: call it only while the process is still
/// single-threaded (before any thread or runtime is spawned), as `rmdd`'s
/// `main` does. Capture and the XTEST injector do not depend on it — they dial
/// the session explicitly through [`connect`].
pub unsafe fn export_to_env() {
    if let Some(s) = session() {
        // SAFETY: the caller guarantees no other thread exists yet.
        unsafe {
            std::env::set_var("DISPLAY", &s.display);
            std::env::set_var("XAUTHORITY", &s.xauthority);
        }
    }
}

/// Connect to the X session: the inherited environment when it works,
/// otherwise the discovered (display, cookie) pair. Never mutates the
/// environment.
pub fn connect() -> Result<(RustConnection, usize), ConnectError> {
    match session() {
        Some(s) => connect_with(&s.display, &s.xauthority),
        None => x11rb::connect(None),
    }
}

/// Connect to `display` authenticating with the cookie from `xauthority`.
pub fn connect_with(
    display: &str,
    xauthority: &Path,
) -> Result<(RustConnection, usize), ConnectError> {
    let parsed = parse_display(Some(display))?;
    let screen = usize::from(parsed.screen);
    let entries = read_xauthority(xauthority).unwrap_or_default();
    let mut error = None;
    for addr in parsed.connect_instruction() {
        match DefaultStream::connect(&addr) {
            Ok((stream, (family, address))) => {
                let (name, data) =
                    find_cookie(&entries, family, &address, parsed.display).unwrap_or_default();
                return Ok((
                    RustConnection::connect_to_stream_with_auth_info(stream, screen, name, data)?,
                    screen,
                ));
            }
            Err(e) => error = Some(e),
        }
    }
    Err(match error {
        Some(e) => ConnectError::IoError(e),
        None => ConnectError::DisplayParsingError(x11rb::errors::DisplayParsingError::Unknown),
    })
}

/// Probe for the session: the environment first (respects a user-set
/// `DISPLAY`/`XAUTHORITY`), then `:0`/`:1` (or the set `DISPLAY`) against the
/// usual cookie locations, first pair that authenticates wins.
fn discover() -> Option<XSession> {
    if x11rb::connect(None).is_ok() {
        return None;
    }
    let displays: Vec<String> = match std::env::var("DISPLAY").ok().filter(|s| !s.is_empty()) {
        Some(d) => vec![d],
        None => vec![":0".to_string(), ":1".to_string()],
    };
    let mut cookies: Vec<PathBuf> = Vec::new();
    if let Some(x) = std::env::var_os("XAUTHORITY") {
        cookies.push(x.into());
    }
    if let Some(home) = std::env::var_os("HOME") {
        cookies.push(Path::new(&home).join(".Xauthority"));
    }
    if let Ok(uid) = self_uid() {
        let run = PathBuf::from(format!("/run/user/{uid}"));
        collect_auth_files(&run, &mut cookies); // .mutter-Xwaylandauth.*, xauth_*
        collect_auth_files(&run.join("gdm"), &mut cookies);
    }
    for p in [
        "/var/run/lightdm/root/:0",
        "/var/lib/lightdm/.Xauthority",
        "/var/run/sddm/xauth",
    ] {
        cookies.push(PathBuf::from(p));
    }
    for d in &displays {
        for c in &cookies {
            if !c.exists() {
                continue;
            }
            if connect_with(d, c).is_ok() {
                tracing::info!(display = %d, xauthority = %c.display(),
                    "auto-discovered X session (set DISPLAY/XAUTHORITY yourself to override)");
                return Some(XSession {
                    display: d.clone(),
                    xauthority: c.clone(),
                });
            }
        }
    }
    None
}

/// This process's real uid, for `/run/user/<uid>` — via `/proc/self` (no libc).
fn self_uid() -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self")?.uid())
}

/// Add any Xauthority-like files in `dir` (e.g. `.mutter-Xwaylandauth.*`, `xauth_*`).
fn collect_auth_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let n = e.file_name();
            let n = n.to_string_lossy();
            if n.contains("auth") || n.contains("Xauth") {
                out.push(e.path());
            }
        }
    }
}

/// One `.Xauthority` record.
#[derive(Clone, Debug, PartialEq, Eq)]
struct XauthEntry {
    family: u16,
    address: Vec<u8>,
    number: Vec<u8>,
    name: Vec<u8>,
    data: Vec<u8>,
}

fn read_xauthority(path: &Path) -> std::io::Result<Vec<XauthEntry>> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_XAUTH_BYTES)
        .read_to_end(&mut buf)?;
    Ok(parse_xauthority(&buf))
}

/// Parse the Xauthority format: per record a big-endian `u16` family, then
/// address, display number, auth name and auth data, each a big-endian `u16`
/// length and that many bytes. A truncated tail is ignored.
fn parse_xauthority(mut b: &[u8]) -> Vec<XauthEntry> {
    fn u16be(b: &mut &[u8]) -> Option<u16> {
        let (h, t) = b.split_first_chunk::<2>()?;
        *b = t;
        Some(u16::from_be_bytes(*h))
    }
    fn field(b: &mut &[u8]) -> Option<Vec<u8>> {
        let n = usize::from(u16be(b)?);
        if b.len() < n {
            return None;
        }
        let (h, t) = b.split_at(n);
        *b = t;
        Some(h.to_vec())
    }
    let mut out = Vec::new();
    loop {
        let rec = (|| {
            Some(XauthEntry {
                family: u16be(&mut b)?,
                address: field(&mut b)?,
                number: field(&mut b)?,
                name: field(&mut b)?,
                data: field(&mut b)?,
            })
        })();
        match rec {
            Some(e) => out.push(e),
            None => return out,
        }
    }
}

/// The `MIT-MAGIC-COOKIE-1` entry for (family, address, display), with the same
/// matching rules as libXau / x11rb (`Wild` family matches any address; an empty
/// display number matches any display).
fn find_cookie(
    entries: &[XauthEntry],
    family: Family,
    address: &[u8],
    display: u16,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let number = display.to_string();
    entries
        .iter()
        .find(|e| {
            let ef = Family::from(e.family);
            let addr_ok = ef == Family::WILD
                || family == Family::WILD
                || (ef == family && e.address == address);
            addr_ok
                && (e.number.is_empty() || e.number == number.as_bytes())
                && e.name == MIT_MAGIC_COOKIE_1
        })
        .map(|e| (e.name.clone(), e.data.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two records, as `xauth -f f add :1 MIT-MAGIC-COOKIE-1 deadbeef` and
    /// `xauth -f f add 1.2.3.4:2 MIT-MAGIC-COOKIE-1 aabbccdd` write them.
    fn sample() -> Vec<u8> {
        let mut v = Vec::new();
        let rec = |v: &mut Vec<u8>, fam: u16, addr: &[u8], num: &[u8], data: &[u8]| {
            v.extend_from_slice(&fam.to_be_bytes());
            for f in [addr, num, MIT_MAGIC_COOKIE_1, data] {
                v.extend_from_slice(&(f.len() as u16).to_be_bytes());
                v.extend_from_slice(f);
            }
        };
        rec(&mut v, 256, b"host", b"1", &[0xde, 0xad, 0xbe, 0xef]);
        rec(&mut v, 0, &[1, 2, 3, 4], b"2", &[0xaa, 0xbb, 0xcc, 0xdd]);
        v
    }

    #[test]
    fn parses_records_and_ignores_a_truncated_tail() {
        let mut b = sample();
        b.extend_from_slice(&[0x01, 0x00, 0x00]); // a cut-off third record
        let e = parse_xauthority(&b);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].family, 256);
        assert_eq!(e[0].address, b"host");
        assert_eq!(e[1].data, vec![0xaa, 0xbb, 0xcc, 0xdd]);
    }

    #[test]
    fn picks_the_cookie_for_the_family_address_and_display() {
        let e = parse_xauthority(&sample());
        let local = find_cookie(&e, Family::LOCAL, b"host", 1).unwrap();
        assert_eq!(local.1, vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(find_cookie(&e, Family::LOCAL, b"host", 0).is_none());
        assert!(find_cookie(&e, Family::LOCAL, b"other", 1).is_none());
        let inet = find_cookie(&e, Family::INTERNET, &[1, 2, 3, 4], 2).unwrap();
        assert_eq!(inet.1, vec![0xaa, 0xbb, 0xcc, 0xdd]);
    }

    /// L6 regression: dialing a candidate session leaves `DISPLAY` and
    /// `XAUTHORITY` exactly as they were (the old probe `set_var`-ed them from a
    /// multi-threaded process).
    #[test]
    fn probing_a_session_does_not_touch_the_environment() {
        let before = (std::env::var_os("DISPLAY"), std::env::var_os("XAUTHORITY"));
        let dir = std::env::temp_dir().join(format!("rmd-xauth-{}", std::process::id()));
        std::fs::write(&dir, sample()).unwrap();
        // Display 4093 has no server: the dial fails, but must not leak into env.
        assert!(connect_with(":4093", &dir).is_err());
        let _ = std::fs::remove_file(&dir);
        let after = (std::env::var_os("DISPLAY"), std::env::var_os("XAUTHORITY"));
        assert_eq!(before, after);
    }
}
