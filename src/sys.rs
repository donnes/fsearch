//! Thread priority, the one platform call spread across modules, and the
//! paths the index holds as the OS spells them.

use std::borrow::Cow;
use std::path::Path;

#[derive(Clone, Copy)]
pub enum Qos {
    UserInteractive,
    UserInitiated,
    Utility,
}

/// Run the calling thread at `q`.
#[cfg(target_os = "macos")]
pub fn set_qos(q: Qos) {
    let class = match q {
        Qos::UserInteractive => libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE,
        Qos::UserInitiated => libc::qos_class_t::QOS_CLASS_USER_INITIATED,
        Qos::Utility => libc::qos_class_t::QOS_CLASS_UTILITY,
    };
    unsafe { libc::pthread_set_qos_class_self_np(class, 0) };
}

/// Run the calling thread at `q`: Linux has no QoS classes, so background
/// work gets a nicer priority and the rest keeps the default. (On Linux,
/// setpriority's process 0 is the calling thread.)
#[cfg(target_os = "linux")]
pub fn set_qos(q: Qos) {
    if let Qos::Utility = q {
        unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) };
    }
}

/// Run the calling thread at `q`: as on Linux, background work runs below
/// normal priority and the rest keeps the default.
#[cfg(windows)]
pub fn set_qos(q: Qos) {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL};
    if let Qos::Utility = q {
        unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
    }
}

/// `p` as the index spells it: absolute and `/`-separated.
#[cfg(unix)]
pub fn index_path(p: &Path) -> Vec<u8> {
    p.as_os_str().as_encoded_bytes().to_vec()
}

/// The path the OS knows an index path `p` by.
#[cfg(unix)]
pub fn os_path(p: &[u8]) -> Cow<'_, Path> {
    use std::os::unix::ffi::OsStrExt;
    Cow::Borrowed(Path::new(std::ffi::OsStr::from_bytes(p)))
}

/// `p` as the index spells it. The index is one tree, so each drive is a
/// folder in its root: `C:\Users` is `/C:/Users`. A verbatim path
/// (`\\?\C:\Users`, as `canonicalize` gives) is its plain form.
#[cfg(windows)]
pub fn index_path(p: &Path) -> Vec<u8> {
    let b = p.as_os_str().as_encoded_bytes();
    let b = b.strip_prefix(br"\\?\").unwrap_or(b);
    let mut out: Vec<u8> = b.iter().map(|&c| if c == b'\\' { b'/' } else { c }).collect();
    if out.len() >= 2 && out[1] == b':' && out[0].is_ascii_alphabetic() {
        out[0].make_ascii_uppercase();
        out.insert(0, b'/');
        while out.len() > 3 && out.ends_with(b"/") {
            out.pop();
        }
    }
    out
}

/// The path Windows knows an index path `p` by: `/C:/Users` is `C:\Users`,
/// and `/C:` the drive's root, `C:\`.
#[cfg(windows)]
pub fn os_path(p: &[u8]) -> Cow<'_, Path> {
    let p = match p {
        [b'/', d, b':', rest @ ..] if d.is_ascii_alphabetic() => {
            let mut out = vec![*d, b':'];
            if rest.is_empty() {
                out.push(b'\\');
            }
            out.extend(rest.iter().map(|&c| if c == b'/' { b'\\' } else { c }));
            out
        }
        _ => p.to_vec(),
    };
    // Index paths come from Windows' own names or from UTF-8 text; a name
    // holding a lone surrogate is the one that isn't UTF-8.
    let s = String::from_utf8(p).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    Cow::Owned(s.into())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_paths_round_trip() {
        assert_eq!(index_path(Path::new(r"C:\Users\docker")), b"/C:/Users/docker");
        assert_eq!(index_path(Path::new(r"\\?\c:\Users\")), b"/C:/Users");
        assert_eq!(index_path(Path::new(r"D:\")), b"/D:");
        assert_eq!(os_path(b"/C:/Users/docker"), Path::new(r"C:\Users\docker"));
        assert_eq!(os_path(b"/C:"), Path::new(r"C:\"));
    }
}
